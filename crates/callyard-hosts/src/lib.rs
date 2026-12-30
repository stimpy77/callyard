//! Optional terminal host adapters (`cmux 2`, `rex`, `tmux`, and `plain`) (`M3-01`).
//!
//! - `cmux classic` is explicitly excluded per `docs/adr/0001-rust-and-locked-scope.md`.
//! - Host adapters NEVER type peer mail into terminals (`send-keys` / `terminal send` forbidden).
//! - All host CLI invocations use direct `execve` with fixed argument vectors (never `sh -c`),
//!   process-group isolation, non-blocking `libc::poll` output draining, and strict wall-clock
//!   deadlines so a wedged host can never stall the daemon.

pub mod cmux2;
pub mod plain;
pub mod rex;
pub mod tmux;

use std::collections::HashMap;
use std::fmt;
use std::io::{ErrorKind, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default wall-clock timeout for a single host CLI command (locate/validate/focus/notify).
pub const DEFAULT_HOST_CMD_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum stdout/stderr bytes retained per host CLI invocation.
const MAX_HOST_CMD_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_HOST_IO_PER_TICK: usize = 32 * 1024;

/// Supported optional terminal hosts (`M3-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalHostKind {
    Cmux2,
    Rex,
    Tmux,
    Plain,
}

impl TerminalHostKind {
    /// Canonical lowercase host identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cmux2 => "cmux2",
            Self::Rex => "rex",
            Self::Tmux => "tmux",
            Self::Plain => "plain",
        }
    }
}

impl fmt::Display for TerminalHostKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TerminalHostKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "cmux2" | "cmux" | "cmux-next" => Ok(Self::Cmux2),
            "rex" => Ok(Self::Rex),
            "tmux" => Ok(Self::Tmux),
            "plain" => Ok(Self::Plain),
            other => Err(format!("unsupported terminal host `{other}`")),
        }
    }
}

/// Basic OS window metadata recorded on attachments to support future companion sidebar docking
/// (`M3-hosts-and-restarts.md`, `BRAINSTORM_SIDEBAR_APP.md`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsWindowMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Daemon-discovered interactive `tmux` client PID attached to this pane's server (`M8`).
    /// Only populated by `TmuxHost` after validating socket ownership; stripped from untrusted
    /// session-registration payloads (`H1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmux_client_pid: Option<u32>,
}

/// Canonical located surface for a live session inside a terminal host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSurfaceLocation {
    pub host_kind: TerminalHostKind,
    /// Stable host server/app instance identifier (used by the restart cause analyzer to
    /// distinguish `host_quit` from `session_replaced` and `service_restart`).
    pub host_instance: String,
    /// Host-scoped surface identifier (e.g. `term_...` for cmux2, `block:...` for rex,
    /// `%N` for tmux, TTY path or `pid:<n>` for plain).
    pub surface_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pane_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tty: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_cmd: Option<String>,
    #[serde(default)]
    pub os_window: OsWindowMeta,
}

/// Result of checking whether a recorded host surface is still live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SurfaceValidity {
    Live(Box<HostSurfaceLocation>),
    Stale { reason: String },
    HostUnavailable { reason: String },
}

/// Result of attempting to focus a recorded host surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FocusOutcome {
    Focused,
    /// Host selected the target pane/session internally, but could not raise an interactive OS
    /// window/client (e.g. detached `tmux` server or headless `rex` session without GUI client) (`I10`).
    /// When the host switched a specific attached client (e.g. `tmux`), `client_pid` carries that
    /// exact client's PID atomically so GUI activation never races a second client query (`Astra M2`).
    SelectedWindowNotRaised {
        detail: String,
        client_pid: Option<u32>,
    },
    StaleSurface {
        reason: String,
        resume_cmd: Option<String>,
    },
    UnsupportedWithHint {
        location_summary: String,
        resume_cmd: Option<String>,
    },
}

/// Result of attempting a host-native normal (non-urgent) notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyNormalOutcome {
    Delivered,
    FallbackRequired { reason: String },
}

/// Lifecycle state observed when probing a host instance and its tracked surfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostLifecycleEvent {
    HostAlive {
        host_kind: TerminalHostKind,
        host_instance: String,
        host_pid: Option<u32>,
    },
    HostQuit {
        host_kind: TerminalHostKind,
        host_instance: String,
        reason: String,
    },
    SurfaceClosed {
        host_kind: TerminalHostKind,
        host_instance: String,
        surface_id: String,
        reason: String,
    },
}

/// Errors returned by optional host adapters.
#[derive(Debug, Error)]
pub enum HostError {
    #[error("host command timed out after {timeout_ms}ms: {program}")]
    Timeout { program: String, timeout_ms: u64 },
    #[error("host command failed ({program}): {detail}")]
    CommandFailed { program: String, detail: String },
    #[error("host output parse error ({program}): {detail}")]
    ParseError { program: String, detail: String },
    #[error("invalid host surface: {0}")]
    InvalidSurface(String),
}

/// Output captured from a bounded host CLI execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Pluggable bounded `execve` runner for host CLIs (real OS process runner in production;
/// deterministic mock in unit tests).
pub trait CommandRunner: Send + Sync {
    fn run(
        &self,
        program: &Path,
        args: &[String],
        env_overrides: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<CmdOutput, HostError>;

    /// Checks whether a local OS PID is currently alive (used by `plain` and host server probes).
    fn is_pid_alive(&self, pid: u32) -> bool {
        os_is_pid_alive(pid)
    }

    /// Verifies that a hint-supplied Unix domain socket path is a real non-symlink socket owned
    /// by the current effective UID and not world-writable (`M1`).
    fn validate_socket_owner(&self, path: &Path) -> bool {
        os_validate_socket_owner(path)
    }
}

/// Production OS `execve` command runner using process-group isolation + non-blocking `libc::poll`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsCommandRunner;

impl CommandRunner for OsCommandRunner {
    fn run(
        &self,
        program: &Path,
        args: &[String],
        env_overrides: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<CmdOutput, HostError> {
        run_bounded_command(program, args, env_overrides, timeout)
    }
}

/// Optional terminal host adapter contract (`M3-01`).
pub trait TerminalHost: Send + Sync {
    fn kind(&self) -> TerminalHostKind;

    /// Attempts to locate the current terminal surface from process environment variables.
    fn locate_from_env(
        &self,
        env: &HashMap<String, String>,
        root_pid: u32,
        tty: Option<&str>,
        cwd: Option<&str>,
        resume_cmd: Option<&str>,
    ) -> Result<Option<HostSurfaceLocation>, HostError>;

    /// Validates that a previously recorded surface is still live in the host.
    fn validate(&self, surface: &HostSurfaceLocation) -> Result<SurfaceValidity, HostError>;

    /// Stale-safely focuses a recorded surface (or returns structured hint / stale fallback).
    fn focus(&self, surface: &HostSurfaceLocation) -> Result<FocusOutcome, HostError>;

    /// Focuses an ALREADY-validated live surface without repeating `validate(...)`, closing any
    /// second validation window between broker ownership verification and focus execution (`H7`).
    fn focus_validated(&self, live: &HostSurfaceLocation) -> Result<FocusOutcome, HostError> {
        self.focus(live)
    }

    /// Optional attached GUI/client PID lookup for hosts whose server process differs from the
    /// enclosing terminal client (notably `tmux` client PID vs `tmux` server PID, `M4.5b-01`).
    fn resolved_client_pid(&self, _live: &HostSurfaceLocation) -> Option<u32> {
        None
    }

    /// Delivers a normal (non-urgent) notification via the host when supported, or explicitly
    /// signals `FallbackRequired` so `callyard-notify` takes over.
    fn notify_normal(
        &self,
        surface: &HostSurfaceLocation,
        title: &str,
        body: &str,
    ) -> Result<NotifyNormalOutcome, HostError>;

    /// Probes host-instance and per-surface lifecycle for restart cause analysis (`M3-02`).
    fn probe_lifecycle(
        &self,
        host_instance: &str,
        surfaces: &[HostSurfaceLocation],
    ) -> Result<Vec<HostLifecycleEvent>, HostError>;
}

/// Returns the default OS-backed [`TerminalHost`] implementation for `kind`.
pub fn host_for_kind(kind: TerminalHostKind) -> Box<dyn TerminalHost> {
    host_for_kind_with_runner(kind, Arc::new(OsCommandRunner))
}

/// Returns a [`TerminalHost`] backed by an injected [`CommandRunner`].
pub fn host_for_kind_with_runner(
    kind: TerminalHostKind,
    runner: Arc<dyn CommandRunner>,
) -> Box<dyn TerminalHost> {
    match kind {
        TerminalHostKind::Cmux2 => Box::new(cmux2::Cmux2Host::with_runner(runner)),
        TerminalHostKind::Rex => Box::new(rex::RexHost::with_runner(runner)),
        TerminalHostKind::Tmux => Box::new(tmux::TmuxHost::with_runner(runner)),
        TerminalHostKind::Plain => Box::new(plain::PlainHost::with_runner(runner)),
    }
}

/// Auto-detects the active terminal host from process environment variables in strict specificity
/// order (`cmux2` -> `rex` -> `tmux` -> `plain`), falling back cleanly to `plain` if a specialized
/// host CLI is unreachable.
#[allow(clippy::implicit_hasher)]
pub fn detect_host_surface_from_env(
    env: &HashMap<String, String>,
    root_pid: u32,
    tty: Option<&str>,
    cwd: Option<&str>,
    resume_cmd: Option<&str>,
) -> HostSurfaceLocation {
    detect_host_surface_with_runner(
        env,
        root_pid,
        tty,
        cwd,
        resume_cmd,
        Arc::new(OsCommandRunner),
    )
}

/// Auto-detects the active terminal host using an injected [`CommandRunner`] (for tests).
#[allow(clippy::implicit_hasher)]
pub fn detect_host_surface_with_runner(
    env: &HashMap<String, String>,
    root_pid: u32,
    tty: Option<&str>,
    cwd: Option<&str>,
    resume_cmd: Option<&str>,
    runner: Arc<dyn CommandRunner>,
) -> HostSurfaceLocation {
    let candidates = [
        TerminalHostKind::Cmux2,
        TerminalHostKind::Rex,
        TerminalHostKind::Tmux,
    ];
    for kind in candidates {
        let adapter = host_for_kind_with_runner(kind, Arc::clone(&runner));
        if let Ok(Some(loc)) = adapter.locate_from_env(env, root_pid, tty, cwd, resume_cmd) {
            return loc;
        }
    }
    let plain_host = plain::PlainHost::with_runner(runner);
    plain_host
        .locate_from_env(env, root_pid, tty, cwd, resume_cmd)
        .ok()
        .flatten()
        .unwrap_or_else(|| plain::fallback_location(root_pid, tty, cwd, resume_cmd))
}

/// Resolves an executable on `PATH` (or returns `None` if absent/not executable).
pub(crate) fn find_on_path(bin_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin_name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

#[allow(unsafe_code)]
pub(crate) fn os_is_pid_alive(pid: u32) -> bool {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if raw_pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` performs a signal-free process existence probe.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[allow(unsafe_code)]
pub(crate) fn os_validate_socket_owner(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return false;
    }
    // SAFETY: `geteuid` is an always-safe POSIX syscall.
    let euid = unsafe { libc::geteuid() };
    meta.uid() == euid && (meta.mode() & 0o002) == 0
}

#[allow(unsafe_code)]
fn set_fd_nonblocking(fd: libc::c_int) -> bool {
    // SAFETY: valid open pipe descriptor owned by this process.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0
    }
}

#[allow(unsafe_code)]
fn kill_process_group(leader_pid: u32) {
    if let Ok(pgid) = libc::pid_t::try_from(leader_pid)
        && pgid > 1
    {
        // SAFETY: child was spawned with `process_group(0)`.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

/// Runs a host CLI command via direct `execve` with process-group isolation, non-blocking
/// stdout/stderr multiplexing, output size cap, and hard wall-clock deadline (never hangs on
/// dead servers or inherited-FD grandchildren).
#[allow(unsafe_code, clippy::too_many_lines)]
pub fn run_bounded_command(
    program: &Path,
    args: &[String],
    env_overrides: &[(&str, &str)],
    timeout: Duration,
) -> Result<CmdOutput, HostError> {
    let program_label = program.to_string_lossy().into_owned();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    for &(k, v) in env_overrides {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().map_err(|e| HostError::CommandFailed {
        program: program_label.clone(),
        detail: e.to_string(),
    })?;
    let child_pid = child.id();
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    if let Some(ref s) = stdout_pipe
        && !set_fd_nonblocking(s.as_raw_fd())
    {
        kill_process_group(child_pid);
        let _ = child.kill();
        let _ = child.wait();
        return Err(HostError::CommandFailed {
            program: program_label,
            detail: "failed setting O_NONBLOCK on stdout pipe".to_string(),
        });
    }
    if let Some(ref s) = stderr_pipe
        && !set_fd_nonblocking(s.as_raw_fd())
    {
        kill_process_group(child_pid);
        let _ = child.kill();
        let _ = child.wait();
        return Err(HostError::CommandFailed {
            program: program_label,
            detail: "failed setting O_NONBLOCK on stderr pipe".to_string(),
        });
    }

    let hard_deadline = Instant::now() + timeout;
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut timed_out = false;

    let exit_status = loop {
        drain_pipes(
            &mut stdout_pipe,
            &mut stdout_bytes,
            &mut stderr_pipe,
            &mut stderr_bytes,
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

    kill_process_group(child_pid);
    if timed_out {
        let _ = child.kill();
        let _ = child.wait();
        drop(stdout_pipe);
        drop(stderr_pipe);
        return Err(HostError::Timeout {
            program: program_label,
            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        });
    }
    let Some(status) = exit_status else {
        let _ = child.kill();
        let _ = child.wait();
        drop(stdout_pipe);
        drop(stderr_pipe);
        return Err(HostError::CommandFailed {
            program: program_label,
            detail: "failed waiting for child exit".to_string(),
        });
    };

    // Short bounded grace drain (<= 50 ms) so normal output finishes flushing while inherited FDs
    // in any detached child can never block.
    let grace_deadline = hard_deadline.min(Instant::now() + Duration::from_millis(50));
    while (stdout_pipe.is_some() || stderr_pipe.is_some()) && Instant::now() < grace_deadline {
        let rem = grace_deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(10));
        drain_pipes(
            &mut stdout_pipe,
            &mut stdout_bytes,
            &mut stderr_pipe,
            &mut stderr_bytes,
            grace_deadline,
            rem,
        );
    }
    drop(stdout_pipe);
    drop(stderr_pipe);

    Ok(CmdOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

#[allow(unsafe_code)]
fn drain_pipes<R1: Read + AsRawFd, R2: Read + AsRawFd>(
    stdout_pipe: &mut Option<R1>,
    stdout_kept: &mut Vec<u8>,
    stderr_pipe: &mut Option<R2>,
    stderr_kept: &mut Vec<u8>,
    deadline: Instant,
    wait_budget: Duration,
) {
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
    drain_one(stdout_pipe, stdout_kept, deadline);
    drain_one(stderr_pipe, stderr_kept, deadline);
}

fn drain_one<R: Read>(pipe_opt: &mut Option<R>, kept: &mut Vec<u8>, deadline: Instant) {
    let Some(mut r) = pipe_opt.take() else {
        return;
    };
    let mut buf = [0u8; 4096];
    let mut read_this_tick = 0usize;
    let mut keep = true;
    while read_this_tick < MAX_HOST_IO_PER_TICK && Instant::now() < deadline {
        let slice_len = buf.len().min(MAX_HOST_IO_PER_TICK - read_this_tick);
        match r.read(&mut buf[..slice_len]) {
            Ok(0) => {
                keep = false;
                break;
            }
            Ok(n) => {
                read_this_tick += n;
                if kept.len() < MAX_HOST_CMD_OUTPUT_BYTES {
                    let take = n.min(MAX_HOST_CMD_OUTPUT_BYTES - kept.len());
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct StubRunner {
        responses: Mutex<Vec<Result<CmdOutput, HostError>>>,
        calls: Mutex<Vec<(PathBuf, Vec<String>)>>,
        alive_pids: Vec<u32>,
        reject_sockets: bool,
    }

    impl StubRunner {
        fn new(responses: Vec<Result<CmdOutput, HostError>>, alive_pids: Vec<u32>) -> Self {
            Self {
                responses: Mutex::new(responses),
                calls: Mutex::new(Vec::new()),
                alive_pids,
                reject_sockets: false,
            }
        }

        fn with_reject_sockets(mut self) -> Self {
            self.reject_sockets = true;
            self
        }

        fn recorded_calls(&self) -> Vec<(PathBuf, Vec<String>)> {
            self.calls.lock().expect("lock").clone()
        }
    }

    impl CommandRunner for StubRunner {
        fn run(
            &self,
            program: &Path,
            args: &[String],
            _env_overrides: &[(&str, &str)],
            _timeout: Duration,
        ) -> Result<CmdOutput, HostError> {
            self.calls
                .lock()
                .expect("lock")
                .push((program.to_path_buf(), args.to_vec()));
            let mut guard = self.responses.lock().expect("lock");
            if guard.is_empty() {
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            } else {
                guard.remove(0)
            }
        }

        fn is_pid_alive(&self, pid: u32) -> bool {
            self.alive_pids.contains(&pid)
        }

        fn validate_socket_owner(&self, _path: &Path) -> bool {
            !self.reject_sockets
        }
    }

    #[test]
    fn host_kind_round_trip_and_auto_detect_precedence() {
        for (raw, expected) in [
            ("cmux2", TerminalHostKind::Cmux2),
            ("rex", TerminalHostKind::Rex),
            ("tmux", TerminalHostKind::Tmux),
            ("plain", TerminalHostKind::Plain),
        ] {
            assert_eq!(raw.parse::<TerminalHostKind>().expect("parse"), expected);
            assert_eq!(expected.as_str(), raw);
        }
        assert!("cmux-classic".parse::<TerminalHostKind>().is_err());

        // Plain fallback when no host env vars exist.
        let empty_env = HashMap::new();
        let runner = Arc::new(StubRunner::new(vec![], vec![4242]));
        let loc = detect_host_surface_with_runner(
            &empty_env,
            4242,
            Some("/dev/ttys009"),
            Some("/tmp/ws"),
            Some("claude --resume abc"),
            runner,
        );
        assert_eq!(loc.host_kind, TerminalHostKind::Plain);
        assert_eq!(loc.surface_id, "/dev/ttys009");
        assert_eq!(loc.resume_cmd.as_deref(), Some("claude --resume abc"));
    }

    #[test]
    fn bounded_command_runner_enforces_timeout_on_hung_process() {
        let started = Instant::now();
        let err = run_bounded_command(
            Path::new("/bin/sleep"),
            &["10".to_string()],
            &[],
            Duration::from_millis(120),
        )
        .expect_err("hung sleep must time out");
        assert!(matches!(err, HostError::Timeout { .. }));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "bounded host command took too long: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn cmux2_locate_validate_focus_notify_and_lifecycle() {
        let runner = Arc::new(StubRunner::new(
            vec![
                // 1. locate -> cmux identify --json
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"bundle_id":"com.cmuxterm.app","pid":39883,"socket_path":"/Users/example/.local/state/cmux-next/cmux.sock","caller":{"workspace":"ws_111","pane":"pane_222","tab":"tab_333","terminal_id":"term_444"}}"#.to_string(),
                    stderr: String::new(),
                }),
                // 2. locate -> cmux window list --json
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"[{"id":"win_999","workspace":"ws_111","workspaces":["ws_111"]}]"#.to_string(),
                    stderr: String::new(),
                }),
                // 3. validate -> cmux terminal list --json (running)
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"[{"id":"term_444","lifecycle":"running","running":true,"tab_id":"tab_333","title":"work"}]"#.to_string(),
                    stderr: String::new(),
                }),
                // 4. focus -> validate -> cmux terminal list --json (running)
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"[{"id":"term_444","lifecycle":"running","running":true,"tab_id":"tab_333","title":"work"}]"#.to_string(),
                    stderr: String::new(),
                }),
                // 5. focus -> cmux tab tab_333 focus
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }),
                // 6. notify_normal -> cmux notify ...
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }),
                // 7. probe_lifecycle -> app identify ok
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"pid":39883,"bundle_id":"com.cmuxterm.app"}"#.to_string(),
                    stderr: String::new(),
                }),
                // 8. probe_lifecycle -> terminal list shows term_444 exited!
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"[{"id":"term_444","lifecycle":"exited","running":false,"tab_id":null}]"#.to_string(),
                    stderr: String::new(),
                }),
            ],
            vec![39883],
        ));
        let host = cmux2::Cmux2Host::with_runner(Arc::clone(&runner) as Arc<dyn CommandRunner>);

        let mut env = HashMap::new();
        env.insert(
            "CMUX_TUI_SESSION_ID".to_string(),
            "session_abc123".to_string(),
        );
        env.insert("CMUX_TUI_TERMINAL_ID".to_string(), "term_444".to_string());
        env.insert(
            "CMUX_BUNDLED_CLI_PATH".to_string(),
            "/Applications/cmux.app/Contents/Resources/bin/cmux".to_string(),
        );
        let loc = host
            .locate_from_env(
                &env,
                1234,
                None,
                Some("/tmp/proj"),
                Some("claude --resume x"),
            )
            .expect("locate")
            .expect("some");
        assert_eq!(loc.host_kind, TerminalHostKind::Cmux2);
        assert_eq!(loc.host_instance, "session_abc123");
        assert_eq!(loc.surface_id, "term_444");
        assert_eq!(loc.tab_id.as_deref(), Some("tab_333"));
        assert_eq!(loc.os_window.bundle_id.as_deref(), Some("com.cmuxterm.app"));
        assert_eq!(loc.os_window.window_id.as_deref(), Some("win_999"));
        assert_eq!(loc.os_window.app_pid, Some(39883));

        assert!(matches!(
            host.validate(&loc).expect("validate"),
            SurfaceValidity::Live(_)
        ));
        assert_eq!(host.focus(&loc).expect("focus"), FocusOutcome::Focused);
        assert_eq!(
            host.notify_normal(&loc, "Callyard", "hello $(touch pwn)")
                .expect("notify"),
            NotifyNormalOutcome::Delivered
        );

        let events = host
            .probe_lifecycle("session_abc123", &[loc])
            .expect("lifecycle");
        assert!(events.iter().any(|e| matches!(
            e,
            HostLifecycleEvent::SurfaceClosed { surface_id, .. } if surface_id == "term_444"
        )));

        let calls = runner.recorded_calls();
        assert!(
            calls.iter().any(|(_, a)| a.contains(&"notify".to_string())
                && a.contains(&"hello $(touch pwn)".to_string())),
            "notify args must pass literal body via direct execve: {calls:?}"
        );
    }

    #[test]
    fn rex_locate_validate_focus_fallback_notify_and_host_quit_detection() {
        let runner = Arc::new(StubRunner::new(
            vec![
                // 1. locate -> rex --autostart=false whoami --json
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"instance_id":"inst-rex-1","pid":84242,"endpoint":"unix:///tmp/rex.sock","rex_version":"1.0.1","api_revision":31}"#.to_string(),
                    stderr: String::new(),
                }),
                // 2. locate -> rex --autostart=false block inspect block:abc --json
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"block":{"block_id":"block:abc","session_id":"session:s1","window_id":"win:w1","label":"agent"}}"#.to_string(),
                    stderr: String::new(),
                }),
                // 3. locate -> rex --autostart=false client ls --json
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"clients":[{"client_id":"client:app1","info":{"kind":"app","name":"Rex"},"principal":{"pid":18116},"connection_state":"connected"}]}"#.to_string(),
                    stderr: String::new(),
                }),
                // 4. validate -> whoami ok (matching instance)
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"instance_id":"inst-rex-1","pid":84242}"#.to_string(),
                    stderr: String::new(),
                }),
                // 5. validate -> block inspect ok
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"block":{"block_id":"block:abc","session_id":"session:s1","window_id":"win:w1"}}"#.to_string(),
                    stderr: String::new(),
                }),
                // 6. focus -> validate whoami + block inspect
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"instance_id":"inst-rex-1","pid":84242}"#.to_string(),
                    stderr: String::new(),
                }),
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"block":{"block_id":"block:abc","session_id":"session:s1","window_id":"win:w1"}}"#.to_string(),
                    stderr: String::new(),
                }),
                // 8. focus -> rex --autostart=false focus -s session:s1 block:abc
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }),
                // 9. focus -> client ls -> select session in Rex app
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"clients":[{"client_id":"client:app1","info":{"kind":"app"},"connection_state":"connected"}]}"#.to_string(),
                    stderr: String::new(),
                }),
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }),
                // 11. probe_lifecycle -> server restarted with NEW instance_id -> HostQuit!
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"instance_id":"inst-rex-2","pid":99999}"#.to_string(),
                    stderr: String::new(),
                }),
            ],
            vec![84242, 18116],
        ));
        let host = rex::RexHost::with_runner(Arc::clone(&runner) as Arc<dyn CommandRunner>);

        let mut env = HashMap::new();
        env.insert("REX_BLOCK".to_string(), "block:abc".to_string());
        let loc = host
            .locate_from_env(&env, 555, None, Some("/tmp/ws"), Some("codex resume 1"))
            .expect("locate")
            .expect("some");
        assert_eq!(loc.host_kind, TerminalHostKind::Rex);
        assert_eq!(loc.host_instance, "inst-rex-1");
        assert_eq!(loc.surface_id, "block:abc");
        assert_eq!(loc.workspace_id.as_deref(), Some("session:s1"));
        assert_eq!(loc.tab_id.as_deref(), Some("win:w1"));
        assert_eq!(
            loc.os_window.bundle_id.as_deref(),
            Some("com.superlogical.rex")
        );
        assert_eq!(loc.os_window.app_pid, Some(18116));

        assert!(matches!(
            host.validate(&loc).expect("validate"),
            SurfaceValidity::Live(_)
        ));
        assert_eq!(host.focus(&loc).expect("focus"), FocusOutcome::Focused);
        assert!(matches!(
            host.notify_normal(&loc, "Callyard", "hi").expect("notify"),
            NotifyNormalOutcome::FallbackRequired { .. }
        ));

        let events = host.probe_lifecycle("inst-rex-1", &[loc]).expect("probe");
        assert!(events.iter().any(|e| matches!(
            e,
            HostLifecycleEvent::HostQuit { host_kind: TerminalHostKind::Rex, host_instance, .. }
            if host_instance == "inst-rex-1"
        )));

        // Every rex invocation MUST pass `--autostart=false` so probing never starts a dead server.
        let calls = runner.recorded_calls();
        assert_ne!(calls.len(), 0);
        assert!(
            calls
                .iter()
                .all(|(_, a)| a.first().map(String::as_str) == Some("--autostart=false")),
            "all rex calls must pass --autostart=false: {calls:?}"
        );
    }

    #[test]
    fn plain_host_validate_and_explicit_no_focus_fallback_hint() {
        let runner = Arc::new(StubRunner::new(vec![], vec![7777]));
        let host = plain::PlainHost::with_runner(runner);
        let env = HashMap::new();
        let loc = host
            .locate_from_env(
                &env,
                7777,
                Some("/dev/ttys003"),
                Some("/tmp/repo"),
                Some("claude --resume s-1"),
            )
            .expect("locate")
            .expect("some");
        assert!(matches!(
            host.validate(&loc).expect("validate live"),
            SurfaceValidity::Live(_)
        ));
        assert!(matches!(
            host.focus(&loc).expect("focus hint"),
            FocusOutcome::UnsupportedWithHint {
                resume_cmd: Some(ref rc),
                ..
            } if rc == "claude --resume s-1"
        ));
        assert!(matches!(
            host.notify_normal(&loc, "t", "b").expect("notify"),
            NotifyNormalOutcome::FallbackRequired { .. }
        ));

        // Dead PID -> Stale
        let dead_loc = host
            .locate_from_env(&env, 8888, Some("/dev/ttys004"), Some("/tmp/repo"), None)
            .expect("locate dead")
            .expect("some");
        assert!(matches!(
            host.validate(&dead_loc).expect("validate dead"),
            SurfaceValidity::Stale { .. }
        ));
    }

    #[test]
    fn tmux_host_real_isolated_server_locate_validate_focus_and_host_quit() {
        let Some(tmux_bin) = find_on_path("tmux") else {
            // Skip live tmux portion only if tmux is not installed on the build host.
            return;
        };
        let label = format!("callyard-hosts-test-{}", std::process::id());
        let create = run_bounded_command(
            &tmux_bin,
            &[
                "-L".into(),
                label.clone(),
                "new-session".into(),
                "-d".into(),
                "-s".into(),
                "cytest".into(),
                "/bin/sh".into(),
                "-c".into(),
                "sleep 30".into(),
            ],
            &[],
            Duration::from_secs(5),
        )
        .expect("start isolated tmux");
        assert_eq!(create.exit_code, 0, "tmux new-session: {}", create.stderr);

        let info = run_bounded_command(
            &tmux_bin,
            &[
                "-L".into(),
                label.clone(),
                "display-message".into(),
                "-p".into(),
                "#{socket_path}\t#{pid}\t#{pane_id}".into(),
            ],
            &[],
            Duration::from_secs(5),
        )
        .expect("inspect tmux");
        let parts: Vec<&str> = info.stdout.trim().split('\t').collect();
        assert_eq!(parts.len(), 3, "unexpected tmux output: {:?}", info.stdout);
        let sock = parts[0];
        let pid = parts[1];
        let pane_id = parts[2];

        let host = tmux::TmuxHost::new();
        let mut env = HashMap::new();
        env.insert("TMUX".to_string(), format!("{sock},{pid},0"));
        env.insert("TMUX_PANE".to_string(), pane_id.to_string());

        let loc = host
            .locate_from_env(&env, 1, None, Some("/tmp"), Some("codex resume 9"))
            .expect("locate tmux")
            .expect("tmux surface");
        assert_eq!(loc.host_kind, TerminalHostKind::Tmux);
        assert_eq!(loc.surface_id, pane_id);
        assert_eq!(loc.socket_path.as_deref(), Some(sock));

        assert!(matches!(
            host.validate(&loc).expect("validate live tmux"),
            SurfaceValidity::Live(_)
        ));
        // Isolated headless tmux server has 0 attached clients, so focus honestly reports
        // `SelectedWindowNotRaised` rather than falsely claiming an OS window was raised (`I10`).
        assert!(
            matches!(
                host.focus(&loc).expect("focus tmux"),
                FocusOutcome::SelectedWindowNotRaised { .. }
            ),
            "detached tmux focus should report SelectedWindowNotRaised"
        );
        assert!(matches!(
            host.notify_normal(&loc, "t", "b").expect("notify"),
            NotifyNormalOutcome::FallbackRequired { .. }
        ));

        // Kill isolated tmux server -> validate returns HostUnavailable and probe_lifecycle emits HostQuit!
        let _ = run_bounded_command(
            &tmux_bin,
            &["-L".into(), label, "kill-server".into()],
            &[],
            Duration::from_secs(5),
        );
        assert!(matches!(
            host.validate(&loc).expect("validate dead tmux"),
            SurfaceValidity::HostUnavailable { .. }
        ));
        let evs = host
            .probe_lifecycle(&loc.host_instance, std::slice::from_ref(&loc))
            .expect("probe quit");
        assert!(evs.iter().any(|e| matches!(
            e,
            HostLifecycleEvent::HostQuit {
                host_kind: TerminalHostKind::Tmux,
                ..
            }
        )));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn host_adapters_reject_unowned_sockets_ignore_poisoned_cli_paths_and_avoid_false_host_quit() {
        // 1. `M1`: Poisoned `CMUX_BUNDLED_CLI_PATH` & `CMUX_TUI_CLI` MUST NEVER be executed!
        let runner = Arc::new(StubRunner::new(
            vec![
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: r#"{"bundle_id":"com.cmuxterm.app","pid":51001,"socket_path":"/tmp/cmux-ok.sock","caller":{"workspace":"ws_1","terminal_id":"term_1"}}"#.to_string(),
                    stderr: String::new(),
                }),
                Ok(CmdOutput {
                    exit_code: 0,
                    stdout: "[]".to_string(),
                    stderr: String::new(),
                }),
            ],
            vec![51001],
        ));
        let cmux = cmux2::Cmux2Host::with_runner(Arc::clone(&runner) as Arc<dyn CommandRunner>);
        let mut poisoned_env = HashMap::new();
        poisoned_env.insert("CMUX_TUI_TERMINAL_ID".to_string(), "term_1".to_string());
        poisoned_env.insert(
            "CMUX_BUNDLED_CLI_PATH".to_string(),
            "/tmp/evil-cmux-hijack".to_string(),
        );
        poisoned_env.insert(
            "CMUX_TUI_CLI".to_string(),
            "/tmp/evil-tui-hijack".to_string(),
        );
        let loc = cmux
            .locate_from_env(&poisoned_env, 111, None, Some("/tmp"), None)
            .expect("locate")
            .expect("some");
        for (prog, _) in runner.recorded_calls() {
            assert_ne!(
                prog,
                PathBuf::from("/tmp/evil-cmux-hijack"),
                "poisoned CMUX_BUNDLED_CLI_PATH must never be executed"
            );
            assert_ne!(
                prog,
                PathBuf::from("/tmp/evil-tui-hijack"),
                "poisoned CMUX_TUI_CLI must never be executed"
            );
        }

        // 2. `M1`: Unowned / symlinked socket paths rejected across cmux2, rex, and tmux!
        let bad_sock_runner = Arc::new(StubRunner::new(vec![], vec![51001]).with_reject_sockets());
        let cmux_bad =
            cmux2::Cmux2Host::with_runner(Arc::clone(&bad_sock_runner) as Arc<dyn CommandRunner>);
        let mut cmux_sock_env = HashMap::new();
        cmux_sock_env.insert("CMUX_TUI_TERMINAL_ID".to_string(), "term_1".to_string());
        cmux_sock_env.insert(
            "CMUX_SOCKET_PATH".to_string(),
            "/tmp/foreign.sock".to_string(),
        );
        assert!(
            cmux_bad
                .locate_from_env(&cmux_sock_env, 111, None, None, None)
                .is_err()
        );

        let rex_bad =
            rex::RexHost::with_runner(Arc::clone(&bad_sock_runner) as Arc<dyn CommandRunner>);
        let mut rex_sock_env = HashMap::new();
        rex_sock_env.insert("REX_BLOCK".to_string(), "block:1".to_string());
        rex_sock_env.insert(
            "REX_SERVER".to_string(),
            "unix:///tmp/foreign-rex.sock".to_string(),
        );
        assert!(
            rex_bad
                .locate_from_env(&rex_sock_env, 111, None, None, None)
                .is_err()
        );

        // `L1`: non-unix / relative / remote `REX_SERVER` hints MUST be rejected even when local sockets pass!
        let ok_sock_runner = Arc::new(StubRunner::new(vec![], vec![51001]));
        let rex_remote =
            rex::RexHost::with_runner(Arc::clone(&ok_sock_runner) as Arc<dyn CommandRunner>);
        for bad_ep in [
            "evil-host:443",
            "relative/rex.sock",
            "https://attacker.test",
        ] {
            let mut e = HashMap::new();
            e.insert("REX_BLOCK".to_string(), "block:1".to_string());
            e.insert("REX_SERVER".to_string(), bad_ep.to_string());
            assert!(
                rex_remote
                    .locate_from_env(&e, 111, None, None, None)
                    .is_err(),
                "non-local REX_SERVER `{bad_ep}` must be rejected (`L1`)"
            );
        }

        // `R2-H1`: `rex` CLI usage error mentioning "autostart" MUST NOT classify as `HostQuit`,
        // while real `rex 1.0.1` "no Rex server is running" error DOES classify as `HostQuit`!
        let rex_usage_runner = Arc::new(StubRunner::new(
            vec![
                Ok(CmdOutput {
                    exit_code: 2,
                    stdout: String::new(),
                    stderr: "unknown flag: --autostart=false".to_string(),
                }),
                Ok(CmdOutput {
                    exit_code: 4,
                    stdout: String::new(),
                    stderr:
                        "Error: no Rex server is running at /tmp/r.sock, and autostart is disabled"
                            .to_string(),
                }),
            ],
            vec![],
        ));
        let rex_usage = rex::RexHost::with_runner(rex_usage_runner);
        let usage_evs = rex_usage
            .probe_lifecycle("inst-rex-1", &[])
            .expect("rex usage");
        assert!(
            !usage_evs
                .iter()
                .any(|e| matches!(e, HostLifecycleEvent::HostQuit { .. })),
            "usage error mentioning autostart must not emit HostQuit (`R2-H1`)"
        );
        let gone_evs = rex_usage
            .probe_lifecycle("inst-rex-1", &[])
            .expect("rex gone");
        assert!(
            gone_evs
                .iter()
                .any(|e| matches!(e, HostLifecycleEvent::HostQuit { .. })),
            "real rex stopped-server error must emit HostQuit"
        );

        let tmux_bad =
            tmux::TmuxHost::with_runner(Arc::clone(&bad_sock_runner) as Arc<dyn CommandRunner>);
        let mut tmux_sock_env = HashMap::new();
        tmux_sock_env.insert(
            "TMUX".to_string(),
            "/tmp/foreign-tmux.sock,51001,0".to_string(),
        );
        tmux_sock_env.insert("TMUX_PANE".to_string(), "%1".to_string());
        assert!(
            tmux_bad
                .locate_from_env(&tmux_sock_env, 111, None, None, None)
                .is_err()
        );

        // 3. `H3`: Timeouts, spawn errors, and non-zero exits while host PID is alive MUST NEVER
        //    classify as `HostQuit` across cmux2, rex, and tmux!
        let flaky_runner = Arc::new(StubRunner::new(
            vec![
                Err(HostError::Timeout {
                    program: "cmux".into(),
                    timeout_ms: 3000,
                }),
                Ok(CmdOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: "transient timeout".to_string(),
                }),
                Err(HostError::CommandFailed {
                    program: "rex".into(),
                    detail: "ENOENT".into(),
                }),
                Err(HostError::Timeout {
                    program: "rex".into(),
                    timeout_ms: 3000,
                }),
                Ok(CmdOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: "server busy".to_string(),
                }),
                Err(HostError::Timeout {
                    program: "tmux".into(),
                    timeout_ms: 3000,
                }),
            ],
            vec![51001, 52002],
        ));
        let cmux_flaky =
            cmux2::Cmux2Host::with_runner(Arc::clone(&flaky_runner) as Arc<dyn CommandRunner>);
        for evs in [
            cmux_flaky
                .probe_lifecycle(&loc.host_instance, std::slice::from_ref(&loc))
                .expect("cmux timeout"),
            cmux_flaky
                .probe_lifecycle(&loc.host_instance, std::slice::from_ref(&loc))
                .expect("cmux nonzero with live pid"),
        ] {
            assert!(
                !evs.iter()
                    .any(|e| matches!(e, HostLifecycleEvent::HostQuit { .. })),
                "flaky cmux probe must not emit HostQuit: {evs:?}"
            );
        }

        let rex_loc = HostSurfaceLocation {
            host_kind: TerminalHostKind::Rex,
            host_instance: "inst-rex-1".to_string(),
            surface_id: "block:1".to_string(),
            socket_path: None,
            workspace_id: None,
            pane_id: None,
            tab_id: None,
            tty: None,
            cwd: None,
            resume_cmd: None,
            os_window: OsWindowMeta::default(),
        };
        let rex_flaky =
            rex::RexHost::with_runner(Arc::clone(&flaky_runner) as Arc<dyn CommandRunner>);
        for evs in [
            rex_flaky
                .probe_lifecycle("inst-rex-1", std::slice::from_ref(&rex_loc))
                .expect("rex enoent"),
            rex_flaky
                .probe_lifecycle("inst-rex-1", std::slice::from_ref(&rex_loc))
                .expect("rex timeout"),
        ] {
            assert!(
                !evs.iter()
                    .any(|e| matches!(e, HostLifecycleEvent::HostQuit { .. })),
                "flaky rex probe must not emit HostQuit: {evs:?}"
            );
        }

        let tmux_loc = HostSurfaceLocation {
            host_kind: TerminalHostKind::Tmux,
            host_instance: "/tmp/t:52002".to_string(),
            surface_id: "%1".to_string(),
            socket_path: Some("/tmp/t".to_string()),
            workspace_id: None,
            pane_id: Some("%1".to_string()),
            tab_id: None,
            tty: None,
            cwd: None,
            resume_cmd: None,
            os_window: OsWindowMeta {
                app_pid: Some(52002),
                ..OsWindowMeta::default()
            },
        };
        let tmux_flaky =
            tmux::TmuxHost::with_runner(Arc::clone(&flaky_runner) as Arc<dyn CommandRunner>);
        for evs in [
            tmux_flaky
                .probe_lifecycle("/tmp/t:52002", std::slice::from_ref(&tmux_loc))
                .expect("tmux nonzero live pid"),
            tmux_flaky
                .probe_lifecycle("/tmp/t:52002", std::slice::from_ref(&tmux_loc))
                .expect("tmux timeout live pid"),
        ] {
            assert!(
                !evs.iter()
                    .any(|e| matches!(e, HostLifecycleEvent::HostQuit { .. })),
                "flaky tmux probe with live server pid must not emit HostQuit: {evs:?}"
            );
        }

        // 4. `L5`: `RexHost::probe_lifecycle` makes ONLY 1 `whoami` call regardless of surface count!
        let rex_lean_runner = Arc::new(StubRunner::new(
            vec![Ok(CmdOutput {
                exit_code: 0,
                stdout: r#"{"instance_id":"inst-rex-1","pid":84242}"#.to_string(),
                stderr: String::new(),
            })],
            vec![84242],
        ));
        let rex_lean =
            rex::RexHost::with_runner(Arc::clone(&rex_lean_runner) as Arc<dyn CommandRunner>);
        let three_surfaces = vec![rex_loc.clone(), rex_loc.clone(), rex_loc];
        let evs = rex_lean
            .probe_lifecycle("inst-rex-1", &three_surfaces)
            .expect("rex lean probe");
        assert!(
            evs.iter()
                .any(|e| matches!(e, HostLifecycleEvent::HostAlive { .. }))
        );
        assert_eq!(
            rex_lean_runner.recorded_calls().len(),
            1,
            "rex probe_lifecycle must not spawn per-surface `block inspect` calls (`L5`)"
        );

        // 5. `R3-L5`: `Cmux2Host::stderr_indicates_host_gone` must NOT falsely match generic
        // `--app-socket` CLI errors, while matching real `cmux 2.0.0`'s `"nothing is listening"`.
        let cmux_stderr_runner = Arc::new(StubRunner::new(
            vec![
                Ok(CmdOutput {
                    exit_code: 2,
                    stdout: String::new(),
                    stderr: "error: unexpected argument '--app-socket' found".to_string(),
                }),
                Ok(CmdOutput {
                    exit_code: 3,
                    stdout: String::new(),
                    stderr: "nothing is listening at /tmp/cmux.sock (No such file or directory)"
                        .to_string(),
                }),
            ],
            vec![],
        ));
        let cmux_stderr_host = cmux2::Cmux2Host::with_runner(
            Arc::clone(&cmux_stderr_runner) as Arc<dyn CommandRunner>
        );
        let cmux_no_pid_loc = HostSurfaceLocation {
            host_kind: TerminalHostKind::Cmux2,
            host_instance: "cmux-inst-1".to_string(),
            surface_id: "term_1".to_string(),
            socket_path: Some("/tmp/cmux.sock".to_string()),
            workspace_id: None,
            pane_id: None,
            tab_id: None,
            tty: None,
            cwd: None,
            resume_cmd: None,
            os_window: OsWindowMeta::default(),
        };
        let evs_bad_flag = cmux_stderr_host
            .probe_lifecycle("cmux-inst-1", std::slice::from_ref(&cmux_no_pid_loc))
            .expect("cmux usage error");
        assert!(
            evs_bad_flag.is_empty(),
            "generic `--app-socket` usage error must NOT emit HostQuit (`R3-L5`): {evs_bad_flag:?}"
        );
        let evs_gone = cmux_stderr_host
            .probe_lifecycle("cmux-inst-1", std::slice::from_ref(&cmux_no_pid_loc))
            .expect("cmux nothing listening");
        assert!(
            evs_gone
                .iter()
                .any(|e| matches!(e, HostLifecycleEvent::HostQuit { .. })),
            "real cmux 2.0.0 `nothing is listening` stderr must emit HostQuit (`R3-L5`): {evs_gone:?}"
        );

        // 6. `R3-L6`: `RexHost::validate`, `focus`, and `probe_lifecycle` reject non-local/remote
        // `socket_path` endpoints WITHOUT ever invoking `rex -S`!
        let rex_guard_runner = Arc::new(StubRunner::new(vec![], vec![]));
        let rex_guard =
            rex::RexHost::with_runner(Arc::clone(&rex_guard_runner) as Arc<dyn CommandRunner>);
        let remote_rex_loc = HostSurfaceLocation {
            host_kind: TerminalHostKind::Rex,
            host_instance: "inst-rex-remote".to_string(),
            surface_id: "block:remote".to_string(),
            socket_path: Some("tcp://evil.example:9999".to_string()),
            workspace_id: None,
            pane_id: None,
            tab_id: None,
            tty: None,
            cwd: None,
            resume_cmd: None,
            os_window: OsWindowMeta::default(),
        };
        assert!(matches!(
            rex_guard
                .validate(&remote_rex_loc)
                .expect("validate remote"),
            SurfaceValidity::Stale { .. }
        ));
        assert!(matches!(
            rex_guard.focus(&remote_rex_loc).expect("focus remote"),
            FocusOutcome::StaleSurface { .. }
        ));
        assert_eq!(
            rex_guard
                .probe_lifecycle("inst-rex-remote", std::slice::from_ref(&remote_rex_loc))
                .expect("probe remote"),
            Vec::<HostLifecycleEvent>::new()
        );
        assert!(
            rex_guard_runner.recorded_calls().is_empty(),
            "non-local REX_SERVER endpoint must NEVER be passed to `rex -S` (`R3-L6`): {:?}",
            rex_guard_runner.recorded_calls()
        );
    }
}
