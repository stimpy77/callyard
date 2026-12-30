//! Minimal audited OS primitives: UDS peer credentials (`LOCAL_PEERCRED`/`LOCAL_PEERPID`),
//! strict socket-directory hygiene (`0700`, `O_NOFOLLOW`, `lstat`/`fstat` dev/ino verification),
//! `flock` single-instance locking, and fail-closed positive operator-terminal verification
//! (`ADR-0005`, `ADR-0007`, `ADR-0008`).

use std::env;
use std::ffi::CString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard path ceiling for Callyard Unix domain sockets on POSIX/macOS (`ADR-0005`, headroom
/// under macOS's 104-byte `sun_path` limit).
pub const MAX_SOCKET_PATH_BYTES: usize = 80;

/// Environment variables injected by supported coding-agent harnesses (`ADR-0007`).
const AGENT_ENV_KEYS: &[&str] = &[
    "CLAUDECODE",
    "AI_AGENT",
    "CLAUDE_CODE_SESSION_ID",
    "CODEX_THREAD_ID",
    "CODEX_SANDBOX",
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_CONVERSATION_ID",
    "PI_SESSION_ID",
    "OMP_BASH_SESSION",
    "OPENCODE",
    "OPENCODE_SESSION_ID",
    "DEVIN_PROJECT_DIR",
    "DEVIN_SANDBOX",
    "DEVIN_TRACEPARENT",
    "CHISEL_SESSION_DB",
];

/// Interactive terminal host process basenames accepted as positive operator-terminal ancestry
/// (matches `M1a-03` `INTERACTIVE_TERMINAL_HOSTS` plus supported macOS/POSIX terminal hosts
/// including `rex` — `ADR-0004`, `ADR-0007`, `H-E`).
const INTERACTIVE_TERMINAL_HOSTS: &[&str] = &[
    "tmux",
    "login",
    "sshd",
    "sshd-session",
    "terminal",
    "iterm2",
    "ghostty",
    "cmux",
    "cmux-holder",
    "rex",
    "wezterm",
    "wezterm-gui",
    "alacritty",
    "kitty",
    "warp",
    "rio",
    "zellij",
    "screen",
    "mosh-server",
];

/// Returns `true` if `comm_or_exe` identifies a verified interactive terminal host (`ADR-0007`, `H-E`).
pub fn is_interactive_terminal_host(comm_or_exe: &str) -> bool {
    let base = binary_basename(comm_or_exe);
    INTERACTIVE_TERMINAL_HOSTS.contains(&base.as_str())
        || base.starts_with("tmux:")
        || base.starts_with("cmux-")
}

/// Single node in a process ancestry chain inspected by [`evaluate_ancestry_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AncestryNode {
    pub pid: u32,
    pub ppid: u32,
    pub exe_path: Option<PathBuf>,
    pub comm: String,
    pub args: Option<String>,
}

/// Exact executable basenames recognized as coding-agent harness ancestors (`ADR-0007`).
const AGENT_ANCESTOR_NAMES: &[&str] = &[
    "claude",
    "codex",
    "agy",
    "pi",
    "omp",
    "opencode",
    "antigravity",
    "devin",
];

/// Environment variable prefixes injected by supported coding-agent harnesses (`ADR-0007`, `H-E`).
const AGENT_ENV_PREFIXES: &[&str] = &[
    "CLAUDE_",
    "CLAUDECODE",
    "CODEX_",
    "ANTIGRAVITY_",
    "PI_",
    "OMP_",
    "OPENCODE",
    "DEVIN_",
    "CHISEL_",
];

/// JS/TS runtime wrapper basenames whose command line must be inspected for agent entrypoints (`H-E`).
const SCRIPT_RUNTIME_NAMES: &[&str] = &["node", "bun", "deno", "npx", "tsx"];

/// Command-line tokens identifying coding-agent scripts launched under a JS/TS runtime (`H-E`).
const AGENT_WRAPPER_MARKERS: &[&str] = &[
    "@anthropic-ai/claude",
    "claude-code",
    "/claude",
    "@openai/codex",
    "/codex",
    "antigravity",
    "/agy",
    "pi-coding-agent",
    "@mariozechner/pi",
    "@oh-my-pi",
    "/omp",
    "opencode",
];

/// Static user or terminal-host configuration environment variables that share a harness prefix
/// (for example, `cmux` exports `CLAUDE_CODE_PLUGIN_DIRS` into every human terminal tab so future
/// `claude` runs load its plugin, and users set `CODEX_HOME` / `CLAUDE_CONFIG_DIR` /
/// `PI_CODING_AGENT_DIR` / `OMP_CODING_AGENT_DIR` / `OPENCODE_CONFIG` in shell profiles).
/// These are NEVER active-session runtime markers: real agent sessions are still blocked by
/// process ancestry (`AGENT_ANCESTOR_NAMES` / `AGENT_WRAPPER_MARKERS`), controlling-TTY FD
/// verification, and active runtime session markers (`CLAUDECODE`, `CLAUDE_CODE_SESSION_ID`,
/// `CLAUDE_CODE_ENTRYPOINT`, `CODEX_THREAD_ID`, `CODEX_SANDBOX`, `ANTIGRAVITY_AGENT`,
/// `PI_SESSION_ID`, `OMP_BASH_SESSION`, `OPENCODE`, `DEVIN_PROJECT_DIR`, `CHISEL_SESSION_DB`,
/// `AI_AGENT`).
const NON_SESSION_CONFIG_ENV_KEYS: &[&str] = &[
    "CLAUDE_CODE_PLUGIN_DIRS",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "PI_CODING_AGENT_DIR",
    "OMP_CODING_AGENT_DIR",
    "OMP_AGENT_DIR",
    "OPENCODE_CONFIG",
    "OPENCODE_CONFIG_DIR",
    "OPENCODE_DB",
    "DEVIN_CONFIG_DIR",
    "DEVIN_DATA_DIR",
];

/// Returns `true` if `key` is a known coding-agent environment variable or prefix (`ADR-0007`, `H-E`).
pub fn env_key_is_agent_marker(key: &str) -> bool {
    if NON_SESSION_CONFIG_ENV_KEYS.contains(&key) {
        return false;
    }
    AGENT_ENV_KEYS.contains(&key) || AGENT_ENV_PREFIXES.iter().any(|p| key.starts_with(p))
}

/// Reads the command line for `pid` (used for wrapper inspection & sandbox derivation).
///
/// On macOS, queries `sysctl(CTL_KERN, KERN_PROCARGS2, pid)` directly (~0.004 ms, zero `/bin/ps`
/// subprocesses) so hooks stay well inside the 150 ms budget, falling back to `/bin/ps -o args=`
/// ONLY when the `sysctl` read itself fails (never on parse failure, `Astra L2`).
pub fn process_cmdline(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    if let Ok(bytes) = read_kern_procargs2_bytes(pid) {
        return parse_kern_procargs2_cmdline(&bytes);
    }
    let out = Command::new("/bin/ps")
        .args(["-o", "args=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}
/// Kernel-verified Unix domain socket peer identity (`LOCAL_PEERCRED` + `LOCAL_PEERPID` +
/// macOS `LOCAL_PEERTOKEN` audit token for Companion verification per `ADR-0012`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCreds {
    pub uid: u32,
    pub pid: u32,
    pub audit_token: Option<[u32; 8]>,
}

impl PeerCreds {
    pub const fn new(uid: u32, pid: u32) -> Self {
        Self {
            uid,
            pid,
            audit_token: None,
        }
    }
}

/// Device/inode identity of the verified `0700` runtime socket directory (used to detect
/// `/tmp` cleanup deletion or replacement).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirIdentity {
    pub dev: u64,
    pub ino: u64,
}

/// Outcome of the fail-closed positive operator-terminal predicate (`ADR-0007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorTerminalVerdict {
    pub is_operator_terminal: bool,
    pub reason: String,
    pub ppid: u32,
    pub tty: Option<String>,
}

impl OperatorTerminalVerdict {
    pub fn allowed(ppid: u32, tty: impl Into<String>) -> Self {
        Self {
            is_operator_terminal: true,
            reason: "verified interactive operator terminal".to_string(),
            ppid,
            tty: Some(tty.into()),
        }
    }

    pub fn denied(ppid: u32, reason: impl Into<String>) -> Self {
        Self {
            is_operator_terminal: false,
            reason: reason.into(),
            ppid,
            tty: None,
        }
    }
}

/// Kernel-verified coding-agent identity extracted from a UDS peer's process ancestry and OS
/// environment (used for strict `!`-escape guidance and optional operator-enabled
/// `auth.bang-shell-session-auth` speaking-session binding — NEVER grants operator authority).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAgentIdentity {
    pub harness: String,
    pub root_pid: u32,
    pub native_session_id: Option<String>,
    pub is_subagent: bool,
    /// `true` only when the peer's kernel OS environment was successfully read; bang-shell auth
    /// MUST fail closed when `false` so unreadable environments can never bypass subagent checks
    /// or fall into PID-only authentication (`H2`).
    pub env_readable: bool,
    pub cwd: String,
    pub agy_ls_address: Option<String>,
    pub agy_csrf_token: Option<String>,
}

/// Pluggable operator-terminal and process-identity probe (real OS implementation in
/// production; deterministic mock in unit/failure tests).
pub trait OperatorProbe: Send + Sync {
    fn check_current_process(&self) -> OperatorTerminalVerdict;
    fn check_peer_pid(&self, pid: u32) -> OperatorTerminalVerdict;
    fn is_pid_descendant_of(&self, ancestor_pid: u32, descendant_pid: u32) -> bool;

    /// Inspects a UDS peer's kernel ancestry and OS environment to identify whether it is running
    /// inside a supported coding-agent harness (for actionable `!`-escape guidance and optional
    /// host-level `auth.bang-shell-session-auth` override). Default returns `None` so unit-test
    /// mock probes stay hermetically isolated from the host environment; `OsOperatorProbe`
    /// overrides this to inspect the live kernel process table.
    fn inspect_peer_agent_identity(&self, _pid: u32) -> Option<PeerAgentIdentity> {
        None
    }

    /// Verifies that `pid` is executing the expected harness binary (`claude` / `codex`) (`C2`, `C3`).
    fn verify_harness_executable(&self, pid: u32, harness: &str) -> bool {
        verify_pid_harness_executable(pid, harness)
    }

    /// Verifies that `pid` is executing this exact `callyard` binary (`H1`).
    fn is_self_callyard_binary(&self, pid: u32) -> bool {
        is_pid_self_callyard_binary(pid)
    }

    /// Verifies that a `devin` `hook.sock` peer was spawned directly by `root_pid` (or via a clean
    /// single `sh -c "<callyard> hook devin <event>"` wrapper directly under `root_pid`), rejecting
    /// unsandboxed `exec` script-file / piped-shell smuggling (`M5.5 H1`).
    fn verify_devin_hook_parent(&self, _root_pid: u32, _peer_pid: u32) -> bool {
        true
    }

    /// Verifies that an `agy` `hook.sock` peer was spawned directly by `root_pid` (or via a clean
    /// single `sh -c "<callyard> hook agy <event>"` wrapper directly under `root_pid`), preventing
    /// arbitrary nested scripts from overwriting another conversation's `agy` LS credentials (`M2`).
    fn verify_agy_hook_parent(&self, _root_pid: u32, _peer_pid: u32) -> bool {
        true
    }

    /// Checks whether `pid` is currently alive in the OS process table (`C2`, `H3`).
    fn is_pid_alive(&self, pid: u32) -> bool {
        is_pid_alive(pid)
    }

    /// Returns the OS process start timestamp (Unix epoch seconds) for `pid` to detect PID reuse (`M3-02`).
    fn pid_start_time(&self, pid: u32) -> Option<i64> {
        process_start_time_secs(pid)
    }

    /// Verifies that `pid` is a genuine `callyard` click-to-focus callback spawned directly by
    /// `CallyardNotifier.app` outside `/tmp` with zero coding-agent ancestors (`M4-02`).
    fn is_notifier_callback(&self, pid: u32) -> bool {
        is_pid_notifier_callback(pid)
    }

    /// Statically inspects an installed `CallyardCompanion.app` bundle for enrollment (`ADR-0012` §4).
    fn inspect_companion_bundle(
        &self,
        bundle_path: &Path,
    ) -> Result<crate::companion_auth::StaticCompanionInfo, String> {
        crate::companion_auth::inspect_static_companion_bundle(bundle_path)
    }

    /// Dynamically verifies a connected UDS peer against an enrolled `CallyardCompanion.app` trust
    /// record using `LOCAL_PEERTOKEN` + `SecCodeCheckValidity` + `cdhash` (`ADR-0012` §4).
    fn check_companion_peer(
        &self,
        peer: PeerCreds,
        enrolled: &crate::companion_auth::EnrolledCompanionTrust,
    ) -> Result<crate::companion_auth::VerifiedCompanionPeer, String> {
        crate::companion_auth::verify_dynamic_companion_peer(peer, enrolled)
    }
}

/// Production macOS/POSIX operator-terminal and process-ancestry probe.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsOperatorProbe;

impl OperatorProbe for OsOperatorProbe {
    fn check_current_process(&self) -> OperatorTerminalVerdict {
        verify_current_process_operator_terminal()
    }

    fn check_peer_pid(&self, pid: u32) -> OperatorTerminalVerdict {
        if pid == std::process::id() {
            return verify_current_process_operator_terminal();
        }
        verify_peer_pid_operator_terminal(pid)
    }

    fn is_pid_descendant_of(&self, ancestor_pid: u32, descendant_pid: u32) -> bool {
        is_pid_ancestor_of(ancestor_pid, descendant_pid)
    }

    fn verify_harness_executable(&self, pid: u32, harness: &str) -> bool {
        verify_pid_harness_executable(pid, harness)
    }

    fn is_self_callyard_binary(&self, pid: u32) -> bool {
        is_pid_self_callyard_binary(pid)
    }

    fn verify_devin_hook_parent(&self, root_pid: u32, peer_pid: u32) -> bool {
        verify_pid_devin_hook_parent(root_pid, peer_pid)
    }

    fn verify_agy_hook_parent(&self, root_pid: u32, peer_pid: u32) -> bool {
        verify_pid_direct_hook_parent(root_pid, peer_pid, "agy")
    }

    fn is_pid_alive(&self, pid: u32) -> bool {
        is_pid_alive(pid)
    }

    fn pid_start_time(&self, pid: u32) -> Option<i64> {
        process_start_time_secs(pid)
    }

    fn is_notifier_callback(&self, pid: u32) -> bool {
        is_pid_notifier_callback(pid)
    }

    fn inspect_peer_agent_identity(&self, pid: u32) -> Option<PeerAgentIdentity> {
        inspect_pid_agent_identity(pid)
    }
}

/// Returns current effective UID.
#[allow(unsafe_code)]
pub fn current_euid() -> u32 {
    // SAFETY: `geteuid` is an always-safe POSIX syscall with no pointer arguments.
    unsafe { libc::geteuid() }
}

/// Returns parent PID of the current process.
#[allow(unsafe_code)]
pub fn current_ppid() -> u32 {
    // SAFETY: `getppid` is an always-safe POSIX syscall with no pointer arguments.
    let raw = unsafe { libc::getppid() };
    u32::try_from(raw).unwrap_or(0)
}

/// Current wall-clock Unix epoch seconds.
pub fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// Returns awake monotonic uptime in seconds since OS boot, PAUSING across system sleep (`M3-02`).
///
/// Uses `CLOCK_UPTIME_RAW` on macOS and `CLOCK_MONOTONIC` on Linux (both exclude sleep/suspend).
#[allow(unsafe_code)]
pub fn os_awake_uptime_secs() -> i64 {
    #[cfg(target_os = "macos")]
    const CLOCK_ID: libc::clockid_t = libc::CLOCK_UPTIME_RAW;
    #[cfg(not(target_os = "macos"))]
    const CLOCK_ID: libc::clockid_t = libc::CLOCK_MONOTONIC;

    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid writable `timespec` struct.
    let rc = unsafe { libc::clock_gettime(CLOCK_ID, &raw mut ts) };
    if rc == 0 {
        #[allow(clippy::unnecessary_cast)]
        let secs = ts.tv_sec as i64;
        secs.max(0)
    } else {
        now_epoch_secs()
    }
}

/// Returns the kernel boot session UUID (`kern.bootsessionuuid` on macOS, `/proc/sys/kernel/random/boot_id` on Linux).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn os_boot_id() -> String {
    let name = CString::new("kern.bootsessionuuid").expect("static string");
    let mut buf = [0u8; 128];
    let mut len = buf.len();
    // SAFETY: `name` is NUL-terminated; `buf` and `len` are valid writable buffers.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && len > 0 {
        let slice = &buf[..len.min(buf.len())];
        let trimmed = String::from_utf8_lossy(slice)
            .trim_matches(['\0', '\n', '\r', ' '])
            .to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    Command::new("/usr/sbin/sysctl")
        .args(["-n", "kern.bootsessionuuid"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown-macos-boot".to_string())
}

#[cfg(not(target_os = "macos"))]
pub fn os_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown-posix-boot".to_string())
}

/// Returns the OS boot wall-clock Unix epoch timestamp (`kern.boottime` on macOS) to distinguish
/// actual OS boot time from a delayed user login (`M3-02`, `Codex #8`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn os_boot_epoch_secs() -> i64 {
    let name = CString::new("kern.boottime").expect("static string");
    let mut tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut len = std::mem::size_of::<libc::timeval>();
    // SAFETY: `name` is NUL-terminated; `tv` and `len` are valid writable buffers.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut tv).cast::<libc::c_void>(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && tv.tv_sec > 0 {
        tv.tv_sec
    } else {
        now_epoch_secs().saturating_sub(os_awake_uptime_secs())
    }
}

#[cfg(not(target_os = "macos"))]
pub fn os_boot_epoch_secs() -> i64 {
    now_epoch_secs().saturating_sub(os_awake_uptime_secs())
}

/// Returns the process creation time (Unix epoch seconds) for `pid`, enabling PID-reuse detection
/// across service restarts (`M3-02`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn process_start_time_secs(pid: u32) -> Option<i64> {
    if pid == 0 {
        return None;
    }
    let pid_i32 = i32::try_from(pid).ok()?;
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = i32::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: `info` is valid writable memory of exact size `size`.
    let rc = unsafe {
        libc::proc_pidinfo(
            pid_i32,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast::<libc::c_void>(),
            size,
        )
    };
    if rc == size && info.pbi_start_tvsec > 0 {
        i64::try_from(info.pbi_start_tvsec).ok()
    } else {
        None
    }
}

#[cfg(not(target_os = "macos"))]
pub fn process_start_time_secs(_pid: u32) -> Option<i64> {
    None
}

/// Resolves Callyard's runtime socket directory (`CALLYARD_RUNTIME_DIR` or `/tmp/callyard-<uid>`).
pub fn default_runtime_dir() -> PathBuf {
    if let Ok(custom) = env::var("CALLYARD_RUNTIME_DIR")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    PathBuf::from(format!("/tmp/callyard-{}", current_euid()))
}

/// Resolves Callyard's persistent state directory (`CALLYARD_STATE_DIR` or `~/.local/state/callyard`).
pub fn default_state_dir() -> PathBuf {
    if let Ok(custom) = env::var("CALLYARD_STATE_DIR")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    let home = env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home).join(".local/state/callyard")
}

/// Reads kernel-verified peer UID and PID from an accepted Unix domain socket (`ADR-0008`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCreds> {
    const LOCAL_PEERTOKEN: libc::c_int = 0x006;
    let fd = stream.as_raw_fd();

    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut cred_len = libc::socklen_t::try_from(std::mem::size_of::<libc::xucred>()).unwrap_or(0);
    // SAFETY: `fd` is a live Unix socket descriptor; `cred` and `cred_len` are valid writable buffers.
    let rc_cred = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut cred_len,
        )
    };
    if rc_cred != 0 {
        return Err(io::Error::last_os_error());
    }
    if cred.cr_version != libc::XUCRED_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected xucred version {}", cred.cr_version),
        ));
    }

    let mut pid: libc::pid_t = 0;
    let mut pid_len = libc::socklen_t::try_from(std::mem::size_of::<libc::pid_t>()).unwrap_or(0);
    // SAFETY: `fd` is a live Unix socket descriptor; `pid` and `pid_len` are valid writable buffers.
    let rc_pid = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast::<libc::c_void>(),
            &raw mut pid_len,
        )
    };
    if rc_pid != 0 {
        return Err(io::Error::last_os_error());
    }
    let pid_u32 = u32::try_from(pid).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("negative LOCAL_PEERPID {pid}"),
        )
    })?;

    let mut audit_token = [0u32; 8];
    let mut token_len = libc::socklen_t::try_from(std::mem::size_of::<[u32; 8]>()).unwrap_or(0);
    // SAFETY: `fd` is a live Unix socket descriptor; `audit_token` is a valid 32-byte writable buffer.
    let rc_token = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            LOCAL_PEERTOKEN,
            (&raw mut audit_token).cast::<libc::c_void>(),
            &raw mut token_len,
        )
    };
    let audit_token_opt = if rc_token == 0 && token_len as usize == std::mem::size_of::<[u32; 8]>()
    {
        Some(audit_token)
    } else {
        None
    };

    Ok(PeerCreds {
        uid: cred.cr_uid,
        pid: pid_u32,
        audit_token: audit_token_opt,
    })
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCreds> {
    let fd = stream.as_raw_fd();
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut cred_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `fd` is a live Unix socket descriptor; `cred` and `cred_len` are valid writable buffers.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut cred_len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let pid = u32::try_from(cred.pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative SO_PEERCRED pid"))?;
    Ok(PeerCreds::new(cred.uid, pid))
}

/// Ensures `dir` exists as a safe, owner-only `0700` non-symlink directory verified via
/// `lstat` + `O_NOFOLLOW` open + `fstat` `(dev, ino)` equality (`ADR-0005`).
pub fn ensure_socket_dir(dir: &Path) -> io::Result<DirIdentity> {
    let my_uid = current_euid();

    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing symlinked runtime directory: {}", dir.display()),
                ));
            }
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("runtime path is not a directory: {}", dir.display()),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            match DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(dir)?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "refusing symlinked or non-directory runtime path: {}",
                                dir.display()
                            ),
                        ));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(err) => return Err(err),
    }

    verify_owned_dir_0700(dir, my_uid)
}

/// Checks whether a directory at `dir` still matches its original `(dev, ino)` identity
/// (detects `/tmp` cleanup deletion or directory swap per `ADR-0005`).
pub fn verify_dir_identity(dir: &Path, expected: DirIdentity) -> bool {
    verify_owned_dir_0700(dir, current_euid()).is_ok_and(|id| id == expected)
}

/// Enforces `ADR-0005` & `ADR-0008` mandatory client-side verification of the broker
/// socket path and its `0700` owner-only parent directory before connecting.
pub fn verify_client_endpoint(sock_path: &Path) -> io::Result<()> {
    let byte_len = sock_path.as_os_str().as_bytes().len();
    if byte_len > MAX_SOCKET_PATH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "socket path length {byte_len} exceeds ceiling of {MAX_SOCKET_PATH_BYTES} bytes"
            ),
        ));
    }

    let parent = sock_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path has no parent directory",
        )
    })?;
    let my_uid = current_euid();
    verify_owned_dir_0700(parent, my_uid)?;

    let sock_meta = fs::symlink_metadata(sock_path)?;
    if sock_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing symlinked socket path: {}", sock_path.display()),
        ));
    }
    if !sock_meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("endpoint is not a Unix socket: {}", sock_path.display()),
        ));
    }
    if sock_meta.uid() != my_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("socket owned by UID {}, expected {my_uid}", sock_meta.uid()),
        ));
    }

    Ok(())
}

/// Validates socket path length and removes any stale non-symlink socket file safely.
pub fn prepare_socket_path(sock_path: &Path) -> io::Result<()> {
    let byte_len = sock_path.as_os_str().as_bytes().len();
    if byte_len > MAX_SOCKET_PATH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "socket path length {byte_len} exceeds ceiling of {MAX_SOCKET_PATH_BYTES} bytes"
            ),
        ));
    }
    match fs::symlink_metadata(sock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing symlinked socket path: {}", sock_path.display()),
                ));
            }
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing non-socket file at {}", sock_path.display()),
                ));
            }
            fs::remove_file(sock_path)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    Ok(())
}

/// Acquires an exclusive non-blocking `flock` lock on `lock_path` (`O_NOFOLLOW`, `0600`).
#[allow(unsafe_code)]
pub fn acquire_daemon_lock(lock_path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)?;

    let fd = file.as_raw_fd();
    // SAFETY: `fd` is a valid open file descriptor owned by `file`.
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

#[allow(unsafe_code)]
fn verify_owned_dir_0700(dir: &Path, expected_uid: u32) -> io::Result<DirIdentity> {
    let lstat_meta = fs::symlink_metadata(dir)?;
    if lstat_meta.file_type().is_symlink() || !lstat_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "runtime dir must be a real non-symlink directory: {}",
                dir.display()
            ),
        ));
    }

    let c_path = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in directory path"))?;

    // SAFETY: `c_path` is a valid NUL-terminated path string; descriptor is closed before return.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open directory fd; `st` is valid writable memory.
    let fstat_rc = unsafe { libc::fstat(fd, &raw mut st) };
    let fstat_err = if fstat_rc != 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: closing the open fd unconditionally to avoid descriptor leaks.
    unsafe {
        libc::close(fd);
    }
    if let Some(err) = fstat_err {
        return Err(err);
    }

    let fstat_dev = u64::try_from(st.st_dev).unwrap_or(0);
    let fstat_ino = st.st_ino;
    if fstat_dev != lstat_meta.dev() || fstat_ino != lstat_meta.ino() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "directory changed between lstat and O_NOFOLLOW open: {}",
                dir.display()
            ),
        ));
    }
    if st.st_uid != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "runtime directory owned by UID {}, expected {expected_uid}",
                st.st_uid
            ),
        ));
    }
    let perms = u32::from(st.st_mode) & 0o777;
    if perms != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "runtime directory permissions are {perms:04o}, expected 0700: {}",
                dir.display()
            ),
        ));
    }

    Ok(DirIdentity {
        dev: fstat_dev,
        ino: fstat_ino,
    })
}

/// Sets socket file permissions to `0600` (owner-only).
pub fn restrict_socket_permissions(sock_path: &Path) -> io::Result<()> {
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))
}

/// Checks whether the current process is attached to an interactive human operator terminal
/// (`ADR-0007`: `isatty(0) && isatty(1) && has_ctty && ppid != 1 && ancestry_complete && !agent_env && !agent_ancestor`).
#[allow(unsafe_code)]
fn verify_current_process_operator_terminal() -> OperatorTerminalVerdict {
    let ppid = current_ppid();
    if ppid <= 1 {
        return OperatorTerminalVerdict::denied(ppid, "detached process (ppid == 1) refused");
    }

    // SAFETY: `isatty` is a pure POSIX query on standard file descriptors 0 and 1.
    let stdin_tty = unsafe { libc::isatty(0) } == 1;
    let stdout_tty = unsafe { libc::isatty(1) } == 1;
    if !stdin_tty || !stdout_tty {
        return OperatorTerminalVerdict::denied(
            ppid,
            "stdin and stdout must both be interactive TTYs",
        );
    }

    let c_tty = CString::new("/dev/tty").expect("static string");
    // SAFETY: opening `/dev/tty` read-only tests controlling terminal presence; closed immediately.
    let tty_fd = unsafe { libc::open(c_tty.as_ptr(), libc::O_RDONLY | libc::O_NOCTTY) };
    if tty_fd < 0 {
        return OperatorTerminalVerdict::denied(
            ppid,
            "process has no controlling terminal (/dev/tty)",
        );
    }
    unsafe {
        libc::close(tty_fd);
    }

    let mut env_count = 0usize;
    for (key, _) in env::vars_os() {
        env_count += 1;
        if let Some(k) = key.to_str()
            && env_key_is_agent_marker(k)
        {
            return OperatorTerminalVerdict::denied(
                ppid,
                format!("agent environment variable `{k}` present"),
            );
        }
    }
    if env_count == 0 {
        return OperatorTerminalVerdict::denied(
            ppid,
            "current process environment is empty (fail-closed)",
        );
    }

    let my_pid = std::process::id();
    match collect_ancestry_nodes(my_pid).and_then(|nodes| evaluate_ancestry_chain(&nodes)) {
        Ok(_host) => OperatorTerminalVerdict::allowed(ppid, "/dev/tty"),
        Err(reason) => OperatorTerminalVerdict::denied(ppid, reason),
    }
}

/// Server-side fail-closed operator-terminal verification for a peer UDS client PID (`ADR-0007`, `H-E`, `L1`).
fn verify_peer_pid_operator_terminal(peer_pid: u32) -> OperatorTerminalVerdict {
    // Reject the Companion executable on the `OutsideTerminal` path even if launched from a
    // terminal with stdio attached (`L1`): Companion MUST authenticate via enrolled LaunchServices
    // `OperatorSurface::Companion` so it can never bypass the Companion allowlist or revocation!
    if let Some(exe) = process_executable_path(peer_pid) {
        let exe_str = exe.to_string_lossy();
        let exe_name = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if exe_name == "callyard-companion" || exe_str.contains("CallyardCompanion.app/") {
            return OperatorTerminalVerdict::denied(
                process_parent_pid(peer_pid).unwrap_or(0),
                "CallyardCompanion executable cannot authenticate as OutsideTerminal; use enrolled LaunchServices Companion auth",
            );
        }
    }
    let Some((parent_pid, tty, _comm)) = ps_pid_info(peer_pid) else {
        return OperatorTerminalVerdict::denied(0, "failed to inspect peer process via ps");
    };
    if parent_pid <= 1 {
        return OperatorTerminalVerdict::denied(
            parent_pid,
            "detached peer process (ppid == 1) refused",
        );
    }
    if tty.is_empty() || tty == "??" || tty == "?" || tty == "-" {
        return OperatorTerminalVerdict::denied(parent_pid, "peer process has no controlling TTY");
    }

    // Verify peer OS environment (strictly separated from argv via `ps ww` vs `ps eww`) is
    // inspectable, non-empty, and has zero agent env markers (`ADR-0007`, `H-E`).
    match check_pid_env_clean(peer_pid) {
        Ok(()) => {}
        Err(reason) => return OperatorTerminalVerdict::denied(parent_pid, reason),
    }

    // Verify FD 0 and FD 1 both resolve to the controlling `/dev/<tty>` via `/usr/sbin/lsof`.
    let expected_dev = if tty.starts_with("/dev/") {
        tty.clone()
    } else {
        format!("/dev/{tty}")
    };
    if !verify_pid_fds_match_tty(peer_pid, &expected_dev) {
        return OperatorTerminalVerdict::denied(
            parent_pid,
            format!("peer stdin/stdout FDs do not both match controlling TTY `{expected_dev}`"),
        );
    }

    // Walk complete ancestry to PID 1, failing closed on any agent binary/wrapper, unreadable
    // runtime args, or missing verified interactive terminal host (`ADR-0004`, `ADR-0007`, `H-E`).
    match collect_ancestry_nodes(peer_pid).and_then(|nodes| evaluate_ancestry_chain(&nodes)) {
        Ok(_host) => OperatorTerminalVerdict::allowed(parent_pid, expected_dev),
        Err(reason) => OperatorTerminalVerdict::denied(parent_pid, reason),
    }
}

fn ps_pid_info(target_pid: u32) -> Option<(u32, String, String)> {
    let out = Command::new("/bin/ps")
        .args(["-o", "ppid=,tty=,comm=", "-p", &target_pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let parent_pid: u32 = parts.next()?.parse().ok()?;
    let tty = parts.next()?.to_string();
    let comm = parts.collect::<Vec<_>>().join(" ");
    Some((parent_pid, tty, comm))
}

/// Extracts ONLY OS environment variable keys from paired `ps ww -p <pid>` (argv only) and
/// `ps eww -p <pid>` (argv + env) outputs so assignment-shaped CLI arguments (like
/// `callyard send @codex "CODEX_HOME=/x"`) are NEVER mistaken for OS environment variables,
/// while empty/unavailable/redacted environments fail closed (`M1a-03`, `H-E`).
pub fn parse_ps_ww_eww_env_keys(ww_stdout: &str, eww_stdout: &str) -> Result<Vec<String>, String> {
    fn extract_command_col(raw: &str, label: &str) -> Result<String, String> {
        let lines: Vec<&str> = raw.lines().collect();
        if lines.len() < 2 {
            return Err(format!("{label} missing data line"));
        }
        let body = lines[1..].join("\n");
        let mut iter = body.split_whitespace();
        // Standard `ps ww` columns: PID TT STAT TIME COMMAND...
        for _ in 0..4 {
            if iter.next().is_none() {
                return Err(format!("{label} unparseable header/columns"));
            }
        }
        // Locate exact byte offset of the 5th column (COMMAND) preserving internal spacing.
        let mut seen = 0usize;
        let mut in_word = false;
        let mut cmd_start = None;
        for (idx, ch) in body.char_indices() {
            if ch.is_whitespace() {
                in_word = false;
            } else if !in_word {
                seen += 1;
                in_word = true;
                if seen == 5 {
                    cmd_start = Some(idx);
                    break;
                }
            }
        }
        let Some(start) = cmd_start else {
            return Err(format!("{label} missing COMMAND column"));
        };
        Ok(body[start..].to_string())
    }

    let argv_only = extract_command_col(ww_stdout, "ps ww")?;
    let argv_plus_env = extract_command_col(eww_stdout, "ps eww")?;
    let Some(raw_env_suffix) = argv_plus_env.strip_prefix(&argv_only) else {
        return Err("ps eww command prefix does not match ps ww argv".to_string());
    };
    if !raw_env_suffix.is_empty()
        && !raw_env_suffix
            .chars()
            .next()
            .is_some_and(char::is_whitespace)
    {
        return Err("ps ww/eww argv boundary mismatch".to_string());
    }
    let env_suffix = raw_env_suffix.trim();
    if env_suffix.is_empty() {
        return Err("peer environment unavailable, empty, or redacted".to_string());
    }

    let mut keys = Vec::new();
    for tok in env_suffix.split_whitespace() {
        if let Some((key, _val)) = tok.split_once('=')
            && !key.is_empty()
            && key
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            keys.push(key.to_string());
        }
    }
    if keys.is_empty() {
        return Err("peer environment unavailable, empty, or redacted".to_string());
    }
    Ok(keys)
}

pub(crate) fn check_pid_env_clean(pid: u32) -> Result<(), String> {
    let pid_str = pid.to_string();
    let ww = Command::new("/bin/ps")
        .args(["ww", "-p", &pid_str])
        .output()
        .map_err(|e| format!("failed to run ps ww: {e}"))?;
    if !ww.status.success() {
        return Err("ps ww failed for peer PID".to_string());
    }
    let eww = Command::new("/bin/ps")
        .args(["eww", "-p", &pid_str])
        .output()
        .map_err(|e| format!("failed to run ps eww: {e}"))?;
    if !eww.status.success() {
        return Err("ps eww failed for peer PID".to_string());
    }
    let keys = parse_ps_ww_eww_env_keys(
        &String::from_utf8_lossy(&ww.stdout),
        &String::from_utf8_lossy(&eww.stdout),
    )?;
    for key in keys {
        if env_key_is_agent_marker(&key) {
            return Err(format!(
                "agent environment variable `{key}` present in peer"
            ));
        }
    }
    Ok(())
}

fn verify_pid_fds_match_tty(pid: u32, expected_dev: &str) -> bool {
    let Ok(out) = Command::new("/usr/sbin/lsof")
        .args(["-a", "-p", &pid.to_string(), "-d", "0,1", "-Fn"])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let mut fd0_ok = false;
    let mut fd1_ok = false;
    let mut current_fd: Option<&str> = None;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(fd) = line.strip_prefix('f') {
            current_fd = Some(fd);
        } else if let Some(name) = line.strip_prefix('n') {
            if name == expected_dev {
                match current_fd {
                    Some("0") => fd0_ok = true,
                    Some("1") => fd1_ok = true,
                    _ => {}
                }
            }
        }
    }
    fd0_ok && fd1_ok
}

pub(crate) fn collect_ancestry_nodes(start_pid: u32) -> Result<Vec<AncestryNode>, String> {
    let mut nodes = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut cur = start_pid;
    for _ in 0..64 {
        if !seen.insert(cur) {
            return Err("cyclic process ancestry".to_string());
        }
        let exe = process_executable_path(cur);
        let (ppid, ps_comm) = if let Some(p) = process_parent_pid(cur) {
            let c = exe
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned())
                .or_else(|| ps_pid_info(cur).map(|(_, _, comm)| comm))
                .unwrap_or_default();
            (p, c)
        } else {
            let Some((p, _tty, comm)) = ps_pid_info(cur) else {
                return Err(format!("incomplete process ancestry at PID {cur}"));
            };
            (p, comm)
        };
        if ps_comm.trim().is_empty() && exe.is_none() {
            return Err(format!("empty process comm at PID {cur}"));
        }
        let base = exe
            .as_deref()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .map_or_else(
                || binary_basename(&ps_comm),
                |s| s.trim_start_matches('-').to_ascii_lowercase(),
            );
        let args = if SCRIPT_RUNTIME_NAMES.contains(&base.as_str()) {
            process_cmdline(cur)
        } else {
            None
        };
        nodes.push(AncestryNode {
            pid: cur,
            ppid,
            exe_path: exe,
            comm: ps_comm,
            args,
        });
        if ppid <= 1 {
            return Ok(nodes);
        }
        cur = ppid;
    }
    Err("process ancestry exceeded 64 hops".to_string())
}

/// Pure, deterministic operator-terminal ancestry evaluator shared by both
/// `verify_current_process_operator_terminal` and `verify_peer_pid_operator_terminal`
/// (`ADR-0004`, `ADR-0007`, `H-E`).
///
/// Requires ALL of:
/// 1. Complete, acyclic ancestry chain terminating at `ppid == 1` with at least one ancestor.
/// 2. Zero agent binaries or script-runtime agent wrappers anywhere in caller or ancestors.
/// 3. Fail-closed rejection whenever a `node`/`bun`/`deno`/`npx`/`tsx` process's command line
///    is unavailable (`args == None`).
/// 4. Positive proof of at least one verified interactive terminal host (`tmux`, `login`, `sshd`,
///    `Terminal`, `iTerm2`, `Ghostty`, `cmux`, `cmux-holder`, `rex`, `WezTerm`, `Alacritty`,
///    `Kitty`, etc.) in the ancestor chain (`idx >= 1`), blocking detached `script`/PTY escapes!
pub fn evaluate_ancestry_chain(nodes: &[AncestryNode]) -> Result<String, String> {
    if nodes.len() < 2 {
        return Err("incomplete process ancestry (missing parent chain)".to_string());
    }
    let mut seen = std::collections::HashSet::new();
    let mut terminal_host: Option<String> = None;

    for (idx, node) in nodes.iter().enumerate() {
        if !seen.insert(node.pid) {
            return Err("cyclic process ancestry".to_string());
        }
        let base = node
            .exe_path
            .as_deref()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .map_or_else(
                || binary_basename(&node.comm),
                |s| s.trim_start_matches('-').to_ascii_lowercase(),
            );

        if SCRIPT_RUNTIME_NAMES.contains(&base.as_str())
            && node.args.as_deref().map_or("", str::trim).is_empty()
        {
            return Err(format!(
                "unable to inspect command line for script-runtime process `{base}` (pid {})",
                node.pid
            ));
        }

        if let Some(agent) = classify_agent_process_path_and_args(
            node.exe_path.as_deref(),
            &node.comm,
            node.args.as_deref(),
        ) {
            return Err(format!(
                "agent process `{agent}` detected in process ancestry"
            ));
        }

        if idx >= 1
            && terminal_host.is_none()
            && (is_interactive_terminal_host(&base) || is_interactive_terminal_host(&node.comm))
        {
            terminal_host = Some(base);
        }
    }

    let last = nodes.last().expect("len >= 2");
    if last.ppid != 1 {
        return Err(format!(
            "process ancestry did not terminate at PID 1 (ended at ppid {})",
            last.ppid
        ));
    }

    terminal_host
        .ok_or_else(|| "no verified interactive terminal host in process ancestry".to_string())
}

/// Classifies whether a process executable path, comm name, or JS/TS runtime command line
/// belongs to a supported coding-agent harness (`ADR-0007`, `H-E`).
///
/// Unified with [`verify_harness_executable_path`] so no process can simultaneously qualify as
/// a genuine harness binary for hooks while evading the operator-terminal agent-ancestor check!
pub fn classify_agent_process_path_and_args(
    exe_path: Option<&Path>,
    comm: &str,
    args: Option<&str>,
) -> Option<String> {
    if let Some(path) = exe_path {
        for &h in AGENT_ANCESTOR_NAMES {
            if verify_harness_executable_path(path, h) {
                return Some(h.to_string());
            }
        }
    }

    let base = exe_path
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .map_or_else(
            || binary_basename(comm),
            |s| s.trim_start_matches('-').to_ascii_lowercase(),
        );
    let stem = base.strip_suffix(".exe").unwrap_or(&base);

    for &h in AGENT_ANCESTOR_NAMES {
        if stem == h
            || stem.starts_with(&format!("{h}-"))
            || is_harness_backup_or_versioned_stem(stem, h)
        {
            return Some(h.to_string());
        }
    }

    if SCRIPT_RUNTIME_NAMES.contains(&base.as_str())
        && let Some(cmdline) = args
    {
        let lower_args = cmdline.to_ascii_lowercase();
        for tok in lower_args.split_whitespace() {
            let trimmed = tok.trim_matches(|c| c == '"' || c == '\'');
            let tok_base = binary_basename(trimmed);
            if AGENT_ANCESTOR_NAMES.contains(&tok_base.as_str()) {
                return Some(format!("{base}:{tok_base}"));
            }
            for &marker in AGENT_WRAPPER_MARKERS {
                if trimmed.contains(marker) {
                    return Some(format!("{base}:{marker}"));
                }
            }
        }
    }

    None
}

/// Returns the resolved executable path of `pid` using kernel `proc_pidpath`, preserving the OS
/// error (e.g. `ENOENT` when a long-running process's binary on disk was replaced).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn process_executable_path_result(pid: u32) -> io::Result<PathBuf> {
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
    if pid == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "pid 0"));
    }
    let raw_pid = libc::c_int::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pid overflow"))?;
    let mut buf = [0u8; PROC_PIDPATHINFO_MAXSIZE];
    // SAFETY: `buf` is a valid writable stack buffer with exact capacity passed to `proc_pidpath`.
    let ret = unsafe {
        libc::proc_pidpath(
            raw_pid,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            u32::try_from(buf.len()).unwrap_or(4096),
        )
    };
    if ret <= 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(0) {
            return Err(io::Error::other("proc_pidpath returned 0"));
        }
        return Err(err);
    }
    let len = usize::try_from(ret).unwrap_or(0).min(buf.len());
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..len])))
}

#[cfg(target_os = "linux")]
pub fn process_executable_path_result(pid: u32) -> io::Result<PathBuf> {
    if pid == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "pid 0"));
    }
    fs::read_link(format!("/proc/{pid}/exe"))
}

/// Returns the resolved executable path of `pid` using kernel `proc_pidpath` (zero subprocesses).
pub fn process_executable_path(pid: u32) -> Option<PathBuf> {
    process_executable_path_result(pid).ok()
}

/// Reads raw `sysctl(CTL_KERN, KERN_PROCARGS2, pid)` bytes from the macOS kernel.
///
/// Retries once with the exact probed `size` if adding 4 KiB headroom exceeds XNU's `ARG_MAX`
/// (`EINVAL`, `Astra L1`).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn read_kern_procargs2_bytes(pid: u32) -> Result<Vec<u8>, ()> {
    let pid_i32 = i32::try_from(pid).map_err(|_| ())?;
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid_i32];
    let mut size: libc::size_t = 0;
    // SAFETY: Querying buffer size with null output pointer per macOS `sysctl(3)`.
    let rc_size = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc_size != 0 || size < 4 {
        return Err(());
    }
    let mut read_exact_or_padded = |cap: usize| -> Result<Vec<u8>, i32> {
        let mut buf = vec![0u8; cap];
        let mut out_size = buf.len();
        // SAFETY: `buf` has writable capacity `out_size` bytes.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                &raw mut out_size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && out_size >= 4 {
            buf.truncate(out_size);
            Ok(buf)
        } else {
            Err(io::Error::last_os_error().raw_os_error().unwrap_or(0))
        }
    };
    let padded = size.saturating_add(4096).min(2 * 1024 * 1024);
    match read_exact_or_padded(padded) {
        Ok(buf) => Ok(buf),
        Err(libc::EINVAL) if padded > size => read_exact_or_padded(size).map_err(|_| ()),
        Err(_) => Err(()),
    }
}

/// Reads a peer PID's OS environment `(key, value)` pairs directly from the macOS kernel via
/// `sysctl(CTL_KERN, KERN_PROCARGS2, pid)` (zero `/bin/ps` subprocesses, immune to argv spoofing).
#[cfg(target_os = "macos")]
fn read_pid_env_map(pid: u32) -> Option<std::collections::HashMap<String, String>> {
    let buf = read_kern_procargs2_bytes(pid).ok()?;
    parse_kern_procargs2_env_map(&buf)
}

/// Parses `argv[0..argc]` joined by spaces from a macOS `KERN_PROCARGS2` buffer.
///
/// Uses alignment-bounded NUL padding after `exec_path` so an empty `argv[0]` never shifts
/// `envp[0]` into `cmdline` (`Astra M1`), and fails closed (`None`) if the buffer is truncated
/// before all `argc` NUL-terminated arguments are read (`Astra M2`).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_kern_procargs2_cmdline(data: &[u8]) -> Option<String> {
    if data.len() < 4 {
        return None;
    }
    let argc = i32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
    if argc <= 0 {
        return None;
    }
    let argc_usize = usize::try_from(argc).ok()?;
    let mut idx = 4usize;
    while idx < data.len() && data[idx] != 0 {
        idx += 1;
    }
    if idx >= data.len() {
        return None;
    }
    idx += 1;
    let ptr_align = std::mem::size_of::<usize>();
    let exec_len_with_nul = idx.saturating_sub(4);
    let aligned_end = 4 + exec_len_with_nul.div_ceil(ptr_align) * ptr_align;
    while idx < data.len() && idx < aligned_end && data[idx] == 0 {
        idx += 1;
    }
    let mut tokens = Vec::with_capacity(argc_usize.min(64));
    for _ in 0..argc_usize {
        if idx >= data.len() {
            return None;
        }
        let start = idx;
        while idx < data.len() && data[idx] != 0 {
            idx += 1;
        }
        // Require explicit NUL terminator for every argument so truncated buffers fail closed.
        if idx >= data.len() {
            return None;
        }
        tokens.push(String::from_utf8_lossy(&data[start..idx]).into_owned());
        idx += 1;
    }
    let joined = tokens.join(" ");
    let trimmed = joined.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

#[cfg(not(target_os = "macos"))]
fn read_pid_env_map(pid: u32) -> Option<std::collections::HashMap<String, String>> {
    let raw = fs::read(format!("/proc/{pid}/environ")).ok()?;
    let mut map = std::collections::HashMap::new();
    for entry in raw.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(entry);
        if let Some((k, v)) = s.split_once('=')
            && !k.is_empty()
        {
            map.insert(k.to_string(), v.to_string());
        }
    }
    (!map.is_empty()).then_some(map)
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_kern_procargs2_env_map(
    data: &[u8],
) -> Option<std::collections::HashMap<String, String>> {
    if data.len() < 4 {
        return None;
    }
    let argc = i32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
    if argc <= 0 {
        return None;
    }
    let mut idx = 4usize;
    while idx < data.len() && data[idx] != 0 {
        idx += 1;
    }
    if idx >= data.len() {
        return None;
    }
    idx += 1;
    let ptr_align = std::mem::size_of::<usize>();
    let exec_len_with_nul = idx.saturating_sub(4);
    let aligned_end = 4 + exec_len_with_nul.div_ceil(ptr_align) * ptr_align;
    while idx < data.len() && idx < aligned_end && data[idx] == 0 {
        idx += 1;
    }
    for _ in 0..argc {
        while idx < data.len() && data[idx] != 0 {
            idx += 1;
        }
        if idx < data.len() {
            idx += 1;
        }
    }
    let mut map = std::collections::HashMap::new();
    while idx < data.len() {
        if data[idx] == 0 {
            idx += 1;
            continue;
        }
        let start = idx;
        while idx < data.len() && data[idx] != 0 {
            idx += 1;
        }
        let entry = String::from_utf8_lossy(&data[start..idx]);
        if idx < data.len() {
            idx += 1;
        }
        if let Some((k, v)) = entry.split_once('=')
            && !k.is_empty()
        {
            map.insert(k.to_string(), v.to_string());
        }
    }
    (!map.is_empty()).then_some(map)
}

/// Inspects `pid`'s kernel process ancestry and OS environment to identify a genuine coding-agent
/// harness ancestor and its session metadata (never trusting CLI flags or self-reported claims).
fn extract_harness_env_identity(
    harness: &str,
    env_map: &std::collections::HashMap<String, String>,
) -> (Option<String>, bool, Option<String>, Option<String>) {
    let non_empty = |k: &str| {
        env_map
            .get(k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let truthy_marker = |keys: &[&str]| {
        keys.iter().any(|k| {
            non_empty(k).is_some_and(|v| {
                !v.eq_ignore_ascii_case("0")
                    && !v.eq_ignore_ascii_case("false")
                    && !v.eq_ignore_ascii_case("no")
            })
        })
    };
    match harness {
        "agy" => {
            let cid = non_empty("ANTIGRAVITY_CONVERSATION_ID");
            let root_cid_env = non_empty("ANTIGRAVITY_ROOT_CONVERSATION_ID");
            let meta_root_cid = non_empty("ANTIGRAVITY_SOURCE_METADATA").and_then(|raw| {
                serde_json::from_str::<serde_json::Value>(&raw)
                    .ok()
                    .and_then(|v| {
                        v.get("rootConversationId")
                            .or_else(|| v.get("root_conversation_id"))
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string)
                    })
            });
            // Fail closed per `ADR-0009`: require a positive matching root conversation ID from
            // `ANTIGRAVITY_SOURCE_METADATA` and/or `ANTIGRAVITY_ROOT_CONVERSATION_ID`, and reject
            // if missing or if either disagrees with `ANTIGRAVITY_CONVERSATION_ID`.
            let verified_root = match (&cid, &root_cid_env, &meta_root_cid) {
                (Some(c), Some(r), Some(m)) => r == c && m == c,
                (Some(c), Some(r), None) => r == c,
                (Some(c), None, Some(m)) => m == c,
                _ => false,
            };
            (
                cid,
                !verified_root,
                non_empty("ANTIGRAVITY_LS_ADDRESS"),
                non_empty("ANTIGRAVITY_CSRF_TOKEN"),
            )
        }
        "claude" => (
            non_empty("CLAUDE_CODE_SESSION_ID"),
            truthy_marker(&[
                "CLAUDE_CODE_SUBAGENT",
                "CLAUDE_SUBAGENT_ID",
                "CLAUDE_CODE_AGENT_ID",
            ]),
            None,
            None,
        ),
        "codex" => (
            non_empty("CODEX_THREAD_ID"),
            truthy_marker(&["CODEX_SUBAGENT"]),
            None,
            None,
        ),
        "pi" | "omp" => (
            non_empty("PI_SESSION_ID"),
            truthy_marker(&["PI_SUBAGENT", "OMP_SUBAGENT"]),
            None,
            None,
        ),
        "opencode" => (
            non_empty("OPENCODE_SESSION_ID"),
            truthy_marker(&["OPENCODE_SUBAGENT", "OPENCODE_PARENT_SESSION_ID"]),
            None,
            None,
        ),
        "devin" => (
            non_empty("DEVIN_SESSION_ID"),
            truthy_marker(&["DEVIN_SUBAGENT"]),
            None,
            None,
        ),
        _ => (None, false, None, None),
    }
}

pub fn inspect_pid_agent_identity(pid: u32) -> Option<PeerAgentIdentity> {
    let nodes = collect_ancestry_nodes(pid).ok()?;
    let (env_map, env_readable) = match read_pid_env_map(pid) {
        Some(m) => (m, true),
        None => (std::collections::HashMap::new(), false),
    };

    // Walk from immediate parent upward to locate the closest verified harness root binary.
    let mut matched_harness: Option<(String, u32)> = None;
    for node in nodes.iter().skip(1) {
        for candidate in ["agy", "claude", "codex", "devin", "omp", "pi", "opencode"] {
            if verify_pid_harness_executable(node.pid, candidate) {
                // Disambiguate `omp` vs `pi` via `OMP_BASH_SESSION` when both share node runtime.
                let canonical = if candidate == "pi" && env_map.contains_key("OMP_BASH_SESSION") {
                    "omp"
                } else {
                    candidate
                };
                matched_harness = Some((canonical.to_string(), node.pid));
                break;
            }
        }
        if matched_harness.is_some() {
            break;
        }
    }

    let (harness, root_pid) = matched_harness?;
    let (native_session_id, is_subagent, agy_ls_address, agy_csrf_token) = if env_readable {
        extract_harness_env_identity(&harness, &env_map)
    } else {
        (None, false, None, None)
    };
    let cwd = env_map
        .get("PWD")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/".to_string());

    Some(PeerAgentIdentity {
        harness,
        root_pid,
        native_session_id,
        is_subagent,
        env_readable,
        cwd,
        agy_ls_address,
        agy_csrf_token,
    })
}

/// Returns the parent PID of `pid` via macOS `proc_pidinfo(PROC_PIDTBSDINFO)` (zero subprocesses).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn process_parent_pid(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    let raw_pid = libc::c_int::try_from(pid).ok()?;
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: `info` is a properly sized writable `proc_bsdinfo` struct for `PROC_PIDTBSDINFO`.
    let ret = unsafe {
        libc::proc_pidinfo(
            raw_pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast::<libc::c_void>(),
            size,
        )
    };
    if ret < size {
        return None;
    }
    Some(info.pbi_ppid)
}

#[cfg(not(target_os = "macos"))]
pub fn process_parent_pid(pid: u32) -> Option<u32> {
    ps_pid_info(pid).map(|(ppid, _, _)| ppid)
}

/// Returns `true` iff `pid` currently exists in the OS process table (`kill(pid, 0)`).
#[allow(unsafe_code)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(raw) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: `kill(pid, 0)` checks process existence without delivering any signal.
    let rc = unsafe { libc::kill(raw, 0) };
    if rc == 0 {
        return true;
    }
    matches!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM))
}

/// Checks whether an executable path corresponds to a genuine installed harness binary
/// (rejecting `/tmp`-staged impersonators and non-harness interpreters like `sh`/`python3`/`curl`).
/// Recognizes in-place self-updater backup/versioned binary filenames such as
/// `agy.1798626404853268000.old`, `agy.old`, `claude.2.1.358.bak`, or `codex.0.180.0` so
/// long-running harness sessions stay verified (and remain blocked from spoofing operator
/// terminals) after a background auto-update renames the running executable on disk.
///
/// Strictly rejects script extensions (`.sh`, `.py`, `.js`), arbitrary suffixes, and empty/double-dot
/// segments (`agy..old`).
fn is_harness_backup_or_versioned_stem(lower_stem: &str, lower_harness: &str) -> bool {
    let Some(rest) = lower_stem.strip_prefix(&format!("{lower_harness}.")) else {
        return false;
    };
    if rest == "old" || rest == "bak" {
        return true;
    }
    let valid_numeric_dotted = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && !s.ends_with('.')
            && !s.contains("..")
            && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    };
    if let Some(mid) = rest
        .strip_suffix(".old")
        .or_else(|| rest.strip_suffix(".bak"))
    {
        return valid_numeric_dotted(mid);
    }
    valid_numeric_dotted(rest)
}

pub fn verify_harness_executable_path(path: &Path, harness: &str) -> bool {
    let lower_harness = harness.to_ascii_lowercase();
    let path_str = path.to_string_lossy();
    if is_temp_dir_path(&path_str) {
        return false;
    }
    let Some(base) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower_base = base.to_ascii_lowercase();
    let lower_stem = lower_base.strip_suffix(".exe").unwrap_or(&lower_base);
    if lower_stem == lower_harness
        || lower_stem.starts_with(&format!("{lower_harness}-"))
        || is_harness_backup_or_versioned_stem(lower_stem, &lower_harness)
    {
        return true;
    }
    if lower_harness == "claude"
        && path_str.contains("/claude/versions/")
        && lower_base
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
    {
        return true;
    }
    false
}

fn is_temp_dir_path(path_str: &str) -> bool {
    path_str.starts_with("/tmp/")
        || path_str.starts_with("/private/tmp/")
        || path_str.starts_with("/var/tmp/")
        || path_str.starts_with("/private/var/tmp/")
        || path_str.starts_with("/var/folders/")
        || path_str.starts_with("/private/var/folders/")
}

/// Verifies an executable path plus optional script-runtime command line (`node`/`bun`/`deno`)
/// against a genuine installed harness binary or package (`C2`, `C3`, `M5`, `O-M2`).
///
/// Rejects any `/tmp`, `/var/tmp`, or macOS `/var/folders` staged binary or script path.
/// Note on Node-hosted `pi`: `pi` sets `process.title = "pi"`, which overwrites macOS
/// `KERN_PROCARGS2` argv with single-token `"pi"` while `proc_pidpath` remains the non-temp
/// `node` executable; per `ADR-0004`, unsandboxed `pi` runs are explicitly labeled
/// `no OS isolation boundary (best-effort)` (not OS-isolated against hostile same-UID scripts).
pub fn verify_harness_executable_and_args(path: &Path, args: Option<&str>, harness: &str) -> bool {
    if verify_harness_executable_path(path, harness) {
        return true;
    }
    let path_str = path.to_string_lossy();
    if is_temp_dir_path(&path_str) {
        return false;
    }
    let Some(base) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower_base = base.to_ascii_lowercase();
    if !SCRIPT_RUNTIME_NAMES.contains(&lower_base.as_str()) {
        return false;
    }
    let Some(cmdline) = args.filter(|s| !s.trim().is_empty()) else {
        return false;
    };
    let lower_harness = harness.to_ascii_lowercase();
    let tokens: Vec<&str> = cmdline.split_whitespace().collect();
    if lower_harness == "pi"
        && tokens.len() == 1
        && tokens[0]
            .trim_matches(|c| c == '"' || c == '\'')
            .eq_ignore_ascii_case("pi")
    {
        return true;
    }
    for raw_tok in tokens.into_iter().skip(1) {
        let tok = raw_tok.trim_matches(|c| c == '"' || c == '\'');
        if tok.starts_with('-') {
            continue;
        }
        let lower_tok = tok.to_ascii_lowercase();
        // Reject any script staged inside temporary directories (including macOS `/var/folders`, `O-M2`).
        if is_temp_dir_path(&lower_tok) {
            return false;
        }
        let tok_base = binary_basename(tok);
        let matches = match lower_harness.as_str() {
            "pi" => {
                tok_base == "pi"
                    || lower_tok.contains("/node_modules/@mariozechner/pi-coding-agent/")
                    || lower_tok.contains("/node_modules/@earendil-works/pi-coding-agent/")
                    || lower_tok.contains("/.pi/agent/bin/pi")
                    || lower_tok.contains("/node_modules/.bin/pi")
            }
            "omp" => {
                tok_base == "omp"
                    || lower_tok.contains("/node_modules/@oh-my-pi/")
                    || lower_tok.contains("/node_modules/.bin/omp")
            }
            "opencode" => {
                tok_base == "opencode"
                    || lower_tok.contains("/node_modules/opencode-ai/")
                    || lower_tok.contains("/node_modules/.bin/opencode")
            }
            "claude" => {
                tok_base == "claude"
                    || lower_tok.contains("/node_modules/@anthropic-ai/claude-code/")
                    || lower_tok.contains("/node_modules/.bin/claude")
            }
            "codex" => {
                tok_base == "codex"
                    || lower_tok.contains("/node_modules/@openai/codex/")
                    || lower_tok.contains("/node_modules/.bin/codex")
            }
            "agy" => tok_base == "agy" || lower_tok.ends_with("/bin/agy"),
            "devin" => tok_base == "devin" || lower_tok.ends_with("/bin/devin"),
            _ => false,
        };
        if matches {
            return true;
        }
        // Only inspect the entrypoint script argument (first non-flag token after runtime).
        break;
    }
    false
}

/// Verifies that live `pid` is executing the expected harness binary (`C2`, `C3`, `M5`).
///
/// Native Mach-O binaries (`claude`, `codex`, `agy`, `omp`, `opencode`) pass via sub-millisecond
/// kernel `proc_pidpath` with zero subprocesses; JS/TS script-wrapped harnesses (such as `pi`
/// running under `node`) fall back to inspecting `process_cmdline(pid)`.
pub fn verify_pid_harness_executable(pid: u32, harness: &str) -> bool {
    let Some(exe) = process_executable_path(pid) else {
        return false;
    };
    if verify_harness_executable_path(&exe, harness) {
        return true;
    }
    let is_script_runtime = exe
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|b| SCRIPT_RUNTIME_NAMES.contains(&b.to_ascii_lowercase().as_str()));
    if !is_script_runtime {
        return false;
    }
    let cmdline = process_cmdline(pid);
    verify_harness_executable_and_args(&exe, cmdline.as_deref(), harness)
}

/// Verifies that `pid` is executing this exact `callyard` binary (resolving symlinks like `cyrd`).
pub fn is_pid_self_callyard_binary(pid: u32) -> bool {
    let Some(peer_path) = process_executable_path(pid) else {
        return false;
    };
    let Ok(self_path) = env::current_exe() else {
        return false;
    };
    if peer_path == self_path {
        return true;
    }
    fs::canonicalize(&peer_path)
        .ok()
        .zip(fs::canonicalize(&self_path).ok())
        .is_some_and(|(a, b)| a == b)
}

/// Verifies that `pid` is the genuine `callyard` binary spawned directly by a permanent
/// `CallyardNotifier.app` bundle (outside `/tmp` and `/var/folders`) with zero coding-agent
/// ancestors in its process chain (`M4-02`, `ADR-0011`).
pub fn is_pid_notifier_callback(pid: u32) -> bool {
    if !is_pid_self_callyard_binary(pid) {
        return false;
    }
    let Ok(nodes) = collect_ancestry_nodes(pid) else {
        return false;
    };
    if nodes.len() < 2 {
        return false;
    }
    for node in &nodes {
        if classify_agent_process_path_and_args(
            node.exe_path.as_deref(),
            &node.comm,
            node.args.as_deref(),
        )
        .is_some()
        {
            return false;
        }
    }
    let Some(parent_exe) = nodes[1].exe_path.as_deref() else {
        return false;
    };
    let s = parent_exe.to_string_lossy();
    if s.starts_with("/tmp/")
        || s.starts_with("/private/tmp/")
        || s.starts_with("/var/folders/")
        || s.starts_with("/private/var/folders/")
    {
        return false;
    }
    s.ends_with("/CallyardNotifier.app/Contents/MacOS/CallyardNotifier")
}

/// Walks parent PIDs using sub-millisecond kernel syscalls (zero `ps` subprocesses) to locate
/// the live ancestor matching `harness` (`M10`).
pub fn find_harness_ancestor_pid(start_pid: u32, harness: &str) -> Option<u32> {
    let mut cur = start_pid;
    for _ in 0..16 {
        if cur <= 1 {
            break;
        }
        if verify_pid_harness_executable(cur, harness) {
            return Some(cur);
        }
        let next = process_parent_pid(cur)?;
        if next == cur || next <= 1 {
            break;
        }
        cur = next;
    }
    None
}

/// Returns `true` iff `descendant_pid == ancestor_pid` or `ancestor_pid` appears in
/// `descendant_pid`'s parent chain (fail-closed on lookup failure).
pub fn is_pid_ancestor_of(ancestor_pid: u32, descendant_pid: u32) -> bool {
    if ancestor_pid == 0 || descendant_pid == 0 {
        return false;
    }
    if ancestor_pid == descendant_pid {
        return true;
    }
    let mut cur = descendant_pid;
    for _ in 0..64 {
        let Some(ppid) = process_parent_pid(cur) else {
            return false;
        };
        if ppid == ancestor_pid {
            return true;
        }
        if ppid <= 1 || ppid == cur {
            return false;
        }
        cur = ppid;
    }
    false
}

/// Verifies that a `devin` `hook.sock` peer (`peer_pid`) was launched directly by `root_pid`
/// (or via a single `sh -c "<callyard> hook devin <event>"` wrapper whose parent is `root_pid`),
/// rejecting deeper script-file or piped-shell smuggling from an unsandboxed `exec` tool (`M5.5 H1`).
pub fn verify_pid_devin_hook_parent(root_pid: u32, peer_pid: u32) -> bool {
    verify_pid_direct_hook_parent(root_pid, peer_pid, "devin")
}

/// Verifies that `peer_pid` was spawned directly by `root_pid` (or via a clean single
/// `sh/bash/zsh -c "<callyard> hook <harness> <event>"` wrapper directly under `root_pid`),
/// rejecting script-file or shell-metacharacter smuggling (`M5.5 H1`, `M2`).
pub fn verify_pid_direct_hook_parent(root_pid: u32, peer_pid: u32, harness: &str) -> bool {
    if root_pid == 0 || peer_pid == 0 {
        return false;
    }
    let Some(ppid) = process_parent_pid(peer_pid) else {
        return false;
    };
    if ppid == root_pid {
        return true;
    }
    let Some(gppid) = process_parent_pid(ppid) else {
        return false;
    };
    if gppid != root_pid {
        return false;
    }
    let Some(cmd) = process_cmdline(ppid) else {
        return false;
    };
    is_clean_hook_shell_wrapper(&cmd, harness)
}

fn is_clean_hook_shell_wrapper(cmdline: &str, harness: &str) -> bool {
    let trimmed = cmdline.trim();
    if trimmed.contains(['|', ';', '&', '`', '>', '<', '\n', '\r']) || trimmed.contains("$(") {
        return false;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(shell) = parts.next() else {
        return false;
    };
    if !matches!(binary_basename(shell).as_str(), "sh" | "bash" | "zsh") {
        return false;
    }
    if parts.next() != Some("-c") {
        return false;
    }
    let rest: Vec<&str> = parts.collect();
    if rest.len() != 4 {
        return false;
    }
    let bin = rest[0].trim_matches(|c| c == '\'' || c == '"');
    let base = binary_basename(bin);
    let expected_events: &[&str] = match harness {
        "devin" => &[
            "session-start",
            "session-end",
            "user-prompt-submit",
            "pre-tool-use",
            "post-tool-use",
            "subagent-stop",
            "stop",
            "pre-compact",
            "post-compact",
        ],
        "agy" => &["pre-invocation", "pre-tool-use", "post-tool-use", "stop"],
        _ => return false,
    };
    matches!(base.as_str(), "callyard" | "cyrd")
        && rest[1] == "hook"
        && rest[2] == harness
        && expected_events.contains(&rest[3])
}

fn binary_basename(comm: &str) -> String {
    Path::new(comm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(comm)
        .trim_start_matches('-')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    #[test]
    fn socket_dir_hygiene_rejects_symlinks_and_wrong_mode() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Good dir (0700) succeeds
        let good = tmp.path().join("rt");
        let id = ensure_socket_dir(&good).expect("good dir");
        assert!(verify_dir_identity(&good, id));

        // Bad permissions (0755) refused
        let bad_mode = tmp.path().join("bad-mode");
        fs::create_dir(&bad_mode).expect("mkdir");
        fs::set_permissions(&bad_mode, fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(ensure_socket_dir(&bad_mode).is_err());

        // Symlinked dir refused
        let link_dir = tmp.path().join("link-rt");
        symlink(&good, &link_dir).expect("symlink");
        assert!(ensure_socket_dir(&link_dir).is_err());

        // Real socket verified by client; symlinked socket refused
        let sock = good.join("broker.sock");
        if sock.as_os_str().as_bytes().len() <= MAX_SOCKET_PATH_BYTES {
            let _listener = UnixListener::bind(&sock).expect("bind");
            restrict_socket_permissions(&sock).expect("chmod sock");
            verify_client_endpoint(&sock).expect("verify client endpoint");

            let link_sock = good.join("evil.sock");
            symlink(&sock, &link_sock).expect("symlink sock");
            assert!(verify_client_endpoint(&link_sock).is_err());
        }
    }

    #[test]
    fn detects_runtime_dir_deletion_and_recovers() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rt = tmp.path().join("rt-del");
        let id1 = ensure_socket_dir(&rt).expect("dir 1");
        assert!(verify_dir_identity(&rt, id1));

        fs::remove_dir_all(&rt).expect("rm");
        assert!(!verify_dir_identity(&rt, id1));

        let id2 = ensure_socket_dir(&rt).expect("dir 2 recovered");
        assert!(verify_dir_identity(&rt, id2));
    }

    #[test]
    fn peer_credentials_reads_local_uid_and_pid() {
        let (a, _b) = UnixStream::pair().expect("pair");
        let creds = peer_credentials(&a).expect("peer creds");
        assert_eq!(creds.uid, current_euid());
        assert_eq!(creds.pid, std::process::id());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn agent_ancestry_and_env_classifiers_match_m1a_qualification() {
        // Harness executables, versioned paths, prefixed binaries, and JS wrappers all caught (`H-E`).
        assert!(
            classify_agent_process_path_and_args(
                Some(Path::new("/Users/x/.local/share/claude/versions/2.1.354")),
                "2.1.354",
                None
            )
            .is_some()
        );
        assert!(
            classify_agent_process_path_and_args(
                Some(Path::new("/opt/homebrew/bin/codex-aarch64-apple-darwin")),
                "codex-aarch64-apple-darwin",
                None
            )
            .is_some()
        );
        assert!(
            classify_agent_process_path_and_args(
                Some(Path::new("/usr/local/bin/claude-code")),
                "claude-code",
                None
            )
            .is_some()
        );
        assert!(
            classify_agent_process_path_and_args(
                Some(Path::new("/opt/homebrew/bin/node")),
                "node",
                Some("node /opt/lib/node_modules/@anthropic-ai/claude-code/cli.js")
            )
            .is_some()
        );
        assert!(
            classify_agent_process_path_and_args(
                Some(Path::new("/opt/homebrew/bin/bun")),
                "bun",
                Some("bun /Users/x/.local/bin/opencode")
            )
            .is_some()
        );

        // Negative controls: normal operator shell / tmux / ordinary node script are NOT agents!
        assert!(
            classify_agent_process_path_and_args(Some(Path::new("/bin/zsh")), "-zsh", Some("-zsh"))
                .is_none()
        );
        assert!(
            classify_agent_process_path_and_args(
                Some(Path::new("/opt/homebrew/bin/node")),
                "node",
                Some("node /Users/x/my-web-server/index.js")
            )
            .is_none()
        );

        // Env marker prefixes & exact keys (including `AI_AGENT`)
        assert!(env_key_is_agent_marker("AI_AGENT"));
        assert!(env_key_is_agent_marker("CLAUDECODE"));
        assert!(env_key_is_agent_marker("CLAUDE_CODE_SESSION_ID"));
        assert!(env_key_is_agent_marker("CLAUDE_CODE_ENTRYPOINT"));
        assert!(env_key_is_agent_marker("CLAUDE_FOO_CUSTOM"));
        assert!(env_key_is_agent_marker("CODEX_THREAD_ID"));
        assert!(env_key_is_agent_marker("OPENCODE_SERVER"));
        assert!(!env_key_is_agent_marker("TERM_PROGRAM"));
        assert!(!env_key_is_agent_marker("PATH"));
        // Static user / terminal-host config vars (e.g. cmux's `CLAUDE_CODE_PLUGIN_DIRS`)
        // must NOT lock plain human terminal tabs out of operator commands:
        for cfg_var in [
            "CLAUDE_CODE_PLUGIN_DIRS",
            "CLAUDE_CONFIG_DIR",
            "CODEX_HOME",
            "PI_CODING_AGENT_DIR",
            "OMP_CODING_AGENT_DIR",
            "OMP_AGENT_DIR",
            "OPENCODE_CONFIG",
            "OPENCODE_CONFIG_DIR",
            "OPENCODE_DB",
            "DEVIN_CONFIG_DIR",
            "DEVIN_DATA_DIR",
        ] {
            assert!(
                !env_key_is_agent_marker(cfg_var),
                "static config env var `{cfg_var}` must not trip agent marker check"
            );
        }

        // Homebrew/npm Claude Code 2.1.358+ ships Mach-O `claude.exe` under node_modules.
        assert!(verify_harness_executable_path(
            Path::new("/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"),
            "claude"
        ));
        assert!(!verify_harness_executable_path(
            Path::new("/tmp/claude.exe"),
            "claude"
        ));
        assert_eq!(
            classify_agent_process_path_and_args(
                Some(Path::new(
                    "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"
                )),
                "claude.exe",
                None
            ),
            Some("claude".to_string())
        );

        // `node /path/to/pi` caught by basename match (`H-E`)
        assert!(
            classify_agent_process_path_and_args(
                Some(Path::new("/opt/homebrew/bin/node")),
                "node",
                Some("node /opt/homebrew/bin/pi --print hi")
            )
            .is_some()
        );
    }

    #[test]
    fn operator_ancestry_and_ps_env_enforces_positive_terminal_host_and_fail_closed() {
        let mk = |pid, ppid, exe: &str, comm: &str, args: Option<&str>| AncestryNode {
            pid,
            ppid,
            exe_path: Some(PathBuf::from(exe)),
            comm: comm.to_string(),
            args: args.map(ToString::to_string),
        };

        // Real terminal hosts (`tmux`, `rex`, `login`, `sshd-session`, `cmux`) PASS:
        for (host_exe, host_comm) in [
            ("/opt/homebrew/bin/tmux", "tmux: server"),
            ("/Applications/Rex.app/Contents/MacOS/rex", "rex"),
            ("/usr/bin/login", "login"),
            ("/usr/libexec/sshd-session", "sshd-session"),
            ("/Applications/cmux.app/Contents/MacOS/cmux", "cmux"),
        ] {
            let chain = vec![
                mk(300, 200, "/usr/local/bin/callyard", "callyard", None),
                mk(200, 100, "/bin/zsh", "-zsh", None),
                mk(100, 1, host_exe, host_comm, None),
            ];
            assert!(
                evaluate_ancestry_chain(&chain).is_ok(),
                "terminal host `{host_comm}` must be allowed"
            );
        }

        // Detached `script` PTY bypass (`callyard -> sh -> script -> launchd`) REFUSED!
        let script_bypass = vec![
            mk(300, 200, "/usr/local/bin/callyard", "callyard", None),
            mk(200, 100, "/bin/sh", "sh", None),
            mk(100, 1, "/usr/bin/script", "script", None),
        ];
        assert!(
            evaluate_ancestry_chain(&script_bypass)
                .unwrap_err()
                .contains("no verified interactive terminal host")
        );

        // Unreadable script-runtime args (`node` with `args: None`) MUST FAIL CLOSED!
        let unreadable_node = vec![
            mk(400, 300, "/usr/local/bin/callyard", "callyard", None),
            mk(300, 200, "/bin/zsh", "-zsh", None),
            mk(200, 100, "/opt/homebrew/bin/node", "node", None),
            mk(100, 1, "/opt/homebrew/bin/tmux", "tmux", None),
        ];
        assert!(
            evaluate_ancestry_chain(&unreadable_node)
                .unwrap_err()
                .contains("unable to inspect command line")
        );

        // `node /opt/bin/pi` under tmux MUST BE REFUSED!
        let wrapped_pi = vec![
            mk(400, 300, "/usr/local/bin/callyard", "callyard", None),
            mk(300, 200, "/bin/zsh", "-zsh", None),
            mk(
                200,
                100,
                "/opt/homebrew/bin/node",
                "node",
                Some("node /opt/bin/pi"),
            ),
            mk(100, 1, "/opt/homebrew/bin/tmux", "tmux", None),
        ];
        assert!(
            evaluate_ancestry_chain(&wrapped_pi)
                .unwrap_err()
                .contains("agent process")
        );

        // `ps ww` vs `ps eww`: assignment-shaped CLI argv (`CODEX_HOME=/x`) is NOT treated as env!
        let ww = "  PID   TT  STAT      TIME COMMAND\n  400 s001  S+     0:00.01 /usr/local/bin/callyard send @codex CODEX_HOME=/x\n";
        let eww_clean = "  PID   TT  STAT      TIME COMMAND\n  400 s001  S+     0:00.01 /usr/local/bin/callyard send @codex CODEX_HOME=/x HOME=/Users/op PATH=/usr/bin TERM=xterm-256color\n";
        let clean_keys = parse_ps_ww_eww_env_keys(ww, eww_clean).expect("clean env parsed");
        assert!(!clean_keys.iter().any(|k| env_key_is_agent_marker(k)));

        // Empty / redacted environment (`ps eww == ps ww`) MUST FAIL CLOSED!
        assert!(parse_ps_ww_eww_env_keys(ww, ww).is_err());

        // Real agent env var (`AI_AGENT=opencode`) in env suffix IS caught!
        let eww_agent = "  PID   TT  STAT      TIME COMMAND\n  400 s001  S+     0:00.01 /usr/local/bin/callyard send @codex CODEX_HOME=/x HOME=/Users/op AI_AGENT=opencode\n";
        let agent_keys = parse_ps_ww_eww_env_keys(ww, eww_agent).expect("agent env parsed");
        assert!(agent_keys.iter().any(|k| env_key_is_agent_marker(k)));
    }

    #[test]
    fn verifies_native_and_script_wrapped_harness_executables() {
        // Native Mach-O binaries for all harnesses pass outside /tmp.
        assert!(verify_harness_executable_and_args(
            Path::new("/Users/x/.local/bin/agy"),
            None,
            "agy"
        ));
        assert!(verify_harness_executable_and_args(
            Path::new("/Users/x/.local/bin/omp"),
            None,
            "omp"
        ));
        assert!(verify_harness_executable_and_args(
            Path::new("/Users/x/.opencode/bin/opencode"),
            None,
            "opencode"
        ));

        // `pi` launched under managed `node` runtime passes both with full argv and when `pi`
        // sets `process.title = "pi"` (`ps -o args=` emits `"pi"`).
        assert!(verify_harness_executable_and_args(
            Path::new("/Users/x/.local/share/pi-node/current/bin/node"),
            Some(
                "node /Users/x/.pi/agent/install/releases/1.11.0/node_modules/.bin/pi --provider openscale"
            ),
            "pi"
        ));
        assert!(verify_harness_executable_and_args(
            Path::new("/Users/x/.nvm/versions/node/v26.13.1/bin/node"),
            Some("pi"),
            "pi"
        ));

        // Negative controls: `/tmp`-staged script, unrelated node script, or spoofing via trailing args FAIL!
        assert!(!verify_harness_executable_and_args(
            Path::new("/Users/x/.local/share/pi-node/current/bin/node"),
            Some("node /tmp/fake-pi.js @mariozechner/pi-coding-agent"),
            "pi"
        ));
        assert!(!verify_harness_executable_and_args(
            Path::new("/Users/x/.local/share/pi-node/current/bin/node"),
            Some("node /Users/x/app/server.js --name pi"),
            "pi"
        ));
        assert!(!verify_harness_executable_and_args(
            Path::new("/tmp/agy"),
            None,
            "agy"
        ));
    }

    #[test]
    fn parse_kern_procargs2_cmdline_extracts_argv_and_skips_env() {
        let ptr_align = std::mem::size_of::<usize>();
        let build_buf = |argc: i32, exec_path: &[u8], tail: &[u8]| -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(&argc.to_ne_bytes());
            buf.extend_from_slice(exec_path);
            buf.push(0);
            let exec_len_with_nul = exec_path.len() + 1;
            let aligned = exec_len_with_nul.div_ceil(ptr_align) * ptr_align;
            buf.resize(4 + aligned, 0);
            buf.extend_from_slice(tail);
            buf
        };

        let buf = build_buf(
            3,
            b"/Users/jon/.local/bin/agy",
            b"agy\0--no-server\0--sandbox=false\0SECRET_TOKEN=must_not_appear\0",
        );
        let cmdline = parse_kern_procargs2_cmdline(&buf).expect("cmdline");
        assert_eq!(cmdline, "agy --no-server --sandbox=false");
        assert!(!cmdline.contains("SECRET_TOKEN"));

        // Empty `argv[0]` must NOT shift `envp[0]` into `cmdline` (`Astra M1`).
        let empty_argv0 = build_buf(
            2,
            b"/Users/jon/.local/bin/agy",
            b"\0--sandbox\0SECRET_TOKEN=must_not_appear\0",
        );
        let cmd_empty0 = parse_kern_procargs2_cmdline(&empty_argv0).expect("empty argv0 cmdline");
        assert_eq!(cmd_empty0, "--sandbox");
        assert!(!cmd_empty0.contains("SECRET_TOKEN"));

        // Truncated buffer missing NUL terminator or trailing args fails closed (`Astra M2`).
        let truncated_missing_arg = build_buf(3, b"/Users/jon/.local/bin/agy", b"agy\0--sandbox");
        assert_eq!(parse_kern_procargs2_cmdline(&truncated_missing_arg), None);
        let truncated_unterminated_last =
            build_buf(2, b"/Users/jon/.local/bin/agy", b"agy\0--sandbox");
        assert_eq!(
            parse_kern_procargs2_cmdline(&truncated_unterminated_last),
            None
        );
        let zero_argc = build_buf(0, b"/Users/jon/.local/bin/agy", b"agy\0");
        assert_eq!(parse_kern_procargs2_cmdline(&zero_argc), None);

        // Live self-process check returns a non-empty command line via kernel sysctl on macOS.
        #[cfg(target_os = "macos")]
        {
            let raw = read_kern_procargs2_bytes(std::process::id()).expect("sysctl self");
            let parsed = parse_kern_procargs2_cmdline(&raw).expect("parse self");
            assert_ne!(parsed.trim(), "");
        }
        let self_cmd = process_cmdline(std::process::id()).expect("self cmdline");
        assert_ne!(self_cmd.trim(), "");
    }

    #[test]
    fn extract_harness_env_identity_detects_subagents_and_session_ids() {
        let mk = |pairs: &[(&str, &str)]| -> std::collections::HashMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect()
        };

        // Claude normal vs subagent marker
        let (sid, is_sub, _, _) =
            extract_harness_env_identity("claude", &mk(&[("CLAUDE_CODE_SESSION_ID", "c-1")]));
        assert_eq!(sid.as_deref(), Some("c-1"));
        assert!(!is_sub);

        let (_, is_sub, _, _) =
            extract_harness_env_identity("claude", &mk(&[("CLAUDE_CODE_SUBAGENT", "1")]));
        assert!(is_sub);
        let (_, is_sub, _, _) =
            extract_harness_env_identity("claude", &mk(&[("CLAUDE_CODE_SUBAGENT", "false")]));
        assert!(!is_sub);

        // Pi / omp / opencode / codex / devin subagent markers
        assert!(extract_harness_env_identity("pi", &mk(&[("PI_SUBAGENT", "1")])).1);
        assert!(extract_harness_env_identity("omp", &mk(&[("OMP_SUBAGENT", "true")])).1);
        assert!(
            extract_harness_env_identity("opencode", &mk(&[("OPENCODE_PARENT_SESSION_ID", "p1")]))
                .1
        );
        assert!(extract_harness_env_identity("codex", &mk(&[("CODEX_SUBAGENT", "1")])).1);
        assert!(extract_harness_env_identity("devin", &mk(&[("DEVIN_SUBAGENT", "1")])).1);

        // Agy fails closed when root conversation ID is missing or mismatches conversation ID
        assert!(
            extract_harness_env_identity("agy", &mk(&[("ANTIGRAVITY_CONVERSATION_ID", "c-1")])).1
        );
        assert!(
            !extract_harness_env_identity(
                "agy",
                &mk(&[
                    ("ANTIGRAVITY_CONVERSATION_ID", "c-1"),
                    ("ANTIGRAVITY_ROOT_CONVERSATION_ID", "c-1"),
                ])
            )
            .1
        );
    }

    #[test]
    fn verify_harness_executable_accepts_self_updated_backup_binaries_and_rejects_scripts() {
        let agy_old = Path::new("/Users/jon/.local/bin/agy.1798626404853268000.old");
        assert!(verify_harness_executable_path(agy_old, "agy"));
        assert_eq!(
            classify_agent_process_path_and_args(Some(agy_old), "agy", None).as_deref(),
            Some("agy")
        );
        assert!(verify_harness_executable_path(
            Path::new("/Users/jon/.local/bin/agy.old"),
            "agy"
        ));
        assert!(verify_harness_executable_path(
            Path::new("/Users/jon/.local/bin/claude.2.1.358.bak"),
            "claude"
        ));
        assert!(verify_harness_executable_path(
            Path::new("/Users/jon/.local/bin/codex.0.180.0"),
            "codex"
        ));

        // Reject scripts, arbitrary suffixes, malformed dots, and temp directories.
        for bad in [
            "/Users/jon/.local/bin/agy.sh",
            "/Users/jon/.local/bin/agy.py",
            "/Users/jon/.local/bin/agy.js",
            "/Users/jon/.local/bin/agy..old",
            "/Users/jon/.local/bin/agy.evil.old",
            "/tmp/agy.1798626404853268000.old",
            "/var/folders/xx/agy.1798626404853268000.old",
        ] {
            assert!(
                !verify_harness_executable_path(Path::new(bad), "agy"),
                "must reject {bad}"
            );
        }
    }
}
