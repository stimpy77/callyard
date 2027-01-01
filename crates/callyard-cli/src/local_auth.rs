//! Native macOS Touch ID / device-owner authentication (`LocalAuthentication.framework`)
//! used for 1-tap Companion enrollment (`ADR-0012` §5).
//!
//! Gracefully reports `Unavailable` on non-macOS hosts, SSH/headless/non-GUI sessions, or when
//! `CALLYARD_DISABLE_TOUCH_ID=1` is set (for deterministic automated tests), allowing callers
//! to fall back cleanly to an interactive `[y/N]` prompt.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalAuthOutcome {
    /// Hardware Touch ID, Apple Watch, or macOS device-owner authentication succeeded.
    Approved,
    /// Operator explicitly cancelled or failed authentication.
    Denied(String),
    /// Prompt timed out without operator confirmation.
    TimedOut(String),
    /// Unexpected `LocalAuthentication` runtime error.
    Error(String),
    /// Interactive GUI/biometric authentication is unavailable in this session.
    Unavailable(String),
}

/// Checks environment guards (`CALLYARD_DISABLE_TOUCH_ID`, `SSH_CONNECTION`, `SSH_TTY`) so
/// SSH or test sessions never hang waiting on a local macOS GUI sheet.
pub fn env_unavailable_reason(
    disable_touch_id: Option<&str>,
    ssh_connection: Option<&str>,
    ssh_tty: Option<&str>,
) -> Option<String> {
    if disable_touch_id.is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES")) {
        return Some("Touch ID disabled via CALLYARD_DISABLE_TOUCH_ID".to_string());
    }
    if ssh_connection.is_some_and(|v| !v.trim().is_empty())
        || ssh_tty.is_some_and(|v| !v.trim().is_empty())
    {
        return Some("SSH session detected".to_string());
    }
    None
}

/// Prompts the local operator via macOS `LAContext` (`LAPolicyDeviceOwnerAuthentication`),
/// supporting Touch ID, Apple Watch, and macOS password fallback in one native sheet.
pub fn prompt_device_owner_auth(reason: &str) -> LocalAuthOutcome {
    let disable_env = std::env::var("CALLYARD_DISABLE_TOUCH_ID").ok();
    let ssh_conn = std::env::var("SSH_CONNECTION").ok();
    let ssh_tty = std::env::var("SSH_TTY").ok();
    if let Some(why) = env_unavailable_reason(
        disable_env.as_deref(),
        ssh_conn.as_deref(),
        ssh_tty.as_deref(),
    ) {
        return LocalAuthOutcome::Unavailable(why);
    }

    #[cfg(target_os = "macos")]
    {
        prompt_macos(reason)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = reason;
        LocalAuthOutcome::Unavailable("LocalAuthentication is macOS-only".to_string())
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn prompt_macos(reason: &str) -> LocalAuthOutcome {
    use std::ffi::{CStr, CString};

    unsafe extern "C" {
        fn callyard_local_auth_prompt(
            reason_utf8: *const libc::c_char,
            err_buf: *mut libc::c_char,
            err_buf_len: usize,
        ) -> i32;
    }

    let sanitized: String = reason
        .chars()
        .filter(|&c| c != '\0' && !c.is_control())
        .take(200)
        .collect();
    let Ok(c_reason) = CString::new(sanitized) else {
        return LocalAuthOutcome::Unavailable("invalid authentication reason".to_string());
    };
    let mut err_buf = [0u8; 256];
    // SAFETY: `c_reason` is a valid NUL-terminated C string alive for the entire synchronous FFI
    // call, and `err_buf` is a stack-allocated writable buffer of `err_buf.len()` bytes; the
    // Objective-C shim always writes at most `err_buf_len - 1` bytes plus a trailing NUL via `strlcpy`.
    let code = unsafe {
        callyard_local_auth_prompt(
            c_reason.as_ptr(),
            err_buf.as_mut_ptr().cast::<libc::c_char>(),
            err_buf.len(),
        )
    };
    let err_msg = CStr::from_bytes_until_nul(&err_buf)
        .ok()
        .and_then(|s| s.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("authentication failed")
        .to_string();

    match code {
        0 => LocalAuthOutcome::Approved,
        1 => LocalAuthOutcome::Denied(err_msg),
        2 => LocalAuthOutcome::Unavailable(err_msg),
        4 => LocalAuthOutcome::TimedOut(err_msg),
        _ => LocalAuthOutcome::Error(err_msg),
    }
}

/// Parses an interactive yes/no fallback response (accepts `y`/`yes`, case-insensitive).
pub fn parse_yes_no_response(input: &str) -> bool {
    let trimmed = input.trim();
    trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
}
