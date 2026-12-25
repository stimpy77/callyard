//! Human notification routing, OOB confirmation prompts, and configurable alert sound policy
//! (`M2b-01`, expanded in `M4`).
//!
//! Backed by `adapters/swift-notifier` (`CallyardNotifier.app`, ad-hoc signed outside `/tmp`
//! with zero restricted entitlements per `ADR-0011`) on macOS. Alert sounds are always
//! configurable (`AlertSoundPolicy`) and never hardcoded to a specific sound name in APIs.

use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod quiet_hours;
pub mod router;

pub use quiet_hours::{QuietHoursSpec, local_tz_offset_mins, parse_human_duration_secs};
pub use router::{RoutedAlertOutcome, RoutedAlertRequest, route_human_alert};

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
    /// Parses a configured sound specification (`alerts.urgent_sound`, `ADR-0011`):
    /// `"default"` / empty -> `SystemDefault`, `"none"` / `"silent"` -> `Silent`,
    /// leading `/` -> `CustomPath`, otherwise `Named`.
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
            Self::SystemDefault
        } else if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("silent") {
            Self::Silent
        } else if trimmed.starts_with('/') {
            Self::CustomPath(PathBuf::from(trimmed))
        } else {
            Self::Named(trimmed.to_string())
        }
    }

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
    /// When `true` (Companion enrolled or truncated high-impact payload like `brb_then` /
    /// `event_cmd_add`), the banner offers `Review` + `Deny` only and NEVER `Approve` (`ADR-0012` §5).
    #[serde(default)]
    pub review_only: bool,
}

/// Basic human notification payload (`M2b-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicAlert {
    pub alert_id: String,
    pub title: String,
    pub body: String,
    pub urgency: AlertUrgency,
    pub sound: AlertSoundPolicy,
}

/// Full M4 clickable human notification payload carrying stale-surface-safe click-to-focus
/// metadata and explicit opt-in paired audio fallback (`M4-01`, `M4-02`, `ADR-0011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RichAlert {
    pub alert_id: String,
    pub title: String,
    pub body: String,
    pub urgency: AlertUrgency,
    pub sound: AlertSoundPolicy,
    #[serde(default)]
    pub paired_audio_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus_bin: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus_runtime_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_cmd: Option<String>,
}

impl RichAlert {
    /// Projects into a [`BasicAlert`] for minimal/mock backends.
    pub fn to_basic(&self) -> BasicAlert {
        BasicAlert {
            alert_id: self.alert_id.clone(),
            title: self.title.clone(),
            body: self.body.clone(),
            urgency: self.urgency,
            sound: self.sound.clone(),
        }
    }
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
    /// Prompt was externally cancelled (e.g. resolved via Companion or terminal) — distinct from Deny (`M8`).
    Cancelled,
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

/// Explicit notification dispatch outcome distinguishing confirmed submission, unavailable
/// backend, definite pre-delivery rejection, and ambiguous/uncertain submission (`H5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum NotifyDispatchOutcome {
    /// Backend definitively accepted and correlated the notification.
    Submitted {
        route: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// Backend is not configured, missing, or disabled on this host.
    Unavailable { reason: String },
    /// Backend definitively rejected the notification before delivery (`addError != "none"` or non-zero exit).
    Rejected { reason: String },
    /// Submission status is ambiguous (e.g. subprocess timeout or uncorrelated output); NEVER auto-resubmit!
    Uncertain { reason: String },
}

impl NotifyDispatchOutcome {
    pub const fn is_submitted(&self) -> bool {
        matches!(self, Self::Submitted { .. })
    }

    pub const fn is_uncertain(&self) -> bool {
        matches!(self, Self::Uncertain { .. })
    }

    pub fn failure_reason(&self) -> Option<&str> {
        match self {
            Self::Submitted { .. } => None,
            Self::Unavailable { reason }
            | Self::Rejected { reason }
            | Self::Uncertain { reason } => Some(reason.as_str()),
        }
    }
}

/// Pluggable local notifier backend trait (`M2b-01`, expanded in `M4`, hardened in `H5`/`M1`).
pub trait NotifierBackend: Send + Sync {
    /// Sends a basic human alert notification via the primary notifier backend.
    fn send_alert(&self, alert: &BasicAlert) -> NotifyDispatchOutcome;

    /// Sends a full M4 clickable alert with optional opt-in paired audio fallback (reserved for
    /// `--urgent` alerts and OOB confirmations on macOS per `ADR-0011`).
    fn send_rich_alert(&self, alert: &RichAlert) -> NotifyDispatchOutcome {
        self.send_alert(&alert.to_basic())
    }

    /// Sends a Focus-respecting plain OS normal notification (used for non-urgent fallback and
    /// quiet-hours silent alerts without touching the Focus-allowed `dev.callyard.notifier` app,
    /// `ADR-0011`, `H5`, `M1`).
    fn send_os_normal_fallback(&self, _alert: &BasicAlert) -> NotifyDispatchOutcome {
        NotifyDispatchOutcome::Unavailable {
            reason: "no Focus-respecting OS normal fallback configured".to_string(),
        }
    }

    /// Presents an interactive OOB confirmation prompt bound to `notice.binding_sha256`.
    fn prompt_confirmation(&self, notice: &ConfirmationNotice) -> ConfirmationOutcome;

    /// Returns `true` iff this backend can present interactive OOB confirmation banners on this host.
    fn supports_interactive_confirmation(&self) -> bool {
        false
    }

    /// Best-effort asynchronous withdrawal of a previously delivered notification or confirmation
    /// banner once resolved elsewhere (e.g. Companion UI or terminal `callyard confirm`, `I1`).
    fn withdraw_notification(&self, _id: &str) {}

    /// Cancels any currently running interactive confirmation subprocess for `confirmation_id` so
    /// its worker slot is released immediately on external resolution (`M8`).
    fn cancel_confirmation(&self, _confirmation_id: &str) {}
}

/// Default no-op notifier used in headless tests or when no local notifier is configured.
/// Honestly reports `Unavailable` so failed/unconfigured alerts are NEVER falsely reported as
/// delivered or allowed to burn coalesce/rate-cap capacity (`H5`).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopNotifier;

impl NotifierBackend for NoopNotifier {
    fn send_alert(&self, _alert: &BasicAlert) -> NotifyDispatchOutcome {
        NotifyDispatchOutcome::Unavailable {
            reason: "no local GUI notifier configured".to_string(),
        }
    }

    fn prompt_confirmation(&self, _notice: &ConfirmationNotice) -> ConfirmationOutcome {
        ConfirmationOutcome::Unavailable(
            "no local GUI notifier configured; run `callyard confirm <id>` from an outside operator terminal".to_string(),
        )
    }
}

/// Focus-respecting macOS `/usr/bin/osascript` fallback-only backend used when
/// `CallyardNotifier.app` is absent: reports `Unavailable` for urgent Swift delivery while
/// still executing Focus-respecting plain OS notifications via pure `argv` (`ADR-0011`, `H5`, `M1`).
#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsOsFallbackOnlyNotifier;

impl NotifierBackend for MacOsOsFallbackOnlyNotifier {
    fn send_alert(&self, _alert: &BasicAlert) -> NotifyDispatchOutcome {
        NotifyDispatchOutcome::Unavailable {
            reason: "CallyardNotifier.app is not installed".to_string(),
        }
    }

    fn send_os_normal_fallback(&self, alert: &BasicAlert) -> NotifyDispatchOutcome {
        dispatch_macos_osascript_normal(alert)
    }

    fn prompt_confirmation(&self, _notice: &ConfirmationNotice) -> ConfirmationOutcome {
        ConfirmationOutcome::Unavailable(
            "CallyardNotifier.app is not installed; run `callyard confirm <id>` from an outside operator terminal".to_string(),
        )
    }
}

#[derive(Debug, Default)]
struct ConfirmationCancelState {
    active: HashMap<String, Arc<AtomicBool>>,
    /// Records cancellations that arrive BEFORE `prompt_confirmation_with_timeout` registers its
    /// flag (`Astra M6 / Opus Low-3`) so an immediate resolution never spawns a stale subprocess.
    pre_cancelled: VecDeque<String>,
}

/// macOS `CallyardNotifier.app` backend invoking the bundled executable strictly via direct
/// `execve` fixed argument vectors (NEVER shell interpolation) (`ADR-0011`, `M2b-01`).
#[derive(Debug, Clone)]
pub struct MacOsSwiftNotifier {
    app_bundle_path: PathBuf,
    urgent_sound: AlertSoundPolicy,
    cancel_state: Arc<Mutex<ConfirmationCancelState>>,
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
            cancel_state: Arc::new(Mutex::new(ConfirmationCancelState::default())),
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
            "--alert-id".to_string(),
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

    /// Builds the fixed `execve` argument vector for a clickable M4 alert (never passed through a shell).
    /// Always supplies `--keep` and `--wait-sec 0.25` so delivered notifications remain clickable in
    /// macOS Notification Center until clicked or dismissed (`H7`).
    pub fn build_rich_alert_argv(&self, alert: &RichAlert) -> Vec<String> {
        let mut argv = self.build_alert_argv(&alert.to_basic());
        argv.push("--keep".to_string());
        argv.push("--wait-sec".to_string());
        argv.push("0.25".to_string());
        if let Some(ref bin) = alert.focus_bin {
            argv.push("--focus-bin".to_string());
            argv.push(bin.to_string_lossy().into_owned());
        }
        if let Some(ref rt) = alert.focus_runtime_dir {
            argv.push("--focus-runtime-dir".to_string());
            argv.push(rt.to_string_lossy().into_owned());
        }
        if let Some(ref rcmd) = alert.resume_cmd
            && !rcmd.trim().is_empty()
        {
            argv.push("--resume-cmd".to_string());
            argv.push(rcmd.clone());
        }
        if alert.paired_audio_fallback {
            argv.push("--paired-audio-fallback".to_string());
        }
        argv
    }

    /// Parses and validates the correlated JSON response returned by `CallyardNotifier notify` (`H5`).
    pub fn parse_notify_response(
        raw_stdout: &str,
        expected_alert_id: &str,
        route_label: &str,
    ) -> NotifyDispatchOutcome {
        #[derive(Deserialize)]
        struct NotifyJson {
            mode: Option<String>,
            #[serde(rename = "requestedId")]
            requested_id: Option<String>,
            #[serde(rename = "addError")]
            add_error: Option<String>,
            error: Option<String>,
        }

        let trimmed = raw_stdout.trim();
        if trimmed.is_empty() {
            return NotifyDispatchOutcome::Uncertain {
                reason: "CallyardNotifier returned empty stdout (ambiguous submission)".to_string(),
            };
        }
        let Ok(parsed) = serde_json::from_str::<NotifyJson>(trimmed) else {
            return NotifyDispatchOutcome::Uncertain {
                reason: "CallyardNotifier returned malformed JSON (ambiguous submission)"
                    .to_string(),
            };
        };
        if let Some(err) = parsed.error.filter(|s| !s.trim().is_empty()) {
            return NotifyDispatchOutcome::Rejected { reason: err };
        }
        if parsed.mode.as_deref() != Some("notify") {
            return NotifyDispatchOutcome::Uncertain {
                reason: format!("unexpected CallyardNotifier mode: {:?}", parsed.mode),
            };
        }
        if parsed.requested_id.as_deref() != Some(expected_alert_id) {
            return NotifyDispatchOutcome::Uncertain {
                reason: format!(
                    "CallyardNotifier requestedId mismatch: expected `{expected_alert_id}`, got {:?}",
                    parsed.requested_id
                ),
            };
        }
        match parsed.add_error.as_deref() {
            Some("none") => NotifyDispatchOutcome::Submitted {
                route: route_label.to_string(),
                detail: None,
            },
            Some(err) if !err.trim().is_empty() => NotifyDispatchOutcome::Rejected {
                reason: format!("UNUserNotificationCenter addError: {err}"),
            },
            _ => NotifyDispatchOutcome::Uncertain {
                reason: "CallyardNotifier omitted addError field".to_string(),
            },
        }
    }

    /// Builds the fixed `execve` argument vector for an OOB confirmation prompt.
    pub fn build_confirm_argv(&self, notice: &ConfirmationNotice) -> Vec<String> {
        let mut argv = vec![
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
        ];
        if notice.review_only {
            argv.push("--review-only".to_string());
        }
        argv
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
                if expected.review_only {
                    return ConfirmationOutcome::Unavailable(
                        "notifier banner approval refused for review-only confirmation (`ADR-0012` §5)"
                            .to_string(),
                    );
                }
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
            Some("review") => ConfirmationOutcome::Unavailable(
                "operator chose Review in Companion/terminal".to_string(),
            ),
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
        self.run_bounded_exec_cancellable(
            argv,
            hard_timeout,
            None,
            #[cfg(test)]
            None,
        )
    }

    #[allow(unsafe_code, clippy::too_many_lines)]
    fn run_bounded_exec_cancellable(
        &self,
        argv: &[String],
        hard_timeout: Duration,
        cancel_guard: Option<(&Mutex<ConfirmationCancelState>, &AtomicBool)>,
        #[cfg(test)] spawn_counter: Option<&std::sync::atomic::AtomicUsize>,
    ) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), NotifyExecFailure> {
        if let Err(err) = validate_non_temp_bundle_path(&self.app_bundle_path) {
            return Err(NotifyExecFailure::Error(err));
        }
        let exe = self.executable_path();
        run_bounded_command(
            &exe,
            argv,
            hard_timeout,
            cancel_guard,
            #[cfg(test)]
            spawn_counter,
        )
    }

    /// Runs an OOB confirmation prompt bounded by an explicit hard Rust-side subprocess timeout
    /// and cancellable immediately via `cancel_confirmation` (`R2-L3`, `R4-M5`, `M8`, `Astra M4`).
    pub fn prompt_confirmation_with_timeout(
        &self,
        notice: &ConfirmationNotice,
        hard_timeout: Duration,
    ) -> ConfirmationOutcome {
        self.prompt_confirmation_inner(
            notice,
            hard_timeout,
            None,
            #[cfg(test)]
            None,
        )
    }

    fn prompt_confirmation_inner(
        &self,
        notice: &ConfirmationNotice,
        hard_timeout: Duration,
        after_register_hook: Option<&dyn Fn()>,
        #[cfg(test)] spawn_counter: Option<&std::sync::atomic::AtomicUsize>,
    ) -> ConfirmationOutcome {
        let cancel_flag = Arc::new(AtomicBool::new(false));
        {
            let mut st = self
                .cancel_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(pos) = st
                .pre_cancelled
                .iter()
                .position(|id| id == &notice.confirmation_id)
            {
                st.pre_cancelled.remove(pos);
                return ConfirmationOutcome::Cancelled;
            }
            st.active
                .insert(notice.confirmation_id.clone(), Arc::clone(&cancel_flag));
        }
        if let Some(hook) = after_register_hook {
            hook();
        }
        let argv = self.build_confirm_argv(notice);
        let outcome = match self.run_bounded_exec_cancellable(
            &argv,
            hard_timeout,
            Some((&self.cancel_state, &cancel_flag)),
            #[cfg(test)]
            spawn_counter,
        ) {
            Ok((status, stdout_bytes, stderr_bytes)) => {
                if status.success() {
                    Self::parse_confirm_response(&String::from_utf8_lossy(&stdout_bytes), notice)
                } else {
                    ConfirmationOutcome::Unavailable(
                        String::from_utf8_lossy(&stderr_bytes).trim().to_string(),
                    )
                }
            }
            Err(NotifyExecFailure::Cancelled) => ConfirmationOutcome::Cancelled,
            Err(NotifyExecFailure::TimedOut) => ConfirmationOutcome::TimedOut,
            Err(NotifyExecFailure::Error(err)) => ConfirmationOutcome::Unavailable(err.to_string()),
        };
        {
            let mut st = self
                .cancel_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st
                .active
                .get(&notice.confirmation_id)
                .is_some_and(|existing| Arc::ptr_eq(existing, &cancel_flag))
            {
                st.active.remove(&notice.confirmation_id);
            }
            if let Some(pos) = st
                .pre_cancelled
                .iter()
                .position(|id| id == &notice.confirmation_id)
            {
                st.pre_cancelled.remove(pos);
            }
        }
        outcome
    }
}

enum NotifyExecFailure {
    Cancelled,
    TimedOut,
    Error(NotifyError),
}

/// Runs an arbitrary local executable via direct `execve` (zero shell interpolation) with
/// process-group isolation, non-blocking stdout/stderr drain, optional cancellation serialized
/// strictly with the spawn decision (`Astra M4`), and a hard wall-clock ceiling (`M8`).
#[allow(unsafe_code, clippy::too_many_lines)]
fn run_bounded_command(
    exe: &Path,
    argv: &[String],
    hard_timeout: Duration,
    cancel_guard: Option<(&Mutex<ConfirmationCancelState>, &AtomicBool)>,
    #[cfg(test)] spawn_counter: Option<&std::sync::atomic::AtomicUsize>,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), NotifyExecFailure> {
    const MAX_NOTIFY_OUTPUT_BYTES: usize = 64 * 1024;
    const MAX_IO_PER_TICK: usize = 16 * 1024;

    if !exe.is_file() {
        return Err(NotifyExecFailure::Error(NotifyError::MissingExecutable(
            exe.to_string_lossy().into_owned(),
        )));
    }
    let mut cmd = Command::new(exe);
    cmd.args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    cmd.process_group(0);

    let cancel_flag = cancel_guard.map(|(_, f)| f);
    // Serialize the cancellation check with `cmd.spawn()` under `cancel_state` mutex so a
    // cancellation arriving after registration and before spawn can NEVER launch a child (`Astra M4`).
    let mut child = if let Some((lock, flag)) = cancel_guard {
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if flag.load(Ordering::SeqCst) {
            return Err(NotifyExecFailure::Cancelled);
        }
        #[cfg(test)]
        if let Some(c) = spawn_counter {
            c.fetch_add(1, Ordering::SeqCst);
        }
        cmd.spawn().map_err(|e| {
            NotifyExecFailure::Error(NotifyError::ExecutionFailed(format!(
                "failed to spawn {}: {e}",
                exe.display()
            )))
        })?
    } else {
        #[cfg(test)]
        if let Some(c) = spawn_counter {
            c.fetch_add(1, Ordering::SeqCst);
        }
        cmd.spawn().map_err(|e| {
            NotifyExecFailure::Error(NotifyError::ExecutionFailed(format!(
                "failed to spawn {}: {e}",
                exe.display()
            )))
        })?
    };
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
                "failed setting non-blocking stdout pipe".to_string(),
            )));
        }
        if let Some(ref s) = stderr_pipe
            && !set_fd_nonblocking(s.as_raw_fd())
        {
            kill_notify_group(child_pid);
            let _ = child.kill();
            let _ = child.wait();
            return Err(NotifyExecFailure::Error(NotifyError::ExecutionFailed(
                "failed setting non-blocking stderr pipe".to_string(),
            )));
        }
    }

    let hard_deadline = Instant::now() + hard_timeout;
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut cancelled = false;
    let mut timed_out = false;

    let exit_status = loop {
        if cancel_flag.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            cancelled = true;
            break None;
        }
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
                if cancel_flag.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                    cancelled = true;
                    break None;
                }
                if Instant::now() >= hard_deadline {
                    timed_out = true;
                    break None;
                }
            }
            Err(_) => break None,
        }
    };

    kill_notify_group(child_pid);
    if cancelled {
        let _ = child.kill();
        let _ = child.wait();
        drop(stdout_pipe);
        drop(stderr_pipe);
        return Err(NotifyExecFailure::Cancelled);
    }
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
            "failed waiting for notifier exit".to_string(),
        )));
    };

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

/// Builds the pure-argv `/usr/bin/osascript` command vector for Focus-respecting normal or
/// silent quiet-hours macOS notifications (ZERO string interpolation, `ADR-0011`, `H5`, `M1`).
pub fn build_macos_osascript_normal_argv(alert: &BasicAlert) -> Vec<String> {
    let display_stmt = if alert.sound == AlertSoundPolicy::Silent {
        "display notification (item 1 of argv) with title (item 2 of argv)".to_string()
    } else {
        "display notification (item 1 of argv) with title (item 2 of argv) sound name \"default\""
            .to_string()
    };
    vec![
        "-e".to_string(),
        "on run argv".to_string(),
        "-e".to_string(),
        display_stmt,
        "-e".to_string(),
        "end run".to_string(),
        "--".to_string(),
        alert.body.clone(),
        alert.title.clone(),
    ]
}

fn dispatch_macos_osascript_normal(alert: &BasicAlert) -> NotifyDispatchOutcome {
    let exe = Path::new("/usr/bin/osascript");
    let argv = build_macos_osascript_normal_argv(alert);
    let route = if alert.sound == AlertSoundPolicy::Silent {
        "os_fallback:osascript_silent"
    } else {
        "os_fallback:osascript"
    };
    match run_bounded_command(
        exe,
        &argv,
        Duration::from_secs(4),
        None,
        #[cfg(test)]
        None,
    ) {
        Ok((status, _, _)) if status.success() => NotifyDispatchOutcome::Submitted {
            route: route.to_string(),
            detail: None,
        },
        Ok((status, _, stderr_bytes)) => NotifyDispatchOutcome::Rejected {
            reason: format!(
                "osascript exited {:?}: {}",
                status.code(),
                String::from_utf8_lossy(&stderr_bytes).trim()
            ),
        },
        Err(NotifyExecFailure::TimedOut | NotifyExecFailure::Cancelled) => {
            NotifyDispatchOutcome::Uncertain {
                reason: "osascript normal notification timed out after 4s".to_string(),
            }
        }
        Err(NotifyExecFailure::Error(NotifyError::MissingExecutable(msg))) => {
            NotifyDispatchOutcome::Unavailable { reason: msg }
        }
        Err(NotifyExecFailure::Error(err)) => NotifyDispatchOutcome::Rejected {
            reason: err.to_string(),
        },
    }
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
    fn supports_interactive_confirmation(&self) -> bool {
        validate_non_temp_bundle_path(&self.app_bundle_path).is_ok()
            && self.executable_path().is_file()
    }

    fn send_alert(&self, alert: &BasicAlert) -> NotifyDispatchOutcome {
        let argv = self.build_alert_argv(alert);
        let route = match alert.urgency {
            AlertUrgency::Urgent => "swift_notifier:urgent",
            AlertUrgency::Normal => "swift_notifier:normal",
        };
        match self.run_bounded_exec(&argv, Duration::from_secs(10)) {
            Ok((status, stdout_bytes, stderr_bytes)) => {
                let stdout_str = String::from_utf8_lossy(&stdout_bytes);
                let parsed = Self::parse_notify_response(&stdout_str, &alert.alert_id, route);
                if !status.success() {
                    // Only treat a non-zero exit as `Rejected` when stdout carries correlated
                    // JSON explicitly proving pre-submission rejection (`H5`). Any unproven
                    // post-spawn crash/error MUST remain `Uncertain` so callers never auto-retry!
                    if let NotifyDispatchOutcome::Rejected { reason } = parsed {
                        return NotifyDispatchOutcome::Rejected { reason };
                    }
                    let err_txt = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
                    return NotifyDispatchOutcome::Uncertain {
                        reason: if err_txt.is_empty() {
                            format!(
                                "CallyardNotifier exited {:?} without correlated rejection JSON",
                                status.code()
                            )
                        } else {
                            format!(
                                "CallyardNotifier exited {:?} without correlated rejection JSON: {err_txt}",
                                status.code()
                            )
                        },
                    };
                }
                parsed
            }
            Err(NotifyExecFailure::TimedOut | NotifyExecFailure::Cancelled) => {
                NotifyDispatchOutcome::Uncertain {
                    reason: "CallyardNotifier alert subprocess timed out after 10s".to_string(),
                }
            }
            Err(NotifyExecFailure::Error(
                NotifyError::MissingExecutable(msg) | NotifyError::UnsafeTempBundlePath(msg),
            )) => NotifyDispatchOutcome::Unavailable { reason: msg },
            Err(NotifyExecFailure::Error(err)) => NotifyDispatchOutcome::Uncertain {
                reason: err.to_string(),
            },
        }
    }

    fn send_rich_alert(&self, alert: &RichAlert) -> NotifyDispatchOutcome {
        let argv = self.build_rich_alert_argv(alert);
        let route = match alert.urgency {
            AlertUrgency::Urgent => "swift_notifier:urgent",
            AlertUrgency::Normal => "swift_notifier:normal",
        };
        match self.run_bounded_exec(&argv, Duration::from_secs(12)) {
            Ok((status, stdout_bytes, stderr_bytes)) => {
                let stdout_str = String::from_utf8_lossy(&stdout_bytes);
                let parsed = Self::parse_notify_response(&stdout_str, &alert.alert_id, route);
                if !status.success() {
                    // Preserve `Uncertain` on unproven post-spawn failures so `router.rs` never
                    // retries an already-submitted urgent notification via OS fallback (`H5`).
                    if let NotifyDispatchOutcome::Rejected { reason } = parsed {
                        return NotifyDispatchOutcome::Rejected { reason };
                    }
                    let err_txt = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
                    return NotifyDispatchOutcome::Uncertain {
                        reason: if err_txt.is_empty() {
                            format!(
                                "CallyardNotifier exited {:?} without correlated rejection JSON",
                                status.code()
                            )
                        } else {
                            format!(
                                "CallyardNotifier exited {:?} without correlated rejection JSON: {err_txt}",
                                status.code()
                            )
                        },
                    };
                }
                parsed
            }
            Err(NotifyExecFailure::TimedOut | NotifyExecFailure::Cancelled) => {
                NotifyDispatchOutcome::Uncertain {
                    reason: "CallyardNotifier rich alert subprocess timed out after 12s"
                        .to_string(),
                }
            }
            Err(NotifyExecFailure::Error(
                NotifyError::MissingExecutable(msg) | NotifyError::UnsafeTempBundlePath(msg),
            )) => NotifyDispatchOutcome::Unavailable { reason: msg },
            Err(NotifyExecFailure::Error(err)) => NotifyDispatchOutcome::Uncertain {
                reason: err.to_string(),
            },
        }
    }

    fn send_os_normal_fallback(&self, alert: &BasicAlert) -> NotifyDispatchOutcome {
        dispatch_macos_osascript_normal(alert)
    }

    fn prompt_confirmation(&self, notice: &ConfirmationNotice) -> ConfirmationOutcome {
        let hard_timeout =
            std::time::Duration::from_secs(notice.timeout_secs.clamp(5, 300).saturating_add(10));
        self.prompt_confirmation_with_timeout(notice, hard_timeout)
    }

    fn withdraw_notification(&self, id: &str) {
        if id.trim().is_empty() {
            return;
        }
        let argv = vec!["withdraw".to_string(), "--id".to_string(), id.to_string()];
        let _ = self.run_bounded_exec(&argv, Duration::from_secs(3));
    }

    fn cancel_confirmation(&self, confirmation_id: &str) {
        if confirmation_id.trim().is_empty() {
            return;
        }
        let mut st = self
            .cancel_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(flag) = st.active.get(confirmation_id) {
            flag.store(true, Ordering::SeqCst);
        } else if !st.pre_cancelled.iter().any(|id| id == confirmation_id) {
            if st.pre_cancelled.len() >= 512 {
                st.pre_cancelled.pop_front();
            }
            st.pre_cancelled.push_back(confirmation_id.to_string());
        }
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
            review_only: false,
        };
        let c_argv = notifier.build_confirm_argv(&notice);
        assert_eq!(c_argv[0], "confirm");
        assert!(c_argv.contains(&"Ping.aiff".to_string()));
        assert!(c_argv.contains(&"deadbeef0011".to_string()));
        assert!(!c_argv.contains(&"--review-only".to_string()));

        let mut ro_notice = notice.clone();
        ro_notice.review_only = true;
        let ro_argv = notifier.build_confirm_argv(&ro_notice);
        assert!(ro_argv.contains(&"--review-only".to_string()));
        assert!(matches!(
            MacOsSwiftNotifier::parse_confirm_response(
                r#"{"confirmationId":"cfm-abc123","bindingSha256":"deadbeef0011","decision":"approved"}"#,
                &ro_notice,
            ),
            ConfirmationOutcome::Unavailable(_)
        ));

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
            .prompt_confirmation_with_timeout(&notice, std::time::Duration::from_secs(12));
        assert_eq!(
            gc_outcome,
            ConfirmationOutcome::Approved {
                confirmation_id: "cfm-abc123".to_string(),
                binding_sha256: "deadbeef0011".to_string(),
            }
        );
        assert!(
            t_gc.elapsed() < std::time::Duration::from_secs(10),
            "setsid grandchild holding stdout (sleeping 30s) must not block notifier return (took {:?})",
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

    #[test]
    fn quiet_hours_parses_overnight_same_day_and_rejects_invalid_specs() {
        let overnight = QuietHoursSpec::parse("22:00-07:00").expect("overnight");
        assert_eq!(overnight.to_string(), "22:00-07:00");
        // UTC midnight = 00:00 -> active at UTC+0; at UTC-7 (17:00 local) -> inactive!
        assert!(overnight.is_active_at(0, 0));
        assert!(!overnight.is_active_at(0, -420));
        // 21:59 UTC -> inactive; 22:00 UTC -> active; 06:59 UTC -> active; 07:00 UTC -> inactive!
        assert!(!overnight.is_active_at(21 * 3600 + 59 * 60, 0));
        assert!(overnight.is_active_at(22 * 3600, 0));
        assert!(overnight.is_active_at(6 * 3600 + 59 * 60, 0));
        assert!(!overnight.is_active_at(7 * 3600, 0));

        let midday = QuietHoursSpec::parse("13:00-14:30").expect("midday");
        assert!(!midday.is_active_at(12 * 3600 + 59 * 60, 0));
        assert!(midday.is_active_at(13 * 3600, 0));
        assert!(midday.is_active_at(14 * 3600 + 29 * 60, 0));
        assert!(!midday.is_active_at(14 * 3600 + 30 * 60, 0));

        for bad in [
            "",
            "22:00",
            "25:00-07:00",
            "22:60-07:00",
            "22:00-22:00",
            "abc-def",
        ] {
            assert!(
                QuietHoursSpec::parse(bad).is_err(),
                "invalid quiet-hours `{bad}` must be rejected"
            );
        }

        assert_eq!(parse_human_duration_secs("30m").unwrap(), 1800);
        assert_eq!(parse_human_duration_secs("2h").unwrap(), 7200);
        assert_eq!(parse_human_duration_secs("1h30m").unwrap(), 5400);
        assert_eq!(parse_human_duration_secs("45s").unwrap(), 45);
        assert!(parse_human_duration_secs("0m").is_err());
        assert!(parse_human_duration_secs("abc").is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn routes_normal_host_first_urgent_swift_first_and_silences_quiet_hours() {
        use std::sync::Mutex;

        use callyard_hosts::{
            FocusOutcome, HostError, HostLifecycleEvent, HostSurfaceLocation, NotifyNormalOutcome,
            OsWindowMeta, SurfaceValidity, TerminalHost, TerminalHostKind,
        };

        struct FakeHost {
            kind: TerminalHostKind,
            deliver_normal: bool,
            normal_calls: Mutex<usize>,
        }

        impl TerminalHost for FakeHost {
            fn kind(&self) -> TerminalHostKind {
                self.kind
            }
            fn locate_from_env(
                &self,
                _env: &std::collections::HashMap<String, String>,
                _root_pid: u32,
                _tty: Option<&str>,
                _cwd: Option<&str>,
                _resume_cmd: Option<&str>,
            ) -> Result<Option<HostSurfaceLocation>, HostError> {
                Ok(None)
            }
            fn validate(
                &self,
                surface: &HostSurfaceLocation,
            ) -> Result<SurfaceValidity, HostError> {
                Ok(SurfaceValidity::Live(Box::new(surface.clone())))
            }
            fn focus(&self, _surface: &HostSurfaceLocation) -> Result<FocusOutcome, HostError> {
                Ok(FocusOutcome::Focused)
            }
            fn notify_normal(
                &self,
                _surface: &HostSurfaceLocation,
                _title: &str,
                _body: &str,
            ) -> Result<NotifyNormalOutcome, HostError> {
                *self.normal_calls.lock().unwrap() += 1;
                if self.deliver_normal {
                    Ok(NotifyNormalOutcome::Delivered)
                } else {
                    Ok(NotifyNormalOutcome::FallbackRequired {
                        reason: "host has no native notify".to_string(),
                    })
                }
            }
            fn probe_lifecycle(
                &self,
                _host_instance: &str,
                _surfaces: &[HostSurfaceLocation],
            ) -> Result<Vec<HostLifecycleEvent>, HostError> {
                Ok(Vec::new())
            }
        }

        struct FakeNotifier {
            sent_rich: Mutex<Vec<RichAlert>>,
            sent_os_fallback: Mutex<Vec<BasicAlert>>,
            rich_outcome: Mutex<Option<NotifyDispatchOutcome>>,
            os_fallback_outcome: Mutex<Option<NotifyDispatchOutcome>>,
        }
        impl NotifierBackend for FakeNotifier {
            fn send_alert(&self, alert: &BasicAlert) -> NotifyDispatchOutcome {
                NotifyDispatchOutcome::Submitted {
                    route: format!("fake:{}", alert.alert_id),
                    detail: None,
                }
            }
            fn send_rich_alert(&self, alert: &RichAlert) -> NotifyDispatchOutcome {
                self.sent_rich.lock().unwrap().push(alert.clone());
                if let Some(custom) = self.rich_outcome.lock().unwrap().clone() {
                    return custom;
                }
                NotifyDispatchOutcome::Submitted {
                    route: "swift_notifier:urgent".to_string(),
                    detail: None,
                }
            }
            fn send_os_normal_fallback(&self, alert: &BasicAlert) -> NotifyDispatchOutcome {
                self.sent_os_fallback.lock().unwrap().push(alert.clone());
                if let Some(custom) = self.os_fallback_outcome.lock().unwrap().clone() {
                    return custom;
                }
                NotifyDispatchOutcome::Submitted {
                    route: if alert.sound == AlertSoundPolicy::Silent {
                        "os_fallback:osascript_silent".to_string()
                    } else {
                        "os_fallback:osascript".to_string()
                    },
                    detail: None,
                }
            }
            fn prompt_confirmation(&self, _notice: &ConfirmationNotice) -> ConfirmationOutcome {
                ConfirmationOutcome::Denied
            }
        }

        let surf_cmux = HostSurfaceLocation {
            host_kind: TerminalHostKind::Cmux2,
            host_instance: "cmux-1".to_string(),
            surface_id: "term_1".to_string(),
            socket_path: None,
            workspace_id: None,
            pane_id: None,
            tab_id: None,
            tty: None,
            cwd: None,
            resume_cmd: Some("claude --resume s1".to_string()),
            os_window: OsWindowMeta::default(),
        };
        let cmux_host = FakeHost {
            kind: TerminalHostKind::Cmux2,
            deliver_normal: true,
            normal_calls: Mutex::new(0),
        };
        let rex_host = FakeHost {
            kind: TerminalHostKind::Rex,
            deliver_normal: false,
            normal_calls: Mutex::new(0),
        };
        let notifier = FakeNotifier {
            sent_rich: Mutex::new(Vec::new()),
            sent_os_fallback: Mutex::new(Vec::new()),
            rich_outcome: Mutex::new(None),
            os_fallback_outcome: Mutex::new(None),
        };

        // 1. Normal alert on cmux2 -> delivered via host:cmux2 (Swift notifier NOT called!).
        let req_norm = RoutedAlertRequest {
            alert_id: "alrt-1".to_string(),
            sender_name: "backend".to_string(),
            title: "Callyard @backend".to_string(),
            body: "migration ready".to_string(),
            urgency: AlertUrgency::Normal,
            configured_urgent_sound: AlertSoundPolicy::Named("Glass.aiff".to_string()),
            paired_audio_fallback_opt_in: true,
            quiet_hours_active: false,
            focus_bin: Some(PathBuf::from("/usr/local/bin/callyard")),
            focus_runtime_dir: None,
            resume_cmd: Some("claude --resume s1".to_string()),
            host_surface: Some(surf_cmux.clone()),
        };
        let r1 = route_human_alert(&req_norm, Some(&cmux_host), &notifier);
        assert_eq!(r1.route_taken, "host:cmux2");
        assert!(r1.delivered);
        assert!(notifier.sent_rich.lock().unwrap().is_empty());
        assert!(notifier.sent_os_fallback.lock().unwrap().is_empty());

        // 2. Normal alert on rex (FallbackRequired) -> Focus-respecting OS normal fallback,
        //    NEVER touching the Focus-allowed `dev.callyard.notifier` Swift app (`ADR-0011`, `M1`)!
        let mut req_rex = req_norm.clone();
        req_rex.alert_id = "alrt-2".to_string();
        let r2 = route_human_alert(&req_rex, Some(&rex_host), &notifier);
        assert_eq!(r2.route_taken, "os_fallback:osascript");
        assert!(r2.delivered);
        assert!(notifier.sent_rich.lock().unwrap().is_empty());
        assert_eq!(notifier.sent_os_fallback.lock().unwrap().len(), 1);
        assert_eq!(
            notifier.sent_os_fallback.lock().unwrap()[0].urgency,
            AlertUrgency::Normal
        );

        // 3. Urgent alert on cmux2 -> SKIPS cmux notify, goes straight to Swift notifier with configured sound!
        let mut req_urg = req_norm.clone();
        req_urg.alert_id = "alrt-3".to_string();
        req_urg.urgency = AlertUrgency::Urgent;
        let r3 = route_human_alert(&req_urg, Some(&cmux_host), &notifier);
        assert_eq!(r3.route_taken, "swift_notifier:urgent");
        assert!(r3.delivered);
        assert!(r3.paired_audio_fallback_used);
        assert_eq!(*cmux_host.normal_calls.lock().unwrap(), 1);
        let last = notifier.sent_rich.lock().unwrap().last().unwrap().clone();
        assert_eq!(last.urgency, AlertUrgency::Urgent);
        assert_eq!(
            last.sound,
            AlertSoundPolicy::Named("Glass.aiff".to_string())
        );
        assert!(last.paired_audio_fallback);

        // 4. Urgent alert during QUIET HOURS -> silenced & downgraded to Focus-respecting silent
        //    OS notification, ZERO Swift Focus-allowed calls, ZERO paired audio (`M1`)!
        let mut req_qh = req_urg.clone();
        req_qh.alert_id = "alrt-4".to_string();
        req_qh.quiet_hours_active = true;
        let r4 = route_human_alert(&req_qh, Some(&rex_host), &notifier);
        assert_eq!(r4.route_taken, "os_fallback:osascript_silent");
        assert!(r4.delivered);
        assert!(r4.quiet_hours_silenced);
        assert_eq!(r4.effective_urgency, AlertUrgency::Normal);
        assert_eq!(r4.effective_sound, AlertSoundPolicy::Silent);
        assert!(!r4.paired_audio_fallback_used);
        assert_eq!(notifier.sent_rich.lock().unwrap().len(), 1);
        let last_qh = notifier
            .sent_os_fallback
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .clone();
        assert_eq!(last_qh.sound, AlertSoundPolicy::Silent);

        // 5. `NoopNotifier` honestly reports `Unavailable` (delivered=false, suppressed_reason set, `H5`)!
        let r_noop = route_human_alert(&req_urg, None, &NoopNotifier);
        assert!(!r_noop.delivered);
        assert_eq!(
            r_noop.suppressed_reason.as_deref(),
            Some("notifier_unavailable")
        );

        // 6. Uncertain Swift submission MUST NOT auto-resubmit to OS fallback (`H5`)!
        *notifier.rich_outcome.lock().unwrap() = Some(NotifyDispatchOutcome::Uncertain {
            reason: "timed out after spawn".to_string(),
        });
        let before_fb = notifier.sent_os_fallback.lock().unwrap().len();
        let r_unc = route_human_alert(&req_urg, None, &notifier);
        assert!(!r_unc.delivered);
        assert!(r_unc.uncertain);
        assert_eq!(r_unc.route_taken, "swift_notifier:uncertain");
        assert_eq!(notifier.sent_os_fallback.lock().unwrap().len(), before_fb);

        // 7. Swift definite `Rejected` (`addError != "none"`) falls back to Focus-respecting OS normal!
        *notifier.rich_outcome.lock().unwrap() = Some(NotifyDispatchOutcome::Rejected {
            reason: "UNUserNotificationCenter addError: denied".to_string(),
        });
        let r_rej = route_human_alert(&req_urg, None, &notifier);
        assert!(r_rej.delivered);
        assert_eq!(r_rej.route_taken, "os_fallback:osascript");
        assert_eq!(
            notifier.sent_os_fallback.lock().unwrap().len(),
            before_fb + 1
        );

        // 8. `parse_notify_response` rejects `addError != "none"` and mismatched `requestedId` (`H5`)!
        let bad_add = r#"{"mode":"notify","requestedId":"alrt-3","addError":"Notifications are not allowed"}"#;
        assert!(matches!(
            MacOsSwiftNotifier::parse_notify_response(bad_add, "alrt-3", "swift_notifier:urgent"),
            NotifyDispatchOutcome::Rejected { .. }
        ));
        let good_add = r#"{"mode":"notify","requestedId":"alrt-3","addError":"none"}"#;
        assert!(matches!(
            MacOsSwiftNotifier::parse_notify_response(good_add, "alrt-3", "swift_notifier:urgent"),
            NotifyDispatchOutcome::Submitted { .. }
        ));

        // 9. `build_rich_alert_argv` includes `--keep`, `--wait-sec`, click-to-focus & paired-audio flags (`H7`)!
        let sw = MacOsSwiftNotifier::new(
            PathBuf::from("/Users/example/.local/share/callyard/CallyardNotifier.app"),
            AlertSoundPolicy::Named("Glass.aiff".to_string()),
        )
        .unwrap();
        let rargv = sw.build_rich_alert_argv(&last);
        assert!(rargv.contains(&"--keep".to_string()));
        assert!(rargv.contains(&"--wait-sec".to_string()));
        assert!(rargv.contains(&"--alert-id".to_string()));
        assert!(rargv.contains(&"--focus-bin".to_string()));
        assert!(rargv.contains(&"--resume-cmd".to_string()));
        assert!(rargv.contains(&"--paired-audio-fallback".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn swift_notifier_unproven_nonzero_exit_remains_uncertain_while_correlated_error_rejects() {
        use std::os::unix::fs::PermissionsExt;

        // Place test fake `.app` under `CARGO_TARGET_TMPDIR` or workspace target dir (never `/tmp`,
        // since `MacOsSwiftNotifier` rejects `/tmp` bundle paths per `ADR-0011`!).
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-swift-uncertain")
            .join(format!("pid-{}", std::process::id()));
        let app_unc = base.join("Uncertain.app");
        let exe_unc = app_unc.join("Contents/MacOS/CallyardNotifier");
        std::fs::create_dir_all(exe_unc.parent().unwrap()).unwrap();
        std::fs::write(&exe_unc, "#!/bin/sh\necho 'boom' >&2\nexit 1\n").unwrap();
        std::fs::set_permissions(&exe_unc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sw_unc = MacOsSwiftNotifier::new(app_unc, AlertSoundPolicy::SystemDefault).unwrap();
        let rich = RichAlert {
            alert_id: "alrt-unc-1".to_string(),
            title: "T".to_string(),
            body: "B".to_string(),
            urgency: AlertUrgency::Urgent,
            sound: AlertSoundPolicy::SystemDefault,
            paired_audio_fallback: false,
            focus_bin: None,
            focus_runtime_dir: None,
            resume_cmd: None,
        };
        assert!(
            matches!(
                sw_unc.send_rich_alert(&rich),
                NotifyDispatchOutcome::Uncertain { .. }
            ),
            "unproven non-zero exit without correlated rejection JSON MUST remain Uncertain (`H5`)"
        );

        let app_rej = base.join("Rejected.app");
        let exe_rej = app_rej.join("Contents/MacOS/CallyardNotifier");
        std::fs::create_dir_all(exe_rej.parent().unwrap()).unwrap();
        std::fs::write(
            &exe_rej,
            "#!/bin/sh\nprintf '{\"mode\":\"notify\",\"requestedId\":\"alrt-unc-1\",\"addError\":\"denied\"}\\n'\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&exe_rej, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sw_rej = MacOsSwiftNotifier::new(app_rej, AlertSoundPolicy::SystemDefault).unwrap();
        assert!(
            matches!(
                sw_rej.send_rich_alert(&rich),
                NotifyDispatchOutcome::Rejected { .. }
            ),
            "correlated non-none addError JSON MUST return Rejected (`H5`)"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cancel_before_prompt_startup_returns_cancelled_without_spawning() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-swift-precancel")
            .join(format!("pid-{}", std::process::id()));
        let app = base.join("PreCancel.app");
        let exe = app.join("Contents/MacOS/CallyardNotifier");
        let marker = base.join("SHOULD_NOT_EXIST");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        let marker_lit = marker.to_string_lossy();
        std::fs::write(
            &exe,
            format!("#!/bin/sh\ntouch \"{marker_lit}\"\nsleep 30\n"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let notifier = MacOsSwiftNotifier::new(app, AlertSoundPolicy::SystemDefault).unwrap();
        // Cancel BEFORE `prompt_confirmation_with_timeout` ever starts (`Astra M6 / Opus Low-3`)!
        notifier.cancel_confirmation("cfm-precancel-1");
        let notice = ConfirmationNotice {
            confirmation_id: "cfm-precancel-1".to_string(),
            action_kind: "guardrails".to_string(),
            binding_sha256: "deadbeef".to_string(),
            summary: "test".to_string(),
            timeout_secs: 30,
            review_only: false,
        };
        let t0 = std::time::Instant::now();
        let outcome = notifier.prompt_confirmation_with_timeout(&notice, Duration::from_secs(10));
        assert_eq!(outcome, ConfirmationOutcome::Cancelled);
        assert!(t0.elapsed() < Duration::from_millis(500));
        assert!(
            !marker.exists(),
            "pre-cancelled confirmation MUST NOT spawn notifier subprocess"
        );

        // Astra M4: Cancel AFTER registration in `active` and BEFORE `cmd.spawn()`!
        let notice_mid = ConfirmationNotice {
            confirmation_id: "cfm-post-register-before-spawn".to_string(),
            action_kind: "guardrails".to_string(),
            binding_sha256: "cafebabe".to_string(),
            summary: "test mid-window cancel".to_string(),
            timeout_secs: 30,
            review_only: false,
        };
        let spawn_attempts = std::sync::atomic::AtomicUsize::new(0);
        let t1 = std::time::Instant::now();
        let mid_outcome = notifier.prompt_confirmation_inner(
            &notice_mid,
            Duration::from_secs(10),
            Some(&|| {
                notifier.cancel_confirmation("cfm-post-register-before-spawn");
            }),
            Some(&spawn_attempts),
        );
        assert_eq!(mid_outcome, ConfirmationOutcome::Cancelled);
        assert!(t1.elapsed() < Duration::from_millis(500));
        assert_eq!(
            spawn_attempts.load(Ordering::SeqCst),
            0,
            "Astra R6 M4: cmd.spawn() MUST NEVER be called when cancelled before spawn lock"
        );
        assert!(
            !marker.exists(),
            "Astra M4: cancellation after registration and before spawn MUST NOT launch child"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
