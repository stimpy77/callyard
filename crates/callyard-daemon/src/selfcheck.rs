//! Non-disruptive local self-check engine (`M6-02`, `H7`, `H9`, `M3`).
//!
//! Runs locally with **zero model turns** and **zero messages sent to real members**:
//! - Verifies runtime socket directory hygiene (`0700`, owner UID, non-symlink, `<= 80` bytes),
//!   live SQLite health (`PRAGMA quick_check` + live `foreign_keys`/`synchronous` pragmas, `M3`),
//!   installed binary/`cyrd`/plist/hook manifest integrity (`M3`), and per-harness config/plugin
//!   health across all 7 qualified harnesses.
//! - Reports the **actual (weakest active)** isolation boundary per harness from live attachments
//!   (and `"unknown (no active session)"` when no active attachment exists, `H9`) — NEVER
//!   hardcoding best-case sandbox assumptions.
//! - Resolves real harness versions off the hook path (cached by executable path & mtime, `H7`).
//! - Clearly distinguishes **`ok`**, **`not_yet_tested`**, and **`broken`**.

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use callyard_protocol::{
    GuardrailMode, IsolationBoundary, SelfCheckHarnessEntry, SelfCheckReport, classify_isolation,
    sha256_hex,
};
use callyard_store::Store;
use serde::Deserialize;

use crate::sys::{MAX_SOCKET_PATH_BYTES, current_euid, process_executable_path};

/// Meta key storing JSON map of `{ "<harness>": "<last_seen_version>" }`.
pub const META_SELFCHECK_VERSIONS: &str = "selfcheck_harness_versions_json";
/// Meta key storing the latest serialized [`SelfCheckReport`].
pub const META_SELFCHECK_LAST_REPORT: &str = "selfcheck_last_report_json";
/// Meta key storing the `daemon_gen` for which the first-start self-check already ran.
pub const META_SELFCHECK_LAST_GEN: &str = "selfcheck_last_daemon_gen";

/// Subset of `install-manifest.json` inspected by `selfcheck` (`M3`).
#[derive(Debug, Default, Deserialize)]
struct ManifestView {
    #[serde(default)]
    installed_bin_path: Option<String>,
    #[serde(default)]
    installed_bin_sha256: Option<String>,
    #[serde(default)]
    cyrd_symlink_path: Option<String>,
    #[serde(default)]
    launchd_plist_path: Option<String>,
    #[serde(default)]
    harnesses: BTreeMap<String, ManifestHarnessView>,
}

#[derive(Debug, Default, Deserialize)]
struct ManifestHarnessView {
    #[serde(default)]
    files: Vec<ManifestFileView>,
}

#[derive(Debug, Default, Clone, Deserialize)]
struct ManifestFileView {
    #[serde(default)]
    path: String,
    #[serde(default)]
    shared_json_config: bool,
}

/// Overridable harness config paths for deterministic testing and isolated environments.
#[derive(Debug, Clone)]
pub struct SelfCheckPaths {
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub claude_dir: PathBuf,
    pub codex_home: PathBuf,
    pub devin_config_dir: PathBuf,
    pub devin_data_dir: PathBuf,
    pub agy_dir: PathBuf,
    pub pi_dir: PathBuf,
    pub omp_dir: PathBuf,
    pub opencode_dir: PathBuf,
}

impl SelfCheckPaths {
    /// Resolves paths from standard environment variables (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`,
    /// `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `PI_CODING_AGENT_DIR`, `OMP_CODING_AGENT_DIR`, etc.).
    pub fn from_env(runtime_dir: PathBuf, state_dir: PathBuf) -> Self {
        let home = env::var("HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
        let xdg_cfg = env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| home.join(".config"), PathBuf::from);
        let xdg_data = env::var("XDG_DATA_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| home.join(".local/share"), PathBuf::from);
        let claude_dir = env::var("CLAUDE_CONFIG_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| home.join(".claude"), PathBuf::from);
        let codex_home = env::var("CODEX_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| home.join(".codex"), PathBuf::from);
        let pi_dir = env::var("PI_CODING_AGENT_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| home.join(".pi/agent"), PathBuf::from);
        let omp_dir = env::var("OMP_CODING_AGENT_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| home.join(".omp/agent"), PathBuf::from);
        Self {
            runtime_dir,
            state_dir,
            claude_dir,
            codex_home,
            devin_config_dir: xdg_cfg.join("devin"),
            devin_data_dir: xdg_data.join("devin"),
            agy_dir: home.join(".gemini/config"),
            pi_dir,
            omp_dir,
            opencode_dir: xdg_cfg.join("opencode"),
        }
    }
}

type VersionCacheKey = (String, PathBuf, Option<SystemTime>);

static HARNESS_VERSION_CACHE: OnceLock<Mutex<HashMap<VersionCacheKey, String>>> = OnceLock::new();

/// Resolves the real harness binary version off the hook path, cached by `(harness, exe_path, mtime)` (`H7`).
pub fn resolve_harness_version_cached(harness: &str, pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let exe = process_executable_path(pid)?;
    let exe_name = exe
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    // Skip generic runtimes (`node`, `bun`, `python`) unless executable name matches the harness;
    // try resolving harness binary on PATH only if needed.
    let target_exe = if exe_name.contains(&harness.to_ascii_lowercase())
        || matches!(
            exe_name.as_str(),
            "claude" | "codex" | "devin" | "agy" | "pi" | "omp" | "opencode"
        ) {
        exe
    } else {
        return None;
    };
    let mtime = fs::metadata(&target_exe)
        .ok()
        .and_then(|m| m.modified().ok());
    let key: VersionCacheKey = (harness.to_ascii_lowercase(), target_exe.clone(), mtime);

    let cache = HARNESS_VERSION_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(&key)
    {
        return Some(cached.clone());
    }

    let mut child = Command::new(&target_exe)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let out = child.wait_with_output().ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = extract_semver_token(&combined)?;
    if let Ok(mut guard) = cache.lock() {
        guard.insert(key, parsed.clone());
    }
    Some(parsed)
}

fn extract_semver_token(text: &str) -> Option<String> {
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | '[' | ']')) {
        let clean = tok.trim_start_matches('v');
        let mut parts = clean.split('.');
        let major = parts.next();
        let minor = parts.next();
        if let (Some(a), Some(b)) = (major, minor)
            && !a.is_empty()
            && !b.is_empty()
            && a.bytes().all(|x| x.is_ascii_digit())
            && b.bytes().all(|x| x.is_ascii_digit())
        {
            return Some(clean.to_string());
        }
    }
    None
}

/// Checks whether a first-start or harness-version-change self-check should run automatically.
pub fn should_auto_trigger_self_check(
    store: &Store,
    daemon_gen: i64,
    harness: &str,
    version: &str,
) -> Option<String> {
    let last_gen: i64 = store
        .get_meta_value(META_SELFCHECK_LAST_GEN)
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut versions: BTreeMap<String, String> = store
        .get_meta_value(META_SELFCHECK_VERSIONS)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let h_key = harness.trim().to_ascii_lowercase();
    let v_clean = version.trim().to_string();
    let version_changed = if !h_key.is_empty() && !v_clean.is_empty() && v_clean != "unknown" {
        versions.get(&h_key).is_some_and(|prev| prev != &v_clean)
    } else {
        false
    };
    let first_start = last_gen != daemon_gen;

    if !h_key.is_empty() && !v_clean.is_empty() && v_clean != "unknown" {
        versions.insert(h_key.clone(), v_clean.clone());
        if let Ok(raw) = serde_json::to_string(&versions) {
            let _ = store.set_meta_value(META_SELFCHECK_VERSIONS, &raw);
        }
    }
    if first_start {
        let _ = store.set_meta_value(META_SELFCHECK_LAST_GEN, &daemon_gen.to_string());
    }

    if version_changed {
        Some(format!("harness_version_change:{h_key}@{v_clean}"))
    } else if first_start {
        Some(format!("first_session_after_restart:gen={daemon_gen}"))
    } else {
        None
    }
}

/// Runs a non-disruptive local self-check (zero model turns, zero real-member messages).
/// When `persist_report` is `false` (e.g., offline read-only `doctor`, `M1`), writes ZERO rows.
#[allow(clippy::too_many_lines)]
pub fn run_non_disruptive_self_check(
    store: &Store,
    paths: &SelfCheckPaths,
    guardrails_mode: GuardrailMode,
    telemetry_enabled: bool,
    trigger: &str,
    now_secs: i64,
) -> SelfCheckReport {
    run_non_disruptive_self_check_inner(
        store,
        paths,
        guardrails_mode,
        telemetry_enabled,
        trigger,
        now_secs,
        true,
    )
}

/// Read-only variant used by offline `callyard doctor` (`M1`).
pub fn run_non_disruptive_self_check_readonly(
    store: &Store,
    paths: &SelfCheckPaths,
    guardrails_mode: GuardrailMode,
    telemetry_enabled: bool,
    trigger: &str,
    now_secs: i64,
) -> SelfCheckReport {
    run_non_disruptive_self_check_inner(
        store,
        paths,
        guardrails_mode,
        telemetry_enabled,
        trigger,
        now_secs,
        false,
    )
}

#[allow(clippy::too_many_lines)]
fn run_non_disruptive_self_check_inner(
    store: &Store,
    paths: &SelfCheckPaths,
    guardrails_mode: GuardrailMode,
    telemetry_enabled: bool,
    trigger: &str,
    now_secs: i64,
    persist_report: bool,
) -> SelfCheckReport {
    let mut broken_reasons = Vec::new();

    // 1. Runtime socket directory hygiene (`0700`, owner UID, non-symlink, `<= 80` bytes)
    let socket_dir_ok = check_runtime_dir_hygiene(&paths.runtime_dir, &mut broken_reasons);

    // 2. Live SQLite health (`PRAGMA quick_check` + live `foreign_keys` & `synchronous`, `M3`)
    let sqlite_ok = if store.check_live_sqlite_health() {
        true
    } else {
        broken_reasons.push(
            "SQLite live health check failed (quick_check or durability pragmas degraded)"
                .to_string(),
        );
        false
    };

    // 3. Manifest-backed binary / `cyrd` / plist verification (`M3`)
    let manifest_opt = load_and_verify_manifest(&paths.state_dir, &mut broken_reasons);

    // 4. Actual (weakest active) isolation boundary per harness from live attachments (`H9`)
    let active_modes = store.list_active_attachment_modes().unwrap_or_default();
    let iso_map = compute_actual_isolation_labels(&active_modes);
    let iso_for = |h: &str| -> String {
        iso_map
            .get(h)
            .cloned()
            .unwrap_or_else(|| "unknown (no active session)".to_string())
    };

    // 5. Recorded harness versions from live registrations
    let known_versions: BTreeMap<String, String> = store
        .get_meta_value(META_SELFCHECK_VERSIONS)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let manifest_harnesses = manifest_opt.as_ref().map(|m| &m.harnesses);

    let harnesses = vec![
        check_claude_harness(
            &paths.claude_dir,
            known_versions.get("claude").cloned(),
            iso_for("claude"),
            manifest_harnesses.and_then(|m| m.get("claude")),
            &mut broken_reasons,
        ),
        check_codex_harness(
            &paths.codex_home,
            known_versions.get("codex").cloned(),
            iso_for("codex"),
            manifest_harnesses.and_then(|m| m.get("codex")),
            &mut broken_reasons,
        ),
        check_devin_harness(
            &paths.devin_config_dir,
            &paths.devin_data_dir,
            known_versions.get("devin").cloned(),
            iso_for("devin"),
            manifest_harnesses.and_then(|m| m.get("devin")),
            &mut broken_reasons,
        ),
        check_plugin_harness(
            "agy",
            &paths.agy_dir,
            known_versions.get("agy").cloned(),
            iso_for("agy"),
            manifest_harnesses.and_then(|m| m.get("agy")),
            &mut broken_reasons,
        ),
        check_plugin_harness(
            "pi",
            &paths.pi_dir,
            known_versions.get("pi").cloned(),
            iso_for("pi"),
            manifest_harnesses.and_then(|m| m.get("pi")),
            &mut broken_reasons,
        ),
        check_plugin_harness(
            "omp",
            &paths.omp_dir,
            known_versions.get("omp").cloned(),
            iso_for("omp"),
            manifest_harnesses.and_then(|m| m.get("omp")),
            &mut broken_reasons,
        ),
        check_plugin_harness(
            "opencode",
            &paths.opencode_dir,
            known_versions.get("opencode").cloned(),
            iso_for("opencode"),
            manifest_harnesses.and_then(|m| m.get("opencode")),
            &mut broken_reasons,
        ),
    ];

    let overall_status = if !broken_reasons.is_empty() {
        "broken".to_string()
    } else if harnesses.iter().any(|h| h.status == "ok") {
        "ok".to_string()
    } else {
        "not_yet_tested".to_string()
    };

    let report = SelfCheckReport {
        checked_at: now_secs,
        trigger: trigger.to_string(),
        overall_status,
        guardrails_mode,
        telemetry_enabled,
        socket_dir_ok,
        sqlite_ok,
        harnesses,
        broken_reasons,
    };

    if persist_report && let Ok(raw) = serde_json::to_string(&report) {
        let _ = store.set_meta_value(META_SELFCHECK_LAST_REPORT, &raw);
    }
    report
}

fn isolation_weakness_rank(b: IsolationBoundary) -> u8 {
    match b {
        IsolationBoundary::OperatorTerminal => 0,
        IsolationBoundary::OsIsolatedReadWriteConfined => 1,
        IsolationBoundary::OsIsolatedWriteConfined => 2,
        IsolationBoundary::NoOsIsolationBestEffort => 3,
    }
}

/// Computes the weakest active [`IsolationBoundary`] label per harness (`H9`).
fn compute_actual_isolation_labels(
    active_modes: &[(String, String, String)],
) -> BTreeMap<String, String> {
    let mut weakest: BTreeMap<String, (u8, String)> = BTreeMap::new();
    for (harness, sandbox_mode, permission_mode) in active_modes {
        let key = harness.to_ascii_lowercase();
        let boundary = classify_isolation(&key, sandbox_mode, permission_mode);
        let rank = isolation_weakness_rank(boundary);
        let label = format!(
            "{} (sandbox={sandbox_mode}, perm={permission_mode})",
            boundary.display_label()
        );
        match weakest.get(&key) {
            Some((prev_rank, _)) if *prev_rank >= rank => {}
            _ => {
                weakest.insert(key, (rank, label));
            }
        }
    }
    weakest.into_iter().map(|(k, (_, v))| (k, v)).collect()
}

fn load_and_verify_manifest(
    state_dir: &Path,
    broken_reasons: &mut Vec<String>,
) -> Option<ManifestView> {
    let manifest_path = state_dir.join("install-manifest.json");
    if !manifest_path.exists() {
        return None;
    }
    let raw = match fs::read_to_string(&manifest_path) {
        Ok(r) => r,
        Err(e) => {
            broken_reasons.push(format!(
                "install manifest {} unreadable: {e}",
                manifest_path.display()
            ));
            return None;
        }
    };
    let manifest: ManifestView = match serde_json::from_str(&raw) {
        Ok(m) => m,
        Err(e) => {
            broken_reasons.push(format!(
                "install manifest {} is corrupt JSON: {e}",
                manifest_path.display()
            ));
            return None;
        }
    };
    if let Some(ref bin_p) = manifest.installed_bin_path {
        let p = Path::new(bin_p);
        if !p.is_file() {
            broken_reasons.push(format!("installed callyard binary missing at {bin_p}"));
        } else if let Some(ref expected_sha) = manifest.installed_bin_sha256
            && let Ok(bytes) = fs::read(p)
            && sha256_hex(&bytes) != *expected_sha
        {
            broken_reasons.push(format!(
                "installed callyard binary SHA-256 diverged from manifest at {bin_p}"
            ));
        }
    }
    if let Some(ref cyrd_p) = manifest.cyrd_symlink_path {
        let p = Path::new(cyrd_p);
        match fs::read_link(p) {
            Ok(target) if target.to_string_lossy() == "callyard" => {}
            Ok(other) => broken_reasons.push(format!(
                "cyrd symlink at {cyrd_p} points to unexpected target `{}`",
                other.display()
            )),
            Err(_) => broken_reasons.push(format!("cyrd symlink missing or broken at {cyrd_p}")),
        }
    }
    if let Some(ref plist_p) = manifest.launchd_plist_path
        && !Path::new(plist_p).is_file()
    {
        broken_reasons.push(format!("launchd plist missing at {plist_p}"));
    }
    Some(manifest)
}

fn verify_manifest_harness_files(
    harness: &str,
    entry: &ManifestHarnessView,
    broken_reasons: &mut Vec<String>,
) -> Option<String> {
    for f in &entry.files {
        let p = Path::new(&f.path);
        if !p.is_file() {
            let msg = format!("{harness} manifest-tracked file missing: {}", f.path);
            broken_reasons.push(msg.clone());
            return Some(msg);
        }
        if p.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            && fs::read_to_string(p)
                .ok()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .is_none_or(|v| !v.is_object())
        {
            let msg = format!("{harness} config/hook JSON is corrupt: {}", f.path);
            broken_reasons.push(msg.clone());
            return Some(msg);
        }
        let _ = f.shared_json_config;
    }
    None
}

fn check_runtime_dir_hygiene(rt_dir: &Path, broken_reasons: &mut Vec<String>) -> bool {
    let broker_len = rt_dir.join("broker.sock").as_os_str().len();
    if broker_len > MAX_SOCKET_PATH_BYTES {
        broken_reasons.push(format!(
            "runtime socket path length {broker_len} exceeds {MAX_SOCKET_PATH_BYTES}-byte ceiling"
        ));
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(rt_dir) else {
        return true;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        broken_reasons.push(format!(
            "runtime dir `{}` is a symlink or non-directory",
            rt_dir.display()
        ));
        return false;
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        broken_reasons.push(format!(
            "runtime dir `{}` has permissive mode {:o} (expected 0700)",
            rt_dir.display(),
            mode
        ));
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != current_euid() {
            broken_reasons.push(format!(
                "runtime dir `{}` owned by UID {} != {}",
                rt_dir.display(),
                meta.uid(),
                current_euid()
            ));
            return false;
        }
    }
    true
}

fn check_claude_harness(
    claude_dir: &Path,
    version: Option<String>,
    isolation_label: String,
    manifest_entry: Option<&ManifestHarnessView>,
    broken_reasons: &mut Vec<String>,
) -> SelfCheckHarnessEntry {
    if let Some(me) = manifest_entry
        && let Some(err) = verify_manifest_harness_files("claude", me, broken_reasons)
    {
        return SelfCheckHarnessEntry {
            harness: "claude".to_string(),
            status: "broken".to_string(),
            version,
            isolation_label,
            detail: err,
        };
    }
    let settings = claude_dir.join("settings.json");
    let plugin_dir = claude_dir.join("callyard-plugin");
    if !settings.exists() && !plugin_dir.exists() && manifest_entry.is_none() {
        return SelfCheckHarnessEntry {
            harness: "claude".to_string(),
            status: "not_yet_tested".to_string(),
            version,
            isolation_label,
            detail: "no Callyard Claude hooks installed yet".to_string(),
        };
    }
    if settings.exists() {
        match fs::read_to_string(&settings)
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        {
            Some(val) if val.is_object() => {
                let has_hooks = val.to_string().contains("hook claude");
                if has_hooks && plugin_dir.exists() {
                    let st = if version.is_some() {
                        "ok"
                    } else {
                        "not_yet_tested"
                    };
                    return SelfCheckHarnessEntry {
                        harness: "claude".to_string(),
                        status: st.to_string(),
                        version,
                        isolation_label,
                        detail: "hooks and plugin manifest verified locally".to_string(),
                    };
                }
                if has_hooks && !plugin_dir.exists() {
                    let msg = format!(
                        "claude hooks configured in {} but plugin dir {} is missing",
                        settings.display(),
                        plugin_dir.display()
                    );
                    broken_reasons.push(msg.clone());
                    return SelfCheckHarnessEntry {
                        harness: "claude".to_string(),
                        status: "broken".to_string(),
                        version,
                        isolation_label,
                        detail: msg,
                    };
                }
                if manifest_entry.is_some() && !has_hooks {
                    let msg = format!(
                        "claude is installed in manifest but {} is missing Callyard hooks",
                        settings.display()
                    );
                    broken_reasons.push(msg.clone());
                    return SelfCheckHarnessEntry {
                        harness: "claude".to_string(),
                        status: "broken".to_string(),
                        version,
                        isolation_label,
                        detail: msg,
                    };
                }
            }
            _ => {
                let msg = format!(
                    "claude settings file {} is corrupt JSON",
                    settings.display()
                );
                broken_reasons.push(msg.clone());
                return SelfCheckHarnessEntry {
                    harness: "claude".to_string(),
                    status: "broken".to_string(),
                    version,
                    isolation_label,
                    detail: msg,
                };
            }
        }
    }
    SelfCheckHarnessEntry {
        harness: "claude".to_string(),
        status: "not_yet_tested".to_string(),
        version,
        isolation_label,
        detail: "claude directory present; Callyard hooks not installed".to_string(),
    }
}

fn check_codex_harness(
    codex_home: &Path,
    version: Option<String>,
    isolation_label: String,
    manifest_entry: Option<&ManifestHarnessView>,
    broken_reasons: &mut Vec<String>,
) -> SelfCheckHarnessEntry {
    if let Some(me) = manifest_entry
        && let Some(err) = verify_manifest_harness_files("codex", me, broken_reasons)
    {
        return SelfCheckHarnessEntry {
            harness: "codex".to_string(),
            status: "broken".to_string(),
            version,
            isolation_label,
            detail: err,
        };
    }
    let hooks = codex_home.join("hooks.json");
    if !hooks.exists() && manifest_entry.is_none() {
        return SelfCheckHarnessEntry {
            harness: "codex".to_string(),
            status: "not_yet_tested".to_string(),
            version,
            isolation_label,
            detail: "no Codex hooks.json installed yet".to_string(),
        };
    }
    match fs::read_to_string(&hooks)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
    {
        Some(val) if val.is_object() => {
            if val.to_string().contains("hook codex") {
                let st = if version.is_some() {
                    "ok"
                } else {
                    "not_yet_tested"
                };
                SelfCheckHarnessEntry {
                    harness: "codex".to_string(),
                    status: st.to_string(),
                    version,
                    isolation_label,
                    detail: "hooks.json verified locally".to_string(),
                }
            } else if manifest_entry.is_some() {
                let msg = format!(
                    "codex is installed in manifest but {} is missing Callyard hooks",
                    hooks.display()
                );
                broken_reasons.push(msg.clone());
                SelfCheckHarnessEntry {
                    harness: "codex".to_string(),
                    status: "broken".to_string(),
                    version,
                    isolation_label,
                    detail: msg,
                }
            } else {
                SelfCheckHarnessEntry {
                    harness: "codex".to_string(),
                    status: "not_yet_tested".to_string(),
                    version,
                    isolation_label,
                    detail: "hooks.json present without Callyard entries".to_string(),
                }
            }
        }
        _ => {
            let msg = format!(
                "codex hooks file {} is missing or corrupt JSON",
                hooks.display()
            );
            broken_reasons.push(msg.clone());
            SelfCheckHarnessEntry {
                harness: "codex".to_string(),
                status: "broken".to_string(),
                version,
                isolation_label,
                detail: msg,
            }
        }
    }
}

fn check_devin_harness(
    devin_cfg_dir: &Path,
    devin_data_dir: &Path,
    version: Option<String>,
    isolation_label: String,
    manifest_entry: Option<&ManifestHarnessView>,
    broken_reasons: &mut Vec<String>,
) -> SelfCheckHarnessEntry {
    if let Some(me) = manifest_entry
        && let Some(err) = verify_manifest_harness_files("devin", me, broken_reasons)
    {
        return SelfCheckHarnessEntry {
            harness: "devin".to_string(),
            status: "broken".to_string(),
            version,
            isolation_label,
            detail: err,
        };
    }
    let cfg = devin_cfg_dir.join("config.json");
    let plugin_hooks = devin_data_dir.join("cli/plugins/callyard/hooks.json");
    if !cfg.exists() && !plugin_hooks.exists() && manifest_entry.is_none() {
        return SelfCheckHarnessEntry {
            harness: "devin".to_string(),
            status: "not_yet_tested".to_string(),
            version,
            isolation_label,
            detail: "no Devin Callyard plugin installed yet".to_string(),
        };
    }
    if cfg.exists() {
        let parsed = fs::read_to_string(&cfg)
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
        if parsed.is_none_or(|v| !v.is_object()) {
            let msg = format!("devin config {} is corrupt JSON", cfg.display());
            broken_reasons.push(msg.clone());
            return SelfCheckHarnessEntry {
                harness: "devin".to_string(),
                status: "broken".to_string(),
                version,
                isolation_label,
                detail: msg,
            };
        }
    }
    if plugin_hooks.exists() {
        let parsed = fs::read_to_string(&plugin_hooks)
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
        if parsed.is_none_or(|v| !v.is_object()) {
            let msg = format!(
                "devin plugin hooks {} is corrupt JSON",
                plugin_hooks.display()
            );
            broken_reasons.push(msg.clone());
            return SelfCheckHarnessEntry {
                harness: "devin".to_string(),
                status: "broken".to_string(),
                version,
                isolation_label,
                detail: msg,
            };
        }
        let st = if version.is_some() {
            "ok"
        } else {
            "not_yet_tested"
        };
        return SelfCheckHarnessEntry {
            harness: "devin".to_string(),
            status: st.to_string(),
            version,
            isolation_label,
            detail: "Devin plugin hooks.json and config verified locally".to_string(),
        };
    }
    SelfCheckHarnessEntry {
        harness: "devin".to_string(),
        status: "not_yet_tested".to_string(),
        version,
        isolation_label,
        detail: "Devin config present; Callyard plugin not installed".to_string(),
    }
}

fn check_plugin_harness(
    harness: &str,
    dir: &Path,
    version: Option<String>,
    isolation_label: String,
    manifest_entry: Option<&ManifestHarnessView>,
    broken_reasons: &mut Vec<String>,
) -> SelfCheckHarnessEntry {
    if let Some(me) = manifest_entry {
        let effective_entry;
        let check_entry = if harness == "agy" {
            let canonical_root = dir.join("plugins/callyard");
            let canonical_files: Vec<ManifestFileView> = me
                .files
                .iter()
                .filter(|f| Path::new(&f.path).starts_with(&canonical_root))
                .cloned()
                .collect();
            let required_hooks = canonical_root.join("hooks.json");
            let required_plugin = canonical_root.join("plugin.json");
            let has_canonical_core = canonical_files
                .iter()
                .any(|f| Path::new(&f.path) == required_hooks)
                && canonical_files
                    .iter()
                    .any(|f| Path::new(&f.path) == required_plugin);
            if !has_canonical_core {
                let msg = format!(
                    "agy plugin is not installed in canonical `{}`; re-run `callyard install` to migrate",
                    canonical_root.display()
                );
                broken_reasons.push(msg.clone());
                return SelfCheckHarnessEntry {
                    harness: harness.to_string(),
                    status: "broken".to_string(),
                    version,
                    isolation_label,
                    detail: msg,
                };
            }
            effective_entry = ManifestHarnessView {
                files: canonical_files,
            };
            &effective_entry
        } else {
            me
        };
        if let Some(err) = verify_manifest_harness_files(harness, check_entry, broken_reasons) {
            return SelfCheckHarnessEntry {
                harness: harness.to_string(),
                status: "broken".to_string(),
                version,
                isolation_label,
                detail: err,
            };
        }
        let st = if version.is_some() {
            "ok"
        } else {
            "not_yet_tested"
        };
        return SelfCheckHarnessEntry {
            harness: harness.to_string(),
            status: st.to_string(),
            version,
            isolation_label,
            detail: "manifest-tracked extension/plugin files verified locally".to_string(),
        };
    }
    if version.is_some() {
        SelfCheckHarnessEntry {
            harness: harness.to_string(),
            status: "ok".to_string(),
            version,
            isolation_label,
            detail: "harness registered via plugin socket".to_string(),
        }
    } else if dir.exists() {
        SelfCheckHarnessEntry {
            harness: harness.to_string(),
            status: "not_yet_tested".to_string(),
            version,
            isolation_label,
            detail: "harness profile detected; not yet exercised in a live session".to_string(),
        }
    } else {
        SelfCheckHarnessEntry {
            harness: harness.to_string(),
            status: "not_yet_tested".to_string(),
            version,
            isolation_label,
            detail: "harness not configured".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agy_doctor_rejects_legacy_only_manifest_and_ignores_preserved_legacy_edits() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let legacy_root = tmp.path().join(".gemini/antigravity-cli/plugins/callyard");
        let canonical_root = tmp.path().join(".gemini/config/plugins/callyard");
        fs::create_dir_all(&legacy_root).expect("mkdir legacy");
        fs::create_dir_all(&canonical_root).expect("mkdir canonical");
        fs::write(legacy_root.join("plugin.json"), r#"{"name":"callyard"}"#).expect("w");
        fs::write(legacy_root.join("hooks.json"), "{invalid json").expect("w corrupt legacy");
        fs::write(canonical_root.join("plugin.json"), r#"{"name":"callyard"}"#).expect("w");
        fs::write(canonical_root.join("hooks.json"), r#"{"callyard":{}}"#).expect("w");

        let agy_dir = tmp.path().join(".gemini/config");
        // 1. Legacy-only manifest MUST fail as broken (`Astra M3`).
        let legacy_only = ManifestHarnessView {
            files: vec![ManifestFileView {
                path: legacy_root
                    .join("plugin.json")
                    .to_string_lossy()
                    .into_owned(),
                shared_json_config: false,
            }],
        };
        let mut broken = Vec::new();
        let entry1 = check_plugin_harness(
            "agy",
            &agy_dir,
            Some("1.6.5".to_string()),
            "default".to_string(),
            Some(&legacy_only),
            &mut broken,
        );
        assert_eq!(entry1.status, "broken");
        assert!(entry1.detail.contains("re-run `callyard install`"));

        // 2. Canonical install + preserved corrupt legacy JSON edit MUST stay ok (`Astra M3`).
        let migrated = ManifestHarnessView {
            files: vec![
                ManifestFileView {
                    path: canonical_root
                        .join("plugin.json")
                        .to_string_lossy()
                        .into_owned(),
                    shared_json_config: false,
                },
                ManifestFileView {
                    path: canonical_root
                        .join("hooks.json")
                        .to_string_lossy()
                        .into_owned(),
                    shared_json_config: false,
                },
                ManifestFileView {
                    path: legacy_root
                        .join("hooks.json")
                        .to_string_lossy()
                        .into_owned(),
                    shared_json_config: false,
                },
            ],
        };
        let mut broken2 = Vec::new();
        let entry2 = check_plugin_harness(
            "agy",
            &agy_dir,
            Some("1.6.5".to_string()),
            "default".to_string(),
            Some(&migrated),
            &mut broken2,
        );
        assert_eq!(
            entry2.status, "ok",
            "canonical agy must stay ok: {entry2:?}"
        );
        assert_eq!(broken2, Vec::<String>::new());
    }
}
