//! Full manifest-driven production installer & clean uninstaller (`callyard install` / `callyard uninstall`, `M6-01`).
//!
//! Hardened per `M6-01`, `ADR-0001`, `ADR-0004`, and cross-vendor Opus audit (`H1`–`H4`, `H6`,
//! `M6`–`M11`, `L5`–`L7`, `L10`):
//! - Installs `callyard` binary + `cyrd -> callyard` symlink (checking ownership of pre-existing
//!   files unless `--force`, `L7`), optional `CallyardNotifier.app` (preserving symlinks & hash),
//!   macOS `launchd` `LaunchAgent` plist, and SHA-256-hashed hooks/plugins/extensions for ALL 7
//!   qualified harnesses (`claude`, `codex`, `devin`, `agy`, `pi`, `omp`, `opencode`, `H6`).
//! - Rejects unknown harness names cleanly and never creates unrequested harness folders (`L10`).
//! - Uses `crate::install::atomic_write_string` everywhere so `0600` permissions and dotfile
//!   symlinks are preserved (`H3`).
//! - Preserves user-edited tracked files and plists on BOTH reinstall (`H2`) and uninstall unless
//!   `--force` is explicitly passed (backing up even on `--force`), and retains a slim manifest of
//!   preserved entries on partial uninstall so a later `--force` can finish (`M8`).
//! - Fails closed on non-connect daemon RPC errors (`H4`), binds `--force`/binary hash/paths into
//!   OOB confirmation (`M6`), persists manifest incrementally before each write, and always marks
//!   the durable `external_intent` `completed` or `interrupted` (`M9`).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use callyard_daemon::{
    BROKER_SOCK_NAME, DB_FILE_NAME, DEFAULT_LAUNCHD_LABEL, LaunchAgentConfig, OperatorProbe,
    OsOperatorProbe, PLUGIN_SOCK_NAME, bootout_launch_agent_only, default_runtime_dir,
    default_state_dir, install_launch_agent, now_epoch_secs, plist_path_for,
    uninstall_launch_agent,
};
use callyard_harnesses::claude::{
    CLAUDE_PLUGIN_HOOKS_JSON, CLAUDE_PLUGIN_MANIFEST, claude_settings_hooks_json,
    render_claude_register_js,
};
use callyard_harnesses::codex::{CODEX_SKILL_MD, codex_hooks_json};
use callyard_harnesses::devin::{DEVIN_PLUGIN_MANIFEST_JSON, DEVIN_SKILL_MD, devin_hooks_json};
use callyard_protocol::{CallerClaim, RpcMethod, RpcResult, sha256_hex};
use callyard_store::Store;
use serde::{Deserialize, Serialize};
use std::io::Write;

use crate::client::{BrokerClient, ClientError};
use crate::install::atomic_write_string;

const MANIFEST_FILENAME: &str = "install-manifest.json";

const SUPPORTED_HARNESSES: &[&str] = &["claude", "codex", "devin", "agy", "pi", "omp", "opencode"];

// Embedded shipped adapter assets for `agy`, `pi`, `omp`, and `opencode` (`H6`).
const AGY_PLUGIN_JSON: &str = include_str!("../../../adapters/agy-plugin/plugin.json");
const AGY_HOOKS_JSON: &str = include_str!("../../../adapters/agy-plugin/hooks.json");
const AGY_SIDECAR_JSON: &str =
    include_str!("../../../adapters/agy-plugin/sidecars/callyard-bridge/sidecar.json");
const AGY_SKILL_MD: &str = include_str!("../../../adapters/agy-plugin/skills/callyard/SKILL.md");

const PI_PACKAGE_JSON: &str = include_str!("../../../adapters/pi-extension/package.json");
const PI_CORE_TS: &str = include_str!("../../../adapters/pi-extension/src/core.ts");
const PI_INDEX_TS: &str = include_str!("../../../adapters/pi-extension/src/index.ts");
const PI_ROOT_ENTRY_TS: &str = "export { default } from \"./src/index.ts\";\n";

const OMP_PACKAGE_JSON: &str = include_str!("../../../adapters/omp-extension/package.json");
const OMP_CORE_TS: &str = include_str!("../../../adapters/omp-extension/src/core.ts");
const OMP_INDEX_TS: &str = include_str!("../../../adapters/omp-extension/src/index.ts");
const OMP_ROOT_ENTRY_TS: &str = "export { default } from \"./src/index.ts\";\n";

const OPENCODE_PACKAGE_JSON: &str = include_str!("../../../adapters/opencode-plugin/package.json");
const OPENCODE_CORE_TS: &str = include_str!("../../../adapters/opencode-plugin/src/core.ts");
const OPENCODE_INDEX_TS: &str = include_str!("../../../adapters/opencode-plugin/src/index.ts");
const OPENCODE_DTS: &str =
    include_str!("../../../adapters/opencode-plugin/src/opencode-plugin.d.ts");
const OPENCODE_ROOT_ENTRY_TS: &str =
    "export * from \"./src/index.ts\";\nexport { default } from \"./src/index.ts\";\n";

/// Target paths and flags for `callyard install` / `callyard uninstall`.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct FullInstallOptions {
    pub source_bin: PathBuf,
    pub bin_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub launch_agents_dir: PathBuf,
    pub launchd_label: String,
    pub bootstrap_launchd: bool,
    pub skip_launchd: bool,
    pub notifier_app_src: Option<PathBuf>,
    pub notifier_app_dst: PathBuf,
    pub skip_notifier: bool,
    pub companion_app_src: Option<PathBuf>,
    pub companion_app_dst: PathBuf,
    pub skip_companion: bool,
    pub claude_dir: PathBuf,
    pub codex_home: PathBuf,
    pub devin_config_dir: PathBuf,
    pub devin_data_dir: PathBuf,
    pub agy_dir: PathBuf,
    pub pi_dir: PathBuf,
    pub omp_dir: PathBuf,
    pub opencode_dir: PathBuf,
    /// Optional explicit workspace override for Codex skill installation (defaults to user-level
    /// `<codex_home>/skills/callyard/SKILL.md` so running install inside a repo never dirties it, `M11`).
    pub workspace_dir: Option<PathBuf>,
    pub harnesses: Vec<String>,
    pub force: bool,
    pub json: bool,
}

impl FullInstallOptions {
    /// Resolves defaults from standard user paths and environment variables.
    pub fn from_env() -> Self {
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
        let source_bin = env::current_exe().unwrap_or_else(|_| PathBuf::from("callyard"));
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
            source_bin,
            bin_dir: home.join(".local/bin"),
            runtime_dir: default_runtime_dir(),
            state_dir: default_state_dir(),
            launch_agents_dir: home.join("Library/LaunchAgents"),
            launchd_label: DEFAULT_LAUNCHD_LABEL.to_string(),
            bootstrap_launchd: true,
            skip_launchd: false,
            notifier_app_src: None,
            notifier_app_dst: xdg_data.join("callyard/CallyardNotifier.app"),
            skip_notifier: false,
            companion_app_src: None,
            companion_app_dst: xdg_data.join("callyard/CallyardCompanion.app"),
            skip_companion: false,
            claude_dir,
            codex_home,
            devin_config_dir: xdg_cfg.join("devin"),
            devin_data_dir: xdg_data.join("devin"),
            agy_dir: home.join(".gemini/config"),
            pi_dir,
            omp_dir,
            opencode_dir: xdg_cfg.join("opencode"),
            workspace_dir: None,
            harnesses: Vec::new(),
            force: false,
            json: false,
        }
    }
}

/// Content-hashed manifest tracking every Callyard-owned file installed on disk (`M6-01`, `M10`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InstallManifest {
    pub schema_version: u32,
    pub callyard_version: String,
    pub installed_at: i64,
    pub updated_at: i64,
    pub intent_id: String,
    #[serde(default)]
    pub runtime_dir: Option<String>,
    #[serde(default)]
    pub state_dir: Option<String>,
    pub installed_bin_path: Option<String>,
    pub installed_bin_sha256: Option<String>,
    pub cyrd_symlink_path: Option<String>,
    pub launchd_label: Option<String>,
    pub launchd_plist_path: Option<String>,
    pub launchd_plist_sha256: Option<String>,
    pub notifier_app_path: Option<String>,
    #[serde(default)]
    pub notifier_app_digest: Option<String>,
    #[serde(default)]
    pub companion_app_path: Option<String>,
    #[serde(default)]
    pub companion_app_digest: Option<String>,
    #[serde(default)]
    pub harnesses: BTreeMap<String, HarnessManifestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessManifestEntry {
    pub installed_at: i64,
    #[serde(default)]
    pub added_unix_sockets: Vec<String>,
    #[serde(default)]
    pub devin_had_process_model: bool,
    #[serde(default)]
    pub devin_prior_process_model: Option<serde_json::Value>,
    #[serde(default)]
    pub managed_dirs: Vec<String>,
    #[serde(default)]
    pub files: Vec<HashedFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashedFileEntry {
    pub path: String,
    pub existed_before: bool,
    pub shared_json_config: bool,
    pub installed_sha256: String,
    pub backup_file: Option<String>,
}

/// Structured summary returned by `callyard install --json` and `callyard uninstall --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallOutcomeSummary {
    pub action: String,
    pub ok: bool,
    pub manifest_path: String,
    pub installed_bin: Option<String>,
    pub cyrd_symlink: Option<String>,
    pub launchd_plist: Option<String>,
    pub harnesses: Vec<String>,
    pub preserved_user_edited_files: Vec<String>,
    pub preserved_user_data_paths: Vec<String>,
    pub purge_hint: String,
    pub errors: Vec<String>,
}

struct IntentGuard {
    intent_id: String,
    via_daemon: bool,
    runtime_dir: PathBuf,
    state_dir: PathBuf,
}

/// Runs manifest-driven `callyard install` (`M6-01`).
#[allow(clippy::too_many_lines)]
pub fn run_full_install(
    opts: &FullInstallOptions,
    confirmation_id: Option<&str>,
    skip_operator_check_for_tests: bool,
    out: &mut impl Write,
) -> ExitCode {
    let now = now_epoch_secs();
    let selected = match resolve_install_harnesses(opts) {
        Ok(list) => list,
        Err(msg) => {
            let _ = writeln!(out, "callyard install: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let src_bin_sha = fs::read(&opts.source_bin)
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();
    let bin_dst = opts.bin_dir.join("callyard");
    let cyrd_dst = opts.bin_dir.join("cyrd");
    let mut planned = vec![
        format!("force={}", opts.force),
        format!("source_bin_sha256={src_bin_sha}"),
        format!("runtime_dir={}", opts.runtime_dir.display()),
        format!("state_dir={}", opts.state_dir.display()),
        bin_dst.to_string_lossy().into_owned(),
        cyrd_dst.to_string_lossy().into_owned(),
    ];
    if let Some(ref napp) = opts.notifier_app_src {
        planned.push(format!("notifier_src={}", napp.display()));
        planned.push(format!("notifier_dst={}", opts.notifier_app_dst.display()));
    }
    if !opts.skip_launchd
        && let Ok(plist_p) = plist_path_for(&opts.launchd_label, Some(&opts.launch_agents_dir))
    {
        planned.push(plist_p.to_string_lossy().into_owned());
    }
    for h in &selected {
        planned.push(format!("harness:{h}"));
    }
    if selected.iter().any(|h| h == "claude") {
        let claude_plugin_root = opts.claude_dir.join("skills/callyard");
        planned.push(format!(
            "claude_plugin_root={}",
            claude_plugin_root.display()
        ));
        let legacy_plugin_root = opts.claude_dir.join("callyard-plugin");
        let legacy_cmd_file = opts.claude_dir.join("commands/callyard.md");
        let existing_manifest_path = opts.state_dir.join(MANIFEST_FILENAME);
        if existing_manifest_path.is_file()
            && let Ok(existing_manifest) = load_full_manifest(&existing_manifest_path)
            && let Some(claude_rec) = existing_manifest.harnesses.get("claude")
        {
            let mut migrate_paths: Vec<String> = claude_rec
                .files
                .iter()
                .filter(|f| {
                    let p = Path::new(&f.path);
                    (p.starts_with(&legacy_plugin_root) || p == legacy_cmd_file)
                        && !p.starts_with(&claude_plugin_root)
                })
                .map(|f| f.path.clone())
                .collect();
            migrate_paths.sort();
            for p in migrate_paths {
                planned.push(format!("claude_migrate_legacy={p}"));
            }
        }
    }
    if selected.iter().any(|h| h == "devin")
        && opts.devin_data_dir.join("credentials.toml").is_file()
    {
        planned.push(format!(
            "devin_plugin_registration={}",
            opts.devin_data_dir
                .join("cli/plugins/callyard")
                .display()
        ));
    }
    if selected.iter().any(|h| h == "agy") {
        let agy_plugin_root = opts.agy_dir.join("plugins/callyard");
        planned.push(format!("agy_plugin_root={}", agy_plugin_root.display()));
        let existing_manifest_path = opts.state_dir.join(MANIFEST_FILENAME);
        if let Some(legacy_root) = legacy_agy_plugin_root_for(&opts.agy_dir)
            && existing_manifest_path.is_file()
            && let Ok(existing_manifest) = load_full_manifest(&existing_manifest_path)
            && let Some(agy_rec) = existing_manifest.harnesses.get("agy")
        {
            let mut migrate_paths: Vec<String> = agy_rec
                .files
                .iter()
                .filter(|f| {
                    is_safe_legacy_agy_path(Path::new(&f.path), &legacy_root, &agy_plugin_root)
                })
                .map(|f| f.path.clone())
                .collect();
            migrate_paths.sort();
            migrate_paths.dedup();
            for mp in migrate_paths {
                planned.push(format!("agy_migrate_legacy={mp}"));
            }
        }
    }
    let summary_str = format!(
        "install callyard + cyrd symlink ({}, force={}) harnesses=[{}]",
        opts.bin_dir.display(),
        opts.force,
        selected.join(",")
    );

    let intent_guard = match begin_install_intent(
        "install",
        &planned,
        &summary_str,
        &opts.runtime_dir,
        &opts.state_dir,
        confirmation_id,
        skip_operator_check_for_tests,
    ) {
        Ok(g) => g,
        Err(msg) => {
            let _ = writeln!(out, "{msg}");
            return ExitCode::FAILURE;
        }
    };

    let manifest_path = opts.state_dir.join(MANIFEST_FILENAME);
    let mut manifest = if manifest_path.exists() {
        match load_full_manifest(&manifest_path) {
            Ok(m) => m,
            Err(err) => {
                finish_install_intent(&intent_guard, "interrupted", &err, now);
                let _ = writeln!(
                    out,
                    "callyard install refused to overwrite corrupt manifest {}: {err}",
                    manifest_path.display()
                );
                return ExitCode::FAILURE;
            }
        }
    } else {
        InstallManifest {
            schema_version: 1,
            callyard_version: env!("CARGO_PKG_VERSION").to_string(),
            installed_at: now,
            updated_at: now,
            intent_id: intent_guard.intent_id.clone(),
            runtime_dir: Some(opts.runtime_dir.to_string_lossy().into_owned()),
            state_dir: Some(opts.state_dir.to_string_lossy().into_owned()),
            ..InstallManifest::default()
        }
    };
    manifest.callyard_version = env!("CARGO_PKG_VERSION").to_string();
    manifest.updated_at = now;
    manifest.intent_id.clone_from(&intent_guard.intent_id);
    manifest.runtime_dir = Some(opts.runtime_dir.to_string_lossy().into_owned());
    manifest.state_dir = Some(opts.state_dir.to_string_lossy().into_owned());

    let backup_dir = opts
        .state_dir
        .join("backups")
        .join(format!("install-{now}"));
    let mut errors = Vec::new();
    let mut preserved_edits = Vec::new();

    // `M9`: Persist manifest incrementally before mutations so interrupted installs remain reversible.
    if let Err(err) = save_full_manifest(&manifest_path, &manifest) {
        errors.push(format!("save initial manifest: {err}"));
    }

    // 1. Install `callyard` binary + `cyrd` -> `callyard` symlink (`ADR-0001`, `L7`).
    if errors.is_empty()
        && let Err(err) = install_binary_and_cyrd_symlink(
            opts,
            &bin_dst,
            &cyrd_dst,
            &manifest_path,
            &mut manifest,
        )
    {
        errors.push(err);
    }

    // 2. Optionally install `CallyardNotifier.app` & `CallyardCompanion.app` (explicit flag or
    //    sibling bundle beside `source_bin`), preserving symlinks & directory digests (`L7`),
    //    replacing cleanly via fresh copy (no stale signature-breaking files), and never
    //    clobbering existing unowned/modified bundles unless `--force`!
    if errors.is_empty()
        && !opts.skip_notifier
        && let Some(ref explicit_notifier) = opts.notifier_app_src
        && !explicit_notifier.is_dir()
    {
        errors.push(format!(
            "explicit --notifier-app path is not a directory: {}",
            explicit_notifier.display()
        ));
    }
    let effective_notifier_src = opts.notifier_app_src.clone().or_else(|| {
        opts.source_bin
            .parent()
            .map(|p| p.join("CallyardNotifier.app"))
            .filter(|p| p.is_dir())
    });
    if errors.is_empty()
        && !opts.skip_notifier
        && let Some(ref src_app) = effective_notifier_src
        && src_app.is_dir()
    {
        let already_exists = opts.notifier_app_dst.exists();
        let owned_unmodified = manifest.notifier_app_digest.as_deref().is_some_and(|exp| {
            compute_dir_digest(&opts.notifier_app_dst).ok().as_deref() == Some(exp)
        });
        if already_exists && !owned_unmodified && !opts.force {
            preserved_edits.push(opts.notifier_app_dst.to_string_lossy().into_owned());
        } else {
            if already_exists && let Err(err) = fs::remove_dir_all(&opts.notifier_app_dst) {
                errors.push(format!(
                    "replace notifier app {}: {err}",
                    opts.notifier_app_dst.display()
                ));
            }
            if errors.is_empty() {
                if let Err(err) = copy_dir_preserving_symlinks(src_app, &opts.notifier_app_dst) {
                    errors.push(format!(
                        "copy notifier app {} -> {}: {err}",
                        src_app.display(),
                        opts.notifier_app_dst.display()
                    ));
                } else {
                    manifest.notifier_app_path =
                        Some(opts.notifier_app_dst.to_string_lossy().into_owned());
                    manifest.notifier_app_digest = compute_dir_digest(&opts.notifier_app_dst).ok();
                    let _ = save_full_manifest(&manifest_path, &manifest);
                }
            }
        }
    }

    if errors.is_empty()
        && !opts.skip_companion
        && let Some(ref explicit_companion) = opts.companion_app_src
        && !explicit_companion.is_dir()
    {
        errors.push(format!(
            "explicit --companion-app path is not a directory: {}",
            explicit_companion.display()
        ));
    }
    let effective_companion_src = opts.companion_app_src.clone().or_else(|| {
        opts.source_bin
            .parent()
            .map(|p| p.join("CallyardCompanion.app"))
            .filter(|p| p.is_dir())
    });
    if errors.is_empty()
        && !opts.skip_companion
        && let Some(ref src_app) = effective_companion_src
        && src_app.is_dir()
    {
        let already_exists = opts.companion_app_dst.exists();
        let owned_unmodified = manifest.companion_app_digest.as_deref().is_some_and(|exp| {
            compute_dir_digest(&opts.companion_app_dst).ok().as_deref() == Some(exp)
        });
        if already_exists && !owned_unmodified && !opts.force {
            preserved_edits.push(opts.companion_app_dst.to_string_lossy().into_owned());
        } else {
            if already_exists && let Err(err) = fs::remove_dir_all(&opts.companion_app_dst) {
                errors.push(format!(
                    "replace companion app {}: {err}",
                    opts.companion_app_dst.display()
                ));
            }
            if errors.is_empty() {
                if let Err(err) = copy_dir_preserving_symlinks(src_app, &opts.companion_app_dst) {
                    errors.push(format!(
                        "copy companion app {} -> {}: {err}",
                        src_app.display(),
                        opts.companion_app_dst.display()
                    ));
                } else {
                    manifest.companion_app_path =
                        Some(opts.companion_app_dst.to_string_lossy().into_owned());
                    manifest.companion_app_digest =
                        compute_dir_digest(&opts.companion_app_dst).ok();
                    let _ = save_full_manifest(&manifest_path, &manifest);
                }
            }
        }
    }

    // 3. Install macOS `launchd` LaunchAgent plist with user-edit protection (`H2`).
    if errors.is_empty() && !opts.skip_launchd {
        match plist_path_for(&opts.launchd_label, Some(&opts.launch_agents_dir)) {
            Ok(plist_p) => {
                let plist_edited = plist_p.exists()
                    && manifest.launchd_plist_sha256.as_deref().is_some_and(|exp| {
                        fs::read(&plist_p).map(|b| sha256_hex(&b)).ok().as_deref() != Some(exp)
                    });
                if plist_edited && !opts.force {
                    preserved_edits.push(plist_p.to_string_lossy().into_owned());
                } else {
                    if plist_edited {
                        let _ = backup_existing_file(&plist_p, &backup_dir, "launchd");
                    }
                    let la_cfg = LaunchAgentConfig {
                        label: opts.launchd_label.clone(),
                        callyard_bin: bin_dst.clone(),
                        runtime_dir: opts.runtime_dir.clone(),
                        state_dir: opts.state_dir.clone(),
                        notifier_app: manifest.notifier_app_path.as_ref().map(PathBuf::from),
                        urgent_sound: None,
                        launch_agents_dir: Some(opts.launch_agents_dir.clone()),
                    };
                    let store_opt = open_state_store(&opts.state_dir);
                    match install_launch_agent(
                        &la_cfg,
                        opts.bootstrap_launchd,
                        store_opt.as_ref(),
                        now,
                    ) {
                        Ok(status) => {
                            manifest.launchd_label = Some(status.label);
                            manifest.launchd_plist_path =
                                Some(status.plist_path.to_string_lossy().into_owned());
                            if let Ok(bytes) = fs::read(&status.plist_path) {
                                manifest.launchd_plist_sha256 = Some(sha256_hex(&bytes));
                            }
                            let _ = save_full_manifest(&manifest_path, &manifest);
                        }
                        Err(err) => errors.push(format!("launchd install failed: {err}")),
                    }
                }
            }
            Err(err) => errors.push(format!("launchd plist path failed: {err}")),
        }
    }

    // 4. Install versioned hooks/plugins/extensions for all selected harnesses with SHA-256 hashes.
    let env_prefix = build_hook_env_prefix(opts);
    if errors.is_empty() {
        for h in &selected {
            let res = match h.as_str() {
                "claude" => install_claude_entry(
                    opts,
                    &bin_dst,
                    env_prefix.as_deref(),
                    &backup_dir,
                    now,
                    &manifest_path,
                    &mut manifest,
                    &mut preserved_edits,
                ),
                "codex" => install_codex_entry(
                    opts,
                    &bin_dst,
                    env_prefix.as_deref(),
                    &backup_dir,
                    now,
                    &manifest_path,
                    &mut manifest,
                    &mut preserved_edits,
                ),
                "devin" => install_devin_entry(
                    opts,
                    &bin_dst,
                    env_prefix.as_deref(),
                    &backup_dir,
                    now,
                    &manifest_path,
                    &mut manifest,
                    &mut preserved_edits,
                ),
                "agy" => install_agy_entry(
                    opts,
                    &bin_dst,
                    env_prefix.as_deref(),
                    &backup_dir,
                    now,
                    &manifest_path,
                    &mut manifest,
                    &mut preserved_edits,
                ),
                "pi" => install_ts_extension_entry(
                    "pi",
                    &opts.pi_dir.join("extensions/callyard"),
                    &[
                        ("package.json", PI_PACKAGE_JSON),
                        ("index.ts", PI_ROOT_ENTRY_TS),
                        ("src/core.ts", PI_CORE_TS),
                        ("src/index.ts", PI_INDEX_TS),
                    ],
                    opts.force,
                    &backup_dir,
                    now,
                    &manifest_path,
                    &mut manifest,
                    &mut preserved_edits,
                ),
                "omp" => install_ts_extension_entry(
                    "omp",
                    &opts.omp_dir.join("extensions/callyard"),
                    &[
                        ("package.json", OMP_PACKAGE_JSON),
                        ("index.ts", OMP_ROOT_ENTRY_TS),
                        ("src/core.ts", OMP_CORE_TS),
                        ("src/index.ts", OMP_INDEX_TS),
                    ],
                    opts.force,
                    &backup_dir,
                    now,
                    &manifest_path,
                    &mut manifest,
                    &mut preserved_edits,
                ),
                "opencode" => install_ts_extension_entry(
                    "opencode",
                    &opts.opencode_dir.join("plugins/callyard"),
                    &[
                        ("package.json", OPENCODE_PACKAGE_JSON),
                        ("index.ts", OPENCODE_ROOT_ENTRY_TS),
                        ("src/core.ts", OPENCODE_CORE_TS),
                        ("src/index.ts", OPENCODE_INDEX_TS),
                        ("src/opencode-plugin.d.ts", OPENCODE_DTS),
                    ],
                    opts.force,
                    &backup_dir,
                    now,
                    &manifest_path,
                    &mut manifest,
                    &mut preserved_edits,
                ),
                other => Err(format!("unsupported harness `{other}`")),
            };
            if let Err(err) = res {
                errors.push(format!("install {h} failed: {err}"));
                // Do not abort sibling harnesses if an external harness CLI (e.g. `devin`) fails (`M3`).
                if h != "devin" {
                    break;
                }
            }
        }
    }

    if let Err(err) = save_full_manifest(&manifest_path, &manifest) {
        errors.push(format!("save manifest: {err}"));
    }

    let outcome_status = if errors.is_empty() {
        "completed"
    } else {
        "interrupted"
    };
    let outcome_detail = if errors.is_empty() {
        format!("installed harnesses=[{}]", selected.join(","))
    } else {
        errors.join("; ")
    };
    finish_install_intent(&intent_guard, outcome_status, &outcome_detail, now);

    let summary = InstallOutcomeSummary {
        action: "install".to_string(),
        ok: errors.is_empty(),
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        installed_bin: manifest.installed_bin_path.clone(),
        cyrd_symlink: manifest.cyrd_symlink_path.clone(),
        launchd_plist: manifest.launchd_plist_path.clone(),
        harnesses: selected,
        preserved_user_edited_files: preserved_edits,
        preserved_user_data_paths: vec![
            opts.state_dir
                .join(DB_FILE_NAME)
                .to_string_lossy()
                .into_owned(),
        ],
        purge_hint: "Run `callyard purge --older-than-days <N> --include-gone` (or `--all`) to explicitly clear stored history while preserving short-ID tombstones.".to_string(),
        errors,
    };

    emit_summary(out, &summary, opts.json);
    if summary.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Runs manifest-driven `callyard uninstall` (`M6-01`, `Codex #9`, `M7`, `M8`, `M9`, `L5`, `L6`, `L7`).
#[allow(clippy::too_many_lines)]
pub fn run_full_uninstall(
    opts: &FullInstallOptions,
    confirmation_id: Option<&str>,
    skip_operator_check_for_tests: bool,
    out: &mut impl Write,
) -> ExitCode {
    let manifest_path = opts.state_dir.join(MANIFEST_FILENAME);
    let manifest = match load_full_manifest(&manifest_path) {
        Ok(m) => m,
        Err(err) => {
            let _ = writeln!(
                out,
                "callyard uninstall: no valid install manifest at {} ({err})",
                manifest_path.display()
            );
            return ExitCode::FAILURE;
        }
    };

    // `M10`: Fall back to manifest-recorded `runtime_dir` when uninstall uses default runtime dir.
    let effective_runtime_dir = if opts.runtime_dir == default_runtime_dir()
        && let Some(ref recorded_rt) = manifest.runtime_dir
    {
        PathBuf::from(recorded_rt)
    } else {
        opts.runtime_dir.clone()
    };

    let mut targets = vec![
        format!("force={}", opts.force),
        format!("runtime_dir={}", effective_runtime_dir.display()),
        format!("state_dir={}", opts.state_dir.display()),
    ];
    if let Some(ref b) = manifest.installed_bin_path {
        targets.push(b.clone());
    }
    if let Some(ref c) = manifest.cyrd_symlink_path {
        targets.push(c.clone());
    }
    if let Some(ref p) = manifest.launchd_plist_path {
        targets.push(p.clone());
    }
    for (harness, rec) in &manifest.harnesses {
        if harness == "devin" {
            targets.push(format!(
                "devin_plugin_registration={}",
                opts.devin_data_dir
                    .join("cli/plugins/callyard")
                    .display()
            ));
        }
        for f in &rec.files {
            targets.push(f.path.clone());
        }
    }

    let summary_str = if opts.force {
        "uninstall callyard (--force: removing user-edited hooks; history DB preserved)".to_string()
    } else {
        "uninstall callyard (preserving user-edited hooks and history DB)".to_string()
    };

    let intent_guard = match begin_install_intent(
        "uninstall",
        &targets,
        &summary_str,
        &effective_runtime_dir,
        &opts.state_dir,
        confirmation_id,
        skip_operator_check_for_tests,
    ) {
        Ok(g) => g,
        Err(msg) => {
            let _ = writeln!(out, "{msg}");
            return ExitCode::FAILURE;
        }
    };

    let now = now_epoch_secs();
    let mut preserved_edits = Vec::new();
    let mut errors = Vec::new();
    let mut uninstalled_harnesses = Vec::new();
    let mut remaining_manifest = InstallManifest {
        schema_version: manifest.schema_version,
        callyard_version: manifest.callyard_version.clone(),
        installed_at: manifest.installed_at,
        updated_at: now,
        intent_id: intent_guard.intent_id.clone(),
        runtime_dir: manifest.runtime_dir.clone(),
        state_dir: manifest.state_dir.clone(),
        ..InstallManifest::default()
    };

    // 1. Reverse harness files with strict SHA-256 divergence protection (`Codex #9`, `M7`, `L5`, `L6`).
    for (harness, rec) in &manifest.harnesses {
        if harness == "devin"
            && let Err(err) = uninstall_devin_plugin_registration(opts)
        {
            if opts.force {
                preserved_edits.push(format!("devin plugin registration cleanup warning: {err}"));
            } else {
                errors.push(format!("uninstall devin plugin registration: {err}"));
            }
        }
        uninstalled_harnesses.push(harness.clone());
        let mut preserved_harness_files = Vec::new();
        for f in rec.files.iter().rev() {
            let p = Path::new(&f.path);
            if !p.exists() && !p.is_symlink() {
                continue;
            }
            if f.shared_json_config {
                match uninstall_shared_config(harness, p, rec) {
                    Ok(true) => {
                        // Cleanly stripped or deleted (`L5`: never misclassified as user-edited!).
                    }
                    Ok(false) => {
                        // Corrupt or unparseable -> preserve safely unless `--force`
                        if opts.force {
                            if let Some(ref bak) = f.backup_file
                                && Path::new(bak).is_file()
                                && let Ok(raw) = fs::read_to_string(bak)
                            {
                                let _ = atomic_write_string(p, &raw, None);
                            }
                        } else {
                            preserved_edits.push(f.path.clone());
                            preserved_harness_files.push(f.clone());
                        }
                    }
                    Err(err) => errors.push(format!("uninstall {harness} {}: {err}", f.path)),
                }
            } else {
                let current_sha = fs::read(p).map(|b| sha256_hex(&b)).ok();
                let diverged = current_sha.as_deref() != Some(f.installed_sha256.as_str());
                if diverged && !opts.force {
                    preserved_edits.push(f.path.clone());
                    preserved_harness_files.push(f.clone());
                } else if f.existed_before
                    && let Some(ref bak) = f.backup_file
                    && Path::new(bak).is_file()
                {
                    // `M7`: Restore pre-existing standalone file from backup instead of deleting!
                    match fs::read_to_string(bak) {
                        Ok(raw) => {
                            if let Err(err) = atomic_write_string(p, &raw, None) {
                                errors.push(format!("restore {} from backup: {err}", f.path));
                            }
                        }
                        Err(err) => errors.push(format!("read backup {bak}: {err}")),
                    }
                } else if let Err(err) = fs::remove_file(p)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    errors.push(format!("remove {}: {err}", f.path));
                }
            }
        }
        if preserved_harness_files.is_empty() {
            for dir_str in &rec.managed_dirs {
                remove_dir_if_empty_recursive(Path::new(dir_str));
            }
        } else {
            let mut rem = rec.clone();
            rem.files = preserved_harness_files;
            remaining_manifest.harnesses.insert(harness.clone(), rem);
        }
    }

    // 2. Unload and remove `launchd` LaunchAgent plist (`M8`: ALWAYS bootout even if plist edited!).
    if let (Some(label), Some(plist_str)) = (&manifest.launchd_label, &manifest.launchd_plist_path)
    {
        let plist_p = Path::new(plist_str);
        let plist_edited = plist_p.exists()
            && manifest.launchd_plist_sha256.as_deref().is_some_and(|exp| {
                fs::read(plist_p).map(|b| sha256_hex(&b)).ok().as_deref() != Some(exp)
            });
        if plist_edited && !opts.force {
            // `M8`: Still bootout the launchd service so we never leave a live service pointing at
            // a deleted binary!
            if opts.bootstrap_launchd {
                let _ = bootout_launch_agent_only(label);
            }
            preserved_edits.push(plist_str.clone());
            remaining_manifest.launchd_label = Some(label.clone());
            remaining_manifest.launchd_plist_path = Some(plist_str.clone());
            remaining_manifest
                .launchd_plist_sha256
                .clone_from(&manifest.launchd_plist_sha256);
        } else {
            let store_opt = open_state_store(&opts.state_dir);
            let dir_override = plist_p.parent();
            if let Err(err) = uninstall_launch_agent(
                label,
                dir_override,
                opts.bootstrap_launchd,
                store_opt.as_ref(),
                now,
            ) {
                errors.push(format!("launchd uninstall {label}: {err}"));
            }
        }
    }

    // 3. Remove `CallyardNotifier.app` and `CallyardCompanion.app` only if digest matches (or `--force`, `L7`).
    if let Some(ref app_str) = manifest.notifier_app_path {
        let app_p = Path::new(app_str);
        if app_p.is_dir() && !app_p.is_symlink() {
            let edited = manifest
                .notifier_app_digest
                .as_deref()
                .is_some_and(|exp| compute_dir_digest(app_p).ok().as_deref() != Some(exp));
            if edited && !opts.force {
                preserved_edits.push(app_str.clone());
                remaining_manifest.notifier_app_path = Some(app_str.clone());
                remaining_manifest
                    .notifier_app_digest
                    .clone_from(&manifest.notifier_app_digest);
            } else if let Err(err) = fs::remove_dir_all(app_p) {
                errors.push(format!("remove notifier app {}: {err}", app_p.display()));
            }
        }
    }
    if let Some(ref app_str) = manifest.companion_app_path {
        let app_p = Path::new(app_str);
        if app_p.is_dir() && !app_p.is_symlink() {
            let edited = manifest
                .companion_app_digest
                .as_deref()
                .is_some_and(|exp| compute_dir_digest(app_p).ok().as_deref() != Some(exp));
            if edited && !opts.force {
                preserved_edits.push(app_str.clone());
                remaining_manifest.companion_app_path = Some(app_str.clone());
                remaining_manifest
                    .companion_app_digest
                    .clone_from(&manifest.companion_app_digest);
            } else if let Err(err) = fs::remove_dir_all(app_p) {
                errors.push(format!("remove companion app {}: {err}", app_p.display()));
            }
        }
    }

    // 4. Remove `cyrd` symlink (only if pointing to `callyard`, `L7`) and installed `callyard` binary.
    if let Some(ref cyrd_str) = manifest.cyrd_symlink_path {
        let cyrd_p = Path::new(cyrd_str);
        if cyrd_p.is_symlink() {
            let target_ok = fs::read_link(cyrd_p).is_ok_and(|t| t.to_string_lossy() == "callyard");
            if (target_ok || opts.force)
                && let Err(err) = fs::remove_file(cyrd_p)
            {
                errors.push(format!("remove cyrd symlink {}: {err}", cyrd_p.display()));
            } else if !target_ok && !opts.force {
                preserved_edits.push(cyrd_str.clone());
                remaining_manifest.cyrd_symlink_path = Some(cyrd_str.clone());
            }
        }
    }
    if let Some(ref bin_str) = manifest.installed_bin_path {
        let bin_p = Path::new(bin_str);
        if bin_p.is_file() {
            let bin_edited = manifest.installed_bin_sha256.as_deref().is_some_and(|exp| {
                fs::read(bin_p).map(|b| sha256_hex(&b)).ok().as_deref() != Some(exp)
            });
            if bin_edited && !opts.force {
                preserved_edits.push(bin_str.clone());
                remaining_manifest.installed_bin_path = Some(bin_str.clone());
                remaining_manifest
                    .installed_bin_sha256
                    .clone_from(&manifest.installed_bin_sha256);
            } else if let Err(err) = fs::remove_file(bin_p)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                errors.push(format!("remove binary {}: {err}", bin_p.display()));
            }
        }
    }

    // `M8`: If any user-edited files remain preserved, write a slim manifest tracking ONLY those
    // items so a follow-up `callyard uninstall --force` can clean them up cleanly! Otherwise delete manifest.
    let has_remaining = !remaining_manifest.harnesses.is_empty()
        || remaining_manifest.launchd_plist_path.is_some()
        || remaining_manifest.notifier_app_path.is_some()
        || remaining_manifest.companion_app_path.is_some()
        || remaining_manifest.cyrd_symlink_path.is_some()
        || remaining_manifest.installed_bin_path.is_some();
    if errors.is_empty() {
        if has_remaining {
            let _ = save_full_manifest(&manifest_path, &remaining_manifest);
        } else {
            let _ = fs::remove_file(&manifest_path);
        }
    }

    let db_path = opts.state_dir.join(DB_FILE_NAME);
    let mut preserved_data = Vec::new();
    if db_path.exists() {
        preserved_data.push(db_path.to_string_lossy().into_owned());
    }

    let outcome_status = if errors.is_empty() {
        "completed"
    } else {
        "interrupted"
    };
    let outcome_detail = if errors.is_empty() {
        format!(
            "uninstalled harnesses=[{}] preserved_edits={}",
            uninstalled_harnesses.join(","),
            preserved_edits.len()
        )
    } else {
        errors.join("; ")
    };
    finish_install_intent(&intent_guard, outcome_status, &outcome_detail, now);

    let summary = InstallOutcomeSummary {
        action: "uninstall".to_string(),
        ok: errors.is_empty(),
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        installed_bin: manifest.installed_bin_path,
        cyrd_symlink: manifest.cyrd_symlink_path,
        launchd_plist: manifest.launchd_plist_path,
        harnesses: uninstalled_harnesses,
        preserved_user_edited_files: preserved_edits,
        preserved_user_data_paths: preserved_data,
        purge_hint: "User history database (`callyard.db`) is preserved across `uninstall`. Run `callyard purge --older-than-days <N> --include-gone` (or `--all`) before uninstalling, or delete `callyard.db` manually if you want to erase local history.".to_string(),
        errors,
    };

    emit_summary(out, &summary, opts.json);
    if summary.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn emit_summary(out: &mut impl Write, summary: &InstallOutcomeSummary, as_json: bool) {
    if as_json {
        let _ = writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(summary).unwrap_or_else(|_| "{}".to_string())
        );
        return;
    }
    let _ = writeln!(
        out,
        "callyard {}: {}",
        summary.action,
        if summary.ok { "ok" } else { "failed" }
    );
    if let Some(ref b) = summary.installed_bin {
        let _ = writeln!(out, "  binary:   {b}");
    }
    if let Some(ref c) = summary.cyrd_symlink {
        let _ = writeln!(out, "  symlink:  {c}");
    }
    if let Some(ref p) = summary.launchd_plist {
        let _ = writeln!(out, "  launchd:  {p}");
    }
    let _ = writeln!(out, "  harnesses: {}", summary.harnesses.join(", "));
    if !summary.preserved_user_edited_files.is_empty() {
        let _ = writeln!(out, "  preserved user-edited files (hash diverged):");
        for f in &summary.preserved_user_edited_files {
            let _ = writeln!(out, "    * {f}");
        }
    }
    if !summary.preserved_user_data_paths.is_empty() {
        let _ = writeln!(out, "  preserved user data:");
        for d in &summary.preserved_user_data_paths {
            let _ = writeln!(out, "    - {d}");
        }
    }
    if summary.action == "install" {
        if summary.ok {
            if let Some(ref bin_path) = summary.installed_bin
                && let Some(bin_dir) = Path::new(bin_path).parent()
            {
                let on_path = env::var_os("PATH").is_some_and(|raw| {
                    env::split_paths(&raw).any(|p| {
                        p == bin_dir
                            || fs::canonicalize(&p)
                                .ok()
                                .zip(fs::canonicalize(bin_dir).ok())
                                .is_some_and(|(a, b)| a == b)
                    })
                });
                if !on_path {
                    let _ = writeln!(
                        out,
                        "  PATH hint: `{}` is not on PATH — add `export PATH=\"{}:$PATH\"` to ~/.zshrc",
                        bin_dir.display(),
                        bin_dir.display()
                    );
                }
            }
            let _ = writeln!(
                out,
                "  next:     run `cyrd launch` to verify the daemon & open Companion (or `cyrd launch --with-dock-app` for an optional Dock icon)"
            );
        }
    } else {
        let _ = writeln!(out, "  note: {}", summary.purge_hint);
    }
    for e in &summary.errors {
        let _ = writeln!(out, "  ERROR: {e}");
    }
}

/// Resolves requested or auto-detected harnesses (`H6`, `L10`).
/// - Rejects unknown harness names explicitly instead of silently succeeding.
/// - When no harness names are supplied, installs ONLY genuinely detected harnesses (never creating
///   unwanted `.claude`/`.codex` directories on a clean machine!).
fn resolve_install_harnesses(opts: &FullInstallOptions) -> Result<Vec<String>, String> {
    if !opts.harnesses.is_empty() {
        let mut out = Vec::new();
        for h in &opts.harnesses {
            let lc = h.trim().to_ascii_lowercase();
            if !SUPPORTED_HARNESSES.contains(&lc.as_str()) {
                return Err(format!(
                    "unknown harness `{h}` (supported: {})",
                    SUPPORTED_HARNESSES.join(", ")
                ));
            }
            if !out.contains(&lc) {
                out.push(lc);
            }
        }
        return Ok(out);
    }
    let mut detected = Vec::new();
    if opts.claude_dir.exists() {
        detected.push("claude".to_string());
    }
    if opts.codex_home.exists() {
        detected.push("codex".to_string());
    }
    if opts.devin_config_dir.exists() || opts.devin_data_dir.exists() {
        detected.push("devin".to_string());
    }
    let agy_legacy_sibling = opts.agy_dir.file_name().is_some_and(|n| n == "config")
        && opts.agy_dir.parent().is_some_and(|p| {
            p.file_name().is_some_and(|n| n == ".gemini") && p.join("antigravity-cli").exists()
        });
    if opts.agy_dir.exists() || agy_legacy_sibling {
        detected.push("agy".to_string());
    }
    if opts.pi_dir.exists() {
        detected.push("pi".to_string());
    }
    if opts.omp_dir.exists() {
        detected.push("omp".to_string());
    }
    if opts.opencode_dir.exists() {
        detected.push("opencode".to_string());
    }
    Ok(detected)
}

/// Builds an optional `CALLYARD_RUNTIME_DIR=... CALLYARD_STATE_DIR=... ` shell env prefix
/// when custom runtime/state dirs are configured (`M10`).
fn build_hook_env_prefix(opts: &FullInstallOptions) -> Option<String> {
    let default_runtime = default_runtime_dir();
    let default_state = default_state_dir();
    if opts.runtime_dir == default_runtime && opts.state_dir == default_state {
        None
    } else {
        let rt_q = shell_quote(&opts.runtime_dir.to_string_lossy());
        let st_q = shell_quote(&opts.state_dir.to_string_lossy());
        Some(format!(
            "CALLYARD_RUNTIME_DIR={rt_q} CALLYARD_STATE_DIR={st_q} "
        ))
    }
}

/// Prepends `env_prefix` cleanly BEFORE the shell-quoted binary in every hook `"command"` field
/// (never inside single quotes!).
fn prepend_env_prefix_to_hook_commands(val: &mut serde_json::Value, env_prefix: Option<&str>) {
    let Some(pref) = env_prefix else {
        return;
    };
    match val {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::String(cmd)) = map.get_mut("command")
                && !cmd.starts_with(pref)
            {
                *cmd = format!("{pref}{cmd}");
            }
            for v in map.values_mut() {
                prepend_env_prefix_to_hook_commands(v, Some(pref));
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                prepend_env_prefix_to_hook_commands(v, Some(pref));
            }
        }
        _ => {}
    }
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':'))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn install_binary_and_cyrd_symlink(
    opts: &FullInstallOptions,
    bin_dst: &Path,
    cyrd_dst: &Path,
    manifest_path: &Path,
    manifest: &mut InstallManifest,
) -> Result<(), String> {
    fs::create_dir_all(&opts.bin_dir)
        .map_err(|e| format!("create bin dir {}: {e}", opts.bin_dir.display()))?;

    let src_bytes = fs::read(&opts.source_bin)
        .map_err(|e| format!("read source binary {}: {e}", opts.source_bin.display()))?;
    let src_sha = sha256_hex(&src_bytes);

    let same_path = fs::canonicalize(&opts.source_bin)
        .ok()
        .zip(fs::canonicalize(bin_dst).ok())
        .is_some_and(|(a, b)| a == b);

    if !same_path {
        // `L7`: Refuse to clobber an unowned existing `callyard` binary unless `--force`.
        if bin_dst.exists() && !opts.force {
            let owned = manifest
                .installed_bin_sha256
                .as_deref()
                .zip(fs::read(bin_dst).ok().map(|b| sha256_hex(&b)))
                .is_some_and(|(exp, cur)| exp == cur || cur == src_sha);
            if !owned {
                return Err(format!(
                    "refusing to overwrite existing unowned binary at {} (re-run with --force to replace)",
                    bin_dst.display()
                ));
            }
        }
        let tmp_bin = opts
            .bin_dir
            .join(format!(".callyard.tmp.{}", std::process::id()));
        fs::write(&tmp_bin, &src_bytes)
            .map_err(|e| format!("write temp binary {}: {e}", tmp_bin.display()))?;
        fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod temp binary {}: {e}", tmp_bin.display()))?;
        fs::rename(&tmp_bin, bin_dst)
            .map_err(|e| format!("install binary {}: {e}", bin_dst.display()))?;
    }

    // `L7`: Refuse to clobber an unowned existing `cyrd` file/symlink unless `--force`.
    if let Ok(meta) = fs::symlink_metadata(cyrd_dst) {
        let is_ours = meta.file_type().is_symlink()
            && fs::read_link(cyrd_dst).is_ok_and(|t| t.to_string_lossy() == "callyard");
        if !is_ours && !opts.force {
            return Err(format!(
                "refusing to overwrite existing unowned `{}` (re-run with --force to replace)",
                cyrd_dst.display()
            ));
        }
        fs::remove_file(cyrd_dst)
            .map_err(|e| format!("replace existing {}: {e}", cyrd_dst.display()))?;
    }
    symlink("callyard", cyrd_dst)
        .map_err(|e| format!("create cyrd symlink {}: {e}", cyrd_dst.display()))?;

    manifest.installed_bin_path = Some(bin_dst.to_string_lossy().into_owned());
    manifest.installed_bin_sha256 = Some(src_sha);
    manifest.cyrd_symlink_path = Some(cyrd_dst.to_string_lossy().into_owned());
    save_full_manifest(manifest_path, manifest)?;
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn install_claude_entry(
    opts: &FullInstallOptions,
    bin_dst: &Path,
    env_prefix: Option<&str>,
    backup_dir: &Path,
    now: i64,
    manifest_path: &Path,
    manifest: &mut InstallManifest,
    preserved_edits: &mut Vec<String>,
) -> Result<(), String> {
    let settings_path = opts.claude_dir.join("settings.json");
    let mut existing = if settings_path.exists() {
        let raw = fs::read_to_string(&settings_path)
            .map_err(|e| format!("read {}: {e}", settings_path.display()))?;
        serde_json::from_str::<serde_json::Value>(&raw)
            .map_err(|e| format!("parse {}: {e}", settings_path.display()))?
    } else {
        serde_json::json!({})
    };
    let root = existing
        .as_object_mut()
        .ok_or_else(|| format!("{} must be a JSON object", settings_path.display()))?;
    let hooks_obj = root
        .entry("hooks".to_string())
        .or_insert_with(|| serde_json::json!({}));

    // `H1`: `claude_settings_hooks_json()` returns hook events at the top level (NOT nested under `"hooks"`).
    let mut callyard_hooks = claude_settings_hooks_json(&bin_dst.to_string_lossy());
    prepend_env_prefix_to_hook_commands(&mut callyard_hooks, env_prefix);
    let merged_events = merge_hooks_nondestructively(hooks_obj, &callyard_hooks, "claude")?;
    if merged_events < 8 {
        return Err(format!(
            "expected all 8 Claude hook events merged into {}, got {merged_events}",
            settings_path.display()
        ));
    }

    let plugin_sock = opts
        .runtime_dir
        .join(PLUGIN_SOCK_NAME)
        .to_string_lossy()
        .into_owned();
    let broker_sock = opts
        .runtime_dir
        .join(BROKER_SOCK_NAME)
        .to_string_lossy()
        .into_owned();
    // Invariant C3 (`ADR-0005`, `M2a`): ONLY `broker.sock` belongs in Claude's Bash
    // `sandbox.network.allowUnixSockets`; `plugin.sock` MUST NEVER be exposed to sandboxed Bash
    // (the in-session Claude plugin runs outside the Bash sandbox). Strip any stale `plugin.sock`
    // entry written by an older installer build!
    let added_sockets = merge_claude_sandbox_sockets(root, &[&broker_sock]);
    strip_claude_sandbox_socket(root, &plugin_sock);

    let plugin_root = opts.claude_dir.join("skills/callyard");
    let legacy_plugin_root = opts.claude_dir.join("callyard-plugin");
    let legacy_cmd_file = opts.claude_dir.join("commands/callyard.md");
    let plugin_root_str = plugin_root.to_string_lossy().into_owned();
    let mut rec = manifest
        .harnesses
        .get("claude")
        .cloned()
        .unwrap_or_else(|| HarnessManifestEntry {
            installed_at: now,
            added_unix_sockets: Vec::new(),
            devin_had_process_model: false,
            devin_prior_process_model: None,
            managed_dirs: vec![plugin_root_str.clone()],
            files: Vec::new(),
        });
    rec.installed_at = now;
    if !rec.managed_dirs.contains(&plugin_root_str) {
        rec.managed_dirs.push(plugin_root_str);
    }
    rec.added_unix_sockets.retain(|s| s != &plugin_sock);
    for s in added_sockets {
        if !rec.added_unix_sockets.contains(&s) {
            rec.added_unix_sockets.push(s);
        }
    }

    let rendered_settings =
        serde_json::to_string_pretty(&existing).map_err(|e| e.to_string())? + "\n";
    let plugin_js = render_claude_register_js(&plugin_sock);
    let plugin_files: Vec<(PathBuf, String, bool)> = vec![
        (settings_path, rendered_settings, true),
        (
            plugin_root.join(".claude-plugin/plugin.json"),
            CLAUDE_PLUGIN_MANIFEST.to_string(),
            false,
        ),
        (
            plugin_root.join("hooks/hooks.json"),
            CLAUDE_PLUGIN_HOOKS_JSON.to_string(),
            false,
        ),
        (plugin_root.join("hooks/register.js"), plugin_js, false),
    ];

    for (path, content, shared) in plugin_files {
        write_hashed_file(
            &mut rec,
            "claude",
            &path,
            &content,
            backup_dir,
            shared,
            opts.force,
            preserved_edits,
        )?;
        manifest.harnesses.insert("claude".to_string(), rec.clone());
        save_full_manifest(manifest_path, manifest)?;
    }

    // Safely migrate away legacy manifest-tracked `<claude_dir>/callyard-plugin/*` and
    // `<claude_dir>/commands/callyard.md` files (preserving user edits unless `--force`,
    // restoring pre-existing backups, and refusing symlink aliases into `skills/callyard`, `M1`).
    let mut kept_files = Vec::with_capacity(rec.files.len());
    let mut migrated_any = false;
    for entry in rec.files.drain(..) {
        let p = Path::new(&entry.path);
        if !is_safe_legacy_claude_path(
            p,
            &opts.claude_dir,
            &legacy_plugin_root,
            &legacy_cmd_file,
            &plugin_root,
        ) {
            kept_files.push(entry);
            continue;
        }
        migrated_any = true;
        match fs::symlink_metadata(p) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                kept_files.push(entry);
                continue;
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                kept_files.push(entry);
                continue;
            }
            Ok(_) => {}
        }
        let Ok(bytes) = fs::read(p) else {
            kept_files.push(entry);
            continue;
        };
        let matches_installed = sha256_hex(&bytes) == entry.installed_sha256;
        if !matches_installed && !opts.force {
            preserved_edits.push(format!("{} (preserved legacy edit)", entry.path));
            kept_files.push(entry);
            continue;
        }
        if !matches_installed
            && opts.force
            && backup_existing_file(p, backup_dir, "claude-legacy").is_err()
        {
            kept_files.push(entry);
            continue;
        }
        if entry.existed_before {
            if let Some(ref bak) = entry.backup_file
                && Path::new(bak).is_file()
                && let Ok(raw) = fs::read_to_string(bak)
                && atomic_write_string(p, &raw, None).is_ok()
            {
                continue;
            }
            preserved_edits.push(format!(
                "{} (pre-existing legacy file retained; backup unavailable)",
                entry.path
            ));
            kept_files.push(entry);
            continue;
        }
        match fs::remove_file(p) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => kept_files.push(entry),
        }
    }
    rec.files = kept_files;
    if migrated_any {
        if !path_has_symlink_component(&legacy_plugin_root, &opts.claude_dir)
            && !paths_canonicalize_same(&legacy_plugin_root, &plugin_root)
        {
            remove_dir_if_empty_recursive(&legacy_plugin_root);
        }
        if let Some(cmd_parent) = legacy_cmd_file.parent()
            && !path_has_symlink_component(cmd_parent, &opts.claude_dir)
        {
            remove_dir_if_empty_recursive(cmd_parent);
        }
        rec.managed_dirs.retain(|d| {
            let dp = Path::new(d);
            if dp == legacy_plugin_root || dp == opts.claude_dir.join("commands") {
                return dp.exists();
            }
            true
        });
        manifest.harnesses.insert("claude".to_string(), rec);
        save_full_manifest(manifest_path, manifest)?;
    }
    Ok(())
}

fn path_has_symlink_component(path: &Path, stop_at: &Path) -> bool {
    let mut cur = path;
    loop {
        if let Ok(meta) = fs::symlink_metadata(cur)
            && meta.file_type().is_symlink()
        {
            return true;
        }
        if cur == stop_at {
            return false;
        }
        let Some(parent) = cur.parent() else {
            return false;
        };
        cur = parent;
    }
}

fn paths_canonicalize_same(a: &Path, b: &Path) -> bool {
    fs::canonicalize(a)
        .ok()
        .zip(fs::canonicalize(b).ok())
        .is_some_and(|(ca, cb)| ca == cb)
}

/// Returns `true` iff `p` is a legacy Claude Callyard artifact (`callyard-plugin/*` or
/// `commands/callyard.md`), has no symlink component under `claude_dir`, and does not
/// canonicalize into the active `skills/callyard` plugin root (`M1`).
fn is_safe_legacy_claude_path(
    p: &Path,
    claude_dir: &Path,
    legacy_plugin_root: &Path,
    legacy_cmd_file: &Path,
    canonical_plugin_root: &Path,
) -> bool {
    let is_legacy = (p.starts_with(legacy_plugin_root) || p == legacy_cmd_file)
        && !p.starts_with(canonical_plugin_root);
    if !is_legacy {
        return false;
    }
    if path_has_symlink_component(p, claude_dir)
        || path_has_symlink_component(canonical_plugin_root, claude_dir)
    {
        return false;
    }
    if let (Ok(cp), Ok(cn)) = (fs::canonicalize(p), fs::canonicalize(canonical_plugin_root))
        && cp.starts_with(&cn)
    {
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn install_codex_entry(
    opts: &FullInstallOptions,
    bin_dst: &Path,
    env_prefix: Option<&str>,
    backup_dir: &Path,
    now: i64,
    manifest_path: &Path,
    manifest: &mut InstallManifest,
    preserved_edits: &mut Vec<String>,
) -> Result<(), String> {
    let hooks_path = opts.codex_home.join("hooks.json");
    let mut existing = if hooks_path.exists() {
        let raw = fs::read_to_string(&hooks_path)
            .map_err(|e| format!("read {}: {e}", hooks_path.display()))?;
        serde_json::from_str::<serde_json::Value>(&raw)
            .map_err(|e| format!("parse {}: {e}", hooks_path.display()))?
    } else {
        serde_json::json!({})
    };
    let root = existing
        .as_object_mut()
        .ok_or_else(|| format!("{} must be a JSON object", hooks_path.display()))?;
    let hooks_obj = root
        .entry("hooks".to_string())
        .or_insert_with(|| serde_json::json!({}));
    let mut callyard_codex = codex_hooks_json(&bin_dst.to_string_lossy());
    prepend_env_prefix_to_hook_commands(&mut callyard_codex, env_prefix);
    let src_hooks = callyard_codex
        .get("hooks")
        .ok_or_else(|| "codex_hooks_json missing `hooks` root".to_string())?;
    let merged = merge_hooks_nondestructively(hooks_obj, src_hooks, "codex")?;
    if merged == 0 {
        return Err("failed to merge any Codex hook events".to_string());
    }

    // `M11`: Default to user-level `<codex_home>/skills/callyard` (unless `--workspace` is explicitly
    // passed) so running `callyard install` inside a repo never dirties its working tree!
    let skill_dir = match opts.workspace_dir {
        Some(ref ws) => ws.join(".agents/skills/callyard"),
        None => opts.codex_home.join("skills/callyard"),
    };
    let skill_dir_str = skill_dir.to_string_lossy().into_owned();
    let mut rec = manifest
        .harnesses
        .remove("codex")
        .unwrap_or_else(|| HarnessManifestEntry {
            installed_at: now,
            added_unix_sockets: Vec::new(),
            devin_had_process_model: false,
            devin_prior_process_model: None,
            managed_dirs: Vec::new(),
            files: Vec::new(),
        });
    rec.installed_at = now;
    if !rec.managed_dirs.contains(&skill_dir_str) {
        rec.managed_dirs.push(skill_dir_str);
    }

    let rendered = serde_json::to_string_pretty(&existing).map_err(|e| e.to_string())? + "\n";
    for (path, content, shared) in [
        (hooks_path, rendered, true),
        (
            skill_dir.join("SKILL.md"),
            CODEX_SKILL_MD.to_string(),
            false,
        ),
    ] {
        write_hashed_file(
            &mut rec,
            "codex",
            &path,
            &content,
            backup_dir,
            shared,
            opts.force,
            preserved_edits,
        )?;
        manifest.harnesses.insert("codex".to_string(), rec.clone());
        save_full_manifest(manifest_path, manifest)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn install_devin_entry(
    opts: &FullInstallOptions,
    bin_dst: &Path,
    env_prefix: Option<&str>,
    backup_dir: &Path,
    now: i64,
    manifest_path: &Path,
    manifest: &mut InstallManifest,
    preserved_edits: &mut Vec<String>,
) -> Result<(), String> {
    let cfg_path = opts.devin_config_dir.join("config.json");
    let mut existing = if cfg_path.exists() {
        let raw = fs::read_to_string(&cfg_path).map_err(|e| e.to_string())?;
        serde_json::from_str::<serde_json::Value>(&raw)
            .map_err(|e| format!("parse {}: {e}", cfg_path.display()))?
    } else {
        serde_json::json!({})
    };
    let root = existing
        .as_object_mut()
        .ok_or_else(|| format!("{} must be a JSON object", cfg_path.display()))?;
    let prior_pm = root.get("process_model").cloned();
    let had_pm = prior_pm.is_some();
    root.insert(
        "process_model".to_string(),
        serde_json::Value::String("daemon".to_string()),
    );

    let plugin_root = opts.devin_data_dir.join("cli/plugins/callyard");
    let plugin_root_str = plugin_root.to_string_lossy().into_owned();
    let mut rec = manifest
        .harnesses
        .remove("devin")
        .unwrap_or_else(|| HarnessManifestEntry {
            installed_at: now,
            added_unix_sockets: Vec::new(),
            devin_had_process_model: had_pm,
            devin_prior_process_model: prior_pm,
            managed_dirs: vec![plugin_root_str.clone()],
            files: Vec::new(),
        });
    rec.installed_at = now;
    if !rec.managed_dirs.contains(&plugin_root_str) {
        rec.managed_dirs.push(plugin_root_str);
    }

    let rendered_cfg = serde_json::to_string_pretty(&existing).map_err(|e| e.to_string())? + "\n";
    let mut devin_hooks = devin_hooks_json(&bin_dst.to_string_lossy());
    prepend_env_prefix_to_hook_commands(&mut devin_hooks, env_prefix);
    let rendered_hooks =
        serde_json::to_string_pretty(&devin_hooks).map_err(|e| e.to_string())? + "\n";
    for (path, content, shared) in [
        (cfg_path, rendered_cfg, true),
        (
            plugin_root.join(".devin-plugin/plugin.json"),
            DEVIN_PLUGIN_MANIFEST_JSON.to_string(),
            false,
        ),
        (plugin_root.join("hooks.json"), rendered_hooks, false),
        (
            plugin_root.join("skills/callyard/SKILL.md"),
            DEVIN_SKILL_MD.to_string(),
            false,
        ),
    ] {
        write_hashed_file(
            &mut rec,
            "devin",
            &path,
            &content,
            backup_dir,
            shared,
            opts.force,
            preserved_edits,
        )?;
        manifest.harnesses.insert("devin".to_string(), rec.clone());
        save_full_manifest(manifest_path, manifest)?;
    }
    register_devin_plugin_if_authenticated(opts, &plugin_root)?;
    Ok(())
}

fn find_devin_cli_binary() -> Option<PathBuf> {
    if let Some(path_os) = env::var_os("PATH") {
        for dir in env::split_paths(&path_os) {
            let cand = dir.join("devin");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    if let Ok(home) = env::var("HOME") {
        let fallback = PathBuf::from(home).join(".local/bin/devin");
        if fallback.is_file() {
            return Some(fallback);
        }
    }
    None
}

fn apply_scoped_devin_xdg_env(cmd: &mut std::process::Command, opts: &FullInstallOptions) {
    if opts.devin_config_dir.file_name().is_some_and(|n| n == "devin")
        && let Some(parent) = opts.devin_config_dir.parent()
    {
        cmd.env("XDG_CONFIG_HOME", parent);
    }
    if opts.devin_data_dir.file_name().is_some_and(|n| n == "devin")
        && let Some(parent) = opts.devin_data_dir.parent()
    {
        cmd.env("XDG_DATA_HOME", parent);
    }
}

fn run_command_with_timeout(
    cmd: &mut std::process::Command,
    timeout: std::time::Duration,
    label: &str,
) -> Result<std::process::Output, String> {
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn `{label}`: {e}"))?;
    let started = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child
                    .wait_with_output()
                    .map_err(|e| format!("collect output from `{label}`: {e}"));
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "`{label}` timed out after {}s",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait on `{label}`: {e}"));
            }
        }
    }
}

/// Registers the staged Devin plugin via `devin plugins install --local -y <plugin_root>` when
/// Devin credentials exist on this profile (`ADR-0013`), so `devin plugins list` and live Devin
/// sessions actually load Callyard's hooks & skill.
fn register_devin_plugin_if_authenticated(
    opts: &FullInstallOptions,
    plugin_root: &Path,
) -> Result<(), String> {
    if !opts.devin_data_dir.join("credentials.toml").is_file() {
        return Ok(());
    }
    let Some(devin_bin) = find_devin_cli_binary() else {
        return Err(
            "devin credentials exist but `devin` CLI binary was not found on PATH; cannot register plugin"
                .to_string(),
        );
    };
    let canonical_root = fs::canonicalize(plugin_root).unwrap_or_else(|_| plugin_root.to_path_buf());
    let mut cmd = std::process::Command::new(&devin_bin);
    cmd.args(["plugins", "install", "--local", "-y"])
        .arg(&canonical_root);
    apply_scoped_devin_xdg_env(&mut cmd, opts);
    let output = run_command_with_timeout(
        &mut cmd,
        std::time::Duration::from_secs(15),
        "devin plugins install --local -y",
    )?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Err(format!(
            "`devin plugins install --local -y {}` failed ({}): {}",
            canonical_root.display(),
            output.status,
            if stderr.is_empty() { stdout } else { stderr }
        ));
    }
    Ok(())
}

/// Unregisters the Devin plugin via `devin plugins uninstall --local -y callyard` when registered
/// on this profile (`M2`, `M3`, `L3`).
fn uninstall_devin_plugin_registration(opts: &FullInstallOptions) -> Result<(), String> {
    let installed_json = opts.devin_data_dir.join("cli/plugins_cache/installed.json");
    if !installed_json.is_file() {
        return Ok(());
    }
    let raw = fs::read_to_string(&installed_json).unwrap_or_default();
    if !raw.contains("plugins/callyard") {
        return Ok(());
    }
    if !opts.devin_data_dir.join("credentials.toml").is_file() {
        return Err(format!(
            "Devin plugin registration remains in {} because `devin` is logged out (log in and run `devin plugins uninstall --local -y callyard`)",
            installed_json.display()
        ));
    }
    let Some(devin_bin) = find_devin_cli_binary() else {
        return Err(format!(
            "Devin plugin registration remains in {} because `devin` CLI was not found on PATH",
            installed_json.display()
        ));
    };
    let mut cmd = std::process::Command::new(&devin_bin);
    cmd.args(["plugins", "uninstall", "--local", "-y", "callyard"]);
    apply_scoped_devin_xdg_env(&mut cmd, opts);
    let output = run_command_with_timeout(
        &mut cmd,
        std::time::Duration::from_secs(15),
        "devin plugins uninstall --local -y callyard",
    )?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !stderr.contains("not installed") {
            return Err(format!(
                "`devin plugins uninstall --local -y callyard` failed ({}): {stderr}",
                output.status
            ));
        }
    }
    Ok(())
}

fn rewrite_agy_hook_commands(val: &mut serde_json::Value, bin_q: &str, env_prefix: Option<&str>) {
    let pref = env_prefix.unwrap_or("");
    match val {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::String(cmd)) = map.get_mut("command")
                && let Some(rest) = cmd.strip_prefix("callyard ")
            {
                *cmd = format!("{pref}{bin_q} {rest}");
            }
            for v in map.values_mut() {
                rewrite_agy_hook_commands(v, bin_q, env_prefix);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                rewrite_agy_hook_commands(v, bin_q, env_prefix);
            }
        }
        _ => {}
    }
}

/// Returns the legacy `~/.gemini/antigravity-cli/plugins/callyard` directory ONLY when installing
/// into the canonical `~/.gemini/config` directory and the legacy path is not a symlink alias
/// pointing at the canonical plugin root (`Astra H1`).
fn legacy_agy_plugin_root_for(agy_dir: &Path) -> Option<PathBuf> {
    if agy_dir.file_name().is_none_or(|n| n != "config") {
        return None;
    }
    let gemini_root = agy_dir.parent()?;
    if gemini_root.file_name().is_none_or(|n| n != ".gemini") {
        return None;
    }
    let legacy_base = gemini_root.join("antigravity-cli");
    let legacy_plugins = legacy_base.join("plugins");
    let legacy_root = legacy_plugins.join("callyard");
    for anc in [&legacy_base, &legacy_plugins, &legacy_root] {
        if let Ok(meta) = fs::symlink_metadata(anc)
            && meta.file_type().is_symlink()
        {
            return None;
        }
    }
    let canonical_root = agy_dir.join("plugins/callyard");
    if let (Ok(c_leg), Ok(c_new)) = (
        fs::canonicalize(&legacy_root),
        fs::canonicalize(&canonical_root),
    ) && c_leg == c_new
    {
        return None;
    }
    Some(legacy_root)
}

/// Returns `true` iff `p` is strictly under `legacy_root`, is not a symlink, and does not
/// canonicalize into `canonical_plugin_root`.
fn is_safe_legacy_agy_path(p: &Path, legacy_root: &Path, canonical_plugin_root: &Path) -> bool {
    if !p.starts_with(legacy_root) || p.starts_with(canonical_plugin_root) {
        return false;
    }
    if let Ok(meta) = fs::symlink_metadata(p)
        && meta.file_type().is_symlink()
    {
        return false;
    }
    if let (Ok(cp), Ok(cn)) = (fs::canonicalize(p), fs::canonicalize(canonical_plugin_root))
        && cp.starts_with(&cn)
    {
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn install_agy_entry(
    opts: &FullInstallOptions,
    bin_dst: &Path,
    env_prefix: Option<&str>,
    backup_dir: &Path,
    now: i64,
    manifest_path: &Path,
    manifest: &mut InstallManifest,
    preserved_edits: &mut Vec<String>,
) -> Result<(), String> {
    let plugin_root = opts.agy_dir.join("plugins/callyard");
    let root_str = plugin_root.to_string_lossy().into_owned();
    // Clone existing record instead of removing it up front so a failure before the first write
    // never drops existing manifest tracking (`Astra M2`).
    let mut rec = manifest
        .harnesses
        .get("agy")
        .cloned()
        .unwrap_or_else(|| HarnessManifestEntry {
            installed_at: now,
            added_unix_sockets: Vec::new(),
            devin_had_process_model: false,
            devin_prior_process_model: None,
            managed_dirs: vec![root_str.clone()],
            files: Vec::new(),
        });
    rec.installed_at = now;
    if !rec.managed_dirs.contains(&root_str) {
        rec.managed_dirs.push(root_str);
    }

    let abs_bin = fs::canonicalize(bin_dst).unwrap_or_else(|_| {
        if bin_dst.is_absolute() {
            bin_dst.to_path_buf()
        } else {
            env::current_dir().map_or_else(|_| bin_dst.to_path_buf(), |cwd| cwd.join(bin_dst))
        }
    });
    let bin_str = abs_bin.to_string_lossy();
    let bin_q = shell_quote(&bin_str);
    let mut hooks_val: serde_json::Value =
        serde_json::from_str(AGY_HOOKS_JSON).map_err(|e| format!("parse AGY_HOOKS_JSON: {e}"))?;
    rewrite_agy_hook_commands(&mut hooks_val, &bin_q, env_prefix);
    let rendered_hooks =
        serde_json::to_string_pretty(&hooks_val).map_err(|e| e.to_string())? + "\n";

    let mut sidecar_val: serde_json::Value = serde_json::from_str(AGY_SIDECAR_JSON)
        .map_err(|e| format!("parse AGY_SIDECAR_JSON: {e}"))?;
    if let Some(obj) = sidecar_val.as_object_mut() {
        obj.insert(
            "command".to_string(),
            serde_json::Value::String(bin_str.into_owned()),
        );
        let mut custom_env = serde_json::Map::new();
        if opts.runtime_dir != default_runtime_dir() {
            custom_env.insert(
                "CALLYARD_RUNTIME_DIR".to_string(),
                serde_json::Value::String(opts.runtime_dir.to_string_lossy().into_owned()),
            );
        }
        if opts.state_dir != default_state_dir() {
            custom_env.insert(
                "CALLYARD_STATE_DIR".to_string(),
                serde_json::Value::String(opts.state_dir.to_string_lossy().into_owned()),
            );
        }
        if !custom_env.is_empty() {
            obj.insert("env".to_string(), serde_json::Value::Object(custom_env));
        }
    }
    let rendered_sidecar =
        serde_json::to_string_pretty(&sidecar_val).map_err(|e| e.to_string())? + "\n";

    for (rel, content) in [
        ("plugin.json", AGY_PLUGIN_JSON.to_string()),
        ("hooks.json", rendered_hooks),
        ("sidecars/callyard-bridge/sidecar.json", rendered_sidecar),
        ("skills/callyard/SKILL.md", AGY_SKILL_MD.to_string()),
    ] {
        write_hashed_file(
            &mut rec,
            "agy",
            &plugin_root.join(rel),
            &content,
            backup_dir,
            false,
            opts.force,
            preserved_edits,
        )?;
        manifest.harnesses.insert("agy".to_string(), rec.clone());
        save_full_manifest(manifest_path, manifest)?;
    }

    // Migrate away ONLY validated legacy `~/.gemini/antigravity-cli/plugins/callyard` files
    // tracked in an older manifest, rejecting symlink aliases, restoring pre-existing backups,
    // and backing up edited files on `--force` (`Astra H1`, `H2`, `M2`).
    if let Some(legacy_root) = legacy_agy_plugin_root_for(&opts.agy_dir) {
        let mut kept_files = Vec::with_capacity(rec.files.len());
        let mut migrated_any = false;
        for entry in rec.files.drain(..) {
            let p = Path::new(&entry.path);
            if !is_safe_legacy_agy_path(p, &legacy_root, &plugin_root) {
                kept_files.push(entry);
                continue;
            }
            migrated_any = true;
            match fs::symlink_metadata(p) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    kept_files.push(entry);
                    continue;
                }
                Ok(meta) if meta.file_type().is_symlink() => {
                    kept_files.push(entry);
                    continue;
                }
                Ok(_) => {}
            }
            let Ok(bytes) = fs::read(p) else {
                kept_files.push(entry);
                continue;
            };
            let matches_installed = sha256_hex(&bytes) == entry.installed_sha256;
            if !matches_installed && !opts.force {
                preserved_edits.push(format!("{} (preserved legacy edit)", entry.path));
                kept_files.push(entry);
                continue;
            }
            if !matches_installed
                && opts.force
                && backup_existing_file(p, backup_dir, "agy-legacy").is_err()
            {
                kept_files.push(entry);
                continue;
            }
            if entry.existed_before {
                if let Some(ref bak) = entry.backup_file
                    && Path::new(bak).is_file()
                    && let Ok(raw) = fs::read_to_string(bak)
                    && atomic_write_string(p, &raw, None).is_ok()
                {
                    continue;
                }
                preserved_edits.push(format!(
                    "{} (pre-existing legacy file retained; backup unavailable)",
                    entry.path
                ));
                kept_files.push(entry);
                continue;
            }
            match fs::remove_file(p) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => kept_files.push(entry),
            }
        }
        rec.files = kept_files;
        if migrated_any {
            rec.managed_dirs.retain(|d| {
                let dp = Path::new(d);
                if dp != legacy_root {
                    return true;
                }
                remove_dir_if_empty_recursive(dp);
                dp.exists()
            });
            manifest.harnesses.insert("agy".to_string(), rec);
            save_full_manifest(manifest_path, manifest)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn install_ts_extension_entry(
    harness: &str,
    ext_root: &Path,
    files: &[(&str, &str)],
    force: bool,
    backup_dir: &Path,
    now: i64,
    manifest_path: &Path,
    manifest: &mut InstallManifest,
    preserved_edits: &mut Vec<String>,
) -> Result<(), String> {
    let root_str = ext_root.to_string_lossy().into_owned();
    let mut rec = manifest
        .harnesses
        .remove(harness)
        .unwrap_or_else(|| HarnessManifestEntry {
            installed_at: now,
            added_unix_sockets: Vec::new(),
            devin_had_process_model: false,
            devin_prior_process_model: None,
            managed_dirs: vec![root_str.clone()],
            files: Vec::new(),
        });
    rec.installed_at = now;
    if !rec.managed_dirs.contains(&root_str) {
        rec.managed_dirs.push(root_str);
    }

    for (rel, content) in files {
        write_hashed_file(
            &mut rec,
            harness,
            &ext_root.join(rel),
            content,
            backup_dir,
            false,
            force,
            preserved_edits,
        )?;
        manifest.harnesses.insert(harness.to_string(), rec.clone());
        save_full_manifest(manifest_path, manifest)?;
    }
    Ok(())
}

fn backup_existing_file(path: &Path, backup_dir: &Path, harness: &str) -> Result<String, String> {
    fs::create_dir_all(backup_dir)
        .map_err(|e| format!("create backup dir {}: {e}", backup_dir.display()))?;
    let _ = fs::set_permissions(backup_dir, fs::Permissions::from_mode(0o700));
    let safe = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let bak = backup_dir.join(format!(
        "{harness}-{}-{safe}.bak",
        &sha256_hex(path.to_string_lossy().as_bytes())[..8]
    ));
    let existing_bytes = fs::read(path).map_err(|e| format!("backup {}: {e}", path.display()))?;
    fs::write(&bak, &existing_bytes).map_err(|e| format!("write backup {}: {e}", bak.display()))?;
    let _ = fs::set_permissions(&bak, fs::Permissions::from_mode(0o600));
    Ok(bak.to_string_lossy().into_owned())
}

/// Writes `content` atomically (preserving permissions & symlinks, `H3`) while enforcing `H2`:
/// if a standalone file is already tracked in the manifest and its on-disk SHA-256 diverges from
/// `installed_sha256`, preserve the user's edited file (reporting it in `preserved_edits`) unless
/// `force == true` (and back it up before overwriting even when `force == true`).
#[allow(clippy::too_many_arguments)]
fn write_hashed_file(
    rec: &mut HarnessManifestEntry,
    harness: &str,
    path: &Path,
    content: &str,
    backup_dir: &Path,
    shared_json_config: bool,
    force: bool,
    preserved_edits: &mut Vec<String>,
) -> Result<(), String> {
    let path_str = path.to_string_lossy().into_owned();
    let existing_entry = rec.files.iter().find(|f| f.path == path_str).cloned();

    // `H2`: Check for user edits on reinstall before writing!
    if !shared_json_config
        && let Some(ref prev) = existing_entry
        && path.is_file()
        && let Ok(cur_bytes) = fs::read(path)
        && sha256_hex(&cur_bytes) != prev.installed_sha256
    {
        if !force {
            preserved_edits.push(path_str);
            return Ok(());
        }
        // Back up user's edited file before `--force` overwrite.
        let _ = backup_existing_file(path, backup_dir, harness);
    }

    let existed_before = existing_entry
        .as_ref()
        .map_or_else(|| path.exists(), |e| e.existed_before);
    let backup_file = if let Some(prev_bak) = existing_entry.and_then(|e| e.backup_file) {
        Some(prev_bak)
    } else if path.exists() {
        Some(backup_existing_file(path, backup_dir, harness)?)
    } else {
        None
    };

    // `H3`: Reuse hardened `atomic_write_string` (preserves `0600` mode & dotfile symlinks!).
    atomic_write_string(path, content, None)?;
    let hash = sha256_hex(content.as_bytes());

    rec.files.retain(|f| f.path != path_str);
    rec.files.push(HashedFileEntry {
        path: path_str,
        existed_before,
        shared_json_config,
        installed_sha256: hash,
        backup_file,
    });
    Ok(())
}

/// Surgically strips Callyard's entries from a shared JSON config (`settings.json`, `hooks.json`,
/// `config.json`), returning `Ok(true)` on clean removal/rewrite or `Ok(false)` if the file is
/// corrupt JSON (`L5`, `L6`).
fn uninstall_shared_config(
    harness: &str,
    path: &Path,
    rec: &HarnessManifestEntry,
) -> Result<bool, String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Ok(false);
    };
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Ok(false);
    };
    let Some(root) = val.as_object_mut() else {
        return Ok(false);
    };

    match harness {
        "claude" => {
            if let Some(hooks) = root.get_mut("hooks") {
                strip_callyard_hooks(hooks, "claude");
                if hooks.as_object().is_some_and(serde_json::Map::is_empty) {
                    root.remove("hooks");
                }
            }
            if !rec.added_unix_sockets.is_empty()
                && let Some(arr) = root
                    .get_mut("sandbox")
                    .and_then(|v| v.as_object_mut())
                    .and_then(|s| s.get_mut("network"))
                    .and_then(|v| v.as_object_mut())
                    .and_then(|n| n.get_mut("allowUnixSockets"))
                    .and_then(|v| v.as_array_mut())
            {
                arr.retain(|v| {
                    v.as_str()
                        .is_none_or(|s| !rec.added_unix_sockets.iter().any(|a| a == s))
                });
            }
            let file_existed = rec
                .files
                .iter()
                .find(|f| Path::new(&f.path) == path)
                .is_some_and(|f| f.existed_before);
            if !file_existed && root.is_empty() {
                let _ = fs::remove_file(path);
            } else {
                let rendered =
                    serde_json::to_string_pretty(&val).map_err(|e| e.to_string())? + "\n";
                atomic_write_string(path, &rendered, None)?;
            }
            Ok(true)
        }
        "codex" => {
            if let Some(hooks) = root.get_mut("hooks") {
                strip_callyard_hooks(hooks, "codex");
                if hooks.as_object().is_some_and(serde_json::Map::is_empty) {
                    root.remove("hooks");
                }
            }
            let file_existed = rec
                .files
                .iter()
                .find(|f| Path::new(&f.path) == path)
                .is_some_and(|f| f.existed_before);
            if !file_existed && root.is_empty() {
                let _ = fs::remove_file(path);
            } else {
                let rendered =
                    serde_json::to_string_pretty(&val).map_err(|e| e.to_string())? + "\n";
                atomic_write_string(path, &rendered, None)?;
            }
            Ok(true)
        }
        "devin" => {
            // `L6`: Only restore/remove `process_model` if it is still `"daemon"` (never clobber
            // a user's post-install change!).
            let still_daemon = root
                .get("process_model")
                .and_then(serde_json::Value::as_str)
                == Some("daemon");
            if still_daemon {
                if rec.devin_had_process_model
                    && let Some(ref prior) = rec.devin_prior_process_model
                {
                    root.insert("process_model".to_string(), prior.clone());
                } else {
                    root.remove("process_model");
                }
            }
            let file_existed = rec
                .files
                .iter()
                .find(|f| Path::new(&f.path) == path)
                .is_some_and(|f| f.existed_before);
            if !file_existed && root.is_empty() {
                let _ = fs::remove_file(path);
            } else {
                let rendered =
                    serde_json::to_string_pretty(&val).map_err(|e| e.to_string())? + "\n";
                atomic_write_string(path, &rendered, None)?;
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn merge_hooks_nondestructively(
    dst_hooks: &mut serde_json::Value,
    src_hooks: &serde_json::Value,
    harness: &str,
) -> Result<usize, String> {
    let dst_obj = dst_hooks
        .as_object_mut()
        .ok_or_else(|| "hooks field must be a JSON object".to_string())?;
    let src_obj = src_hooks
        .as_object()
        .ok_or_else(|| "callyard hooks template must be a JSON object".to_string())?;
    let marker = format!("hook {harness}");
    let mut merged_events = 0usize;
    for (event_name, src_entries) in src_obj {
        let Some(src_arr) = src_entries.as_array() else {
            continue;
        };
        let dst_arr = dst_obj
            .entry(event_name.clone())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| format!("hooks.{event_name} must be an array"))?;
        dst_arr.retain(|entry| !entry.to_string().contains(&marker));
        dst_arr.extend(src_arr.iter().cloned());
        merged_events += 1;
    }
    Ok(merged_events)
}

fn strip_callyard_hooks(hooks: &mut serde_json::Value, harness: &str) {
    let marker = format!("hook {harness}");
    if let Some(obj) = hooks.as_object_mut() {
        let mut empty_keys = Vec::new();
        for (k, v) in obj.iter_mut() {
            if let Some(arr) = v.as_array_mut() {
                arr.retain(|entry| !entry.to_string().contains(&marker));
                if arr.is_empty() {
                    empty_keys.push(k.clone());
                }
            }
        }
        for k in empty_keys {
            obj.remove(&k);
        }
    }
}

fn strip_claude_sandbox_socket(
    root: &mut serde_json::Map<String, serde_json::Value>,
    socket: &str,
) {
    if let Some(list) = root
        .get_mut("sandbox")
        .and_then(|s| s.as_object_mut())
        .and_then(|s| s.get_mut("network"))
        .and_then(|n| n.as_object_mut())
        .and_then(|n| n.get_mut("allowUnixSockets"))
        .and_then(|a| a.as_array_mut())
    {
        list.retain(|v| v.as_str() != Some(socket));
    }
}

fn merge_claude_sandbox_sockets(
    root: &mut serde_json::Map<String, serde_json::Value>,
    sockets: &[&str],
) -> Vec<String> {
    let mut added = Vec::new();
    let sandbox = root
        .entry("sandbox".to_string())
        .or_insert_with(|| serde_json::json!({}));
    if let Some(sbx) = sandbox.as_object_mut() {
        let net = sbx
            .entry("network".to_string())
            .or_insert_with(|| serde_json::json!({}));
        if let Some(net_obj) = net.as_object_mut() {
            let arr = net_obj
                .entry("allowUnixSockets".to_string())
                .or_insert_with(|| serde_json::json!([]))
                .as_array_mut();
            if let Some(list) = arr {
                for sock in sockets {
                    if !list.iter().any(|v| v.as_str() == Some(*sock)) {
                        list.push(serde_json::Value::String((*sock).to_string()));
                        added.push((*sock).to_string());
                    }
                }
            }
        }
    }
    added
}

/// Copies a directory tree preserving symlinks and file permissions (`L7`).
fn copy_dir_preserving_symlinks(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&sp).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&sp).map_err(|e| e.to_string())?;
            let _ = fs::remove_file(&dp);
            symlink(&target, &dp).map_err(|e| format!("symlink {}: {e}", dp.display()))?;
        } else if meta.is_dir() {
            copy_dir_preserving_symlinks(&sp, &dp)?;
        } else {
            fs::copy(&sp, &dp).map_err(|e| format!("copy {}: {e}", sp.display()))?;
            let _ = fs::set_permissions(&dp, meta.permissions());
        }
    }
    Ok(())
}

/// Computes a deterministic SHA-256 digest over a directory tree (files + symlinks) (`L7`).
fn compute_dir_digest(root: &Path) -> Result<String, String> {
    let mut entries = Vec::new();
    collect_dir_entries(root, root, &mut entries)?;
    entries.sort();
    let mut buf = Vec::new();
    for (rel, kind, data) in entries {
        buf.extend_from_slice(rel.as_bytes());
        buf.push(b':');
        buf.extend_from_slice(kind.as_bytes());
        buf.push(b':');
        buf.extend_from_slice(&data);
        buf.push(b'\n');
    }
    Ok(sha256_hex(&buf))
}

fn collect_dir_entries(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, String, Vec<u8>)>,
) -> Result<(), String> {
    for entry in fs::read_dir(cur).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .into_owned();
        let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            let link = fs::read_link(&p).map_err(|e| e.to_string())?;
            out.push((
                rel,
                "symlink".to_string(),
                link.to_string_lossy().as_bytes().to_vec(),
            ));
        } else if meta.is_dir() {
            collect_dir_entries(root, &p, out)?;
        } else {
            let bytes = fs::read(&p).map_err(|e| e.to_string())?;
            out.push((rel, "file".to_string(), sha256_hex(&bytes).into_bytes()));
        }
    }
    Ok(())
}

fn remove_dir_if_empty_recursive(dir: &Path) {
    if !dir.is_dir() || dir.is_symlink() {
        return;
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() && !p.is_symlink() {
                remove_dir_if_empty_recursive(&p);
            }
        }
    }
    let _ = fs::remove_dir(dir);
}

fn open_state_store(state_dir: &Path) -> Option<Store> {
    let db = state_dir.join(DB_FILE_NAME);
    Store::open(&db).ok()
}

/// Records an `install` or `uninstall` external intent with strict fail-closed semantics (`H4`, `M6`, `M9`):
/// - Falls back to offline SQLite ONLY when `broker.sock` is absent OR `BrokerClient::call` fails
///   with [`ClientError::ConnectBeforeSend`].
/// - Never falls back on timeouts, `EndpointInvalid`, `Forbidden`, or `ConfirmationRequired`.
/// - Fails closed if SQLite cannot record the durable intent (never invents a synthetic ID).
fn begin_install_intent(
    action: &str,
    target_paths: &[String],
    summary: &str,
    runtime_dir: &Path,
    state_dir: &Path,
    confirmation_id: Option<&str>,
    skip_operator_check_for_tests: bool,
) -> Result<IntentGuard, String> {
    if !skip_operator_check_for_tests {
        let probe = OsOperatorProbe;
        let verdict = probe.check_current_process();
        if !verdict.is_operator_terminal {
            return Err(format!(
                "callyard {action} requires a verified outside operator terminal ({})",
                verdict.reason
            ));
        }
    }

    let sock = runtime_dir.join(BROKER_SOCK_NAME);
    if sock.exists() {
        let client = BrokerClient::new(sock);
        match client.call(
            true,
            CallerClaim::default(),
            RpcMethod::RecordExternalIntent {
                kind: action.to_string(),
                target_paths: target_paths.to_vec(),
                summary: summary.to_string(),
                confirmation_id: confirmation_id.map(ToString::to_string),
            },
        ) {
            Ok(RpcResult::ExternalIntentRecorded { intent_id }) => {
                return Ok(IntentGuard {
                    intent_id,
                    via_daemon: true,
                    runtime_dir: runtime_dir.to_path_buf(),
                    state_dir: state_dir.to_path_buf(),
                });
            }
            Ok(other) => {
                return Err(format!(
                    "callyard {action}: unexpected daemon response: {other:?}"
                ));
            }
            Err(ClientError::ConnectBeforeSend(_)) => {
                // Daemon genuinely offline -> proceed to direct SQLite durable intent below.
            }
            Err(err) => {
                // `H4`: Fail closed on ConfirmationRequired, Forbidden, EndpointInvalid, Timeout, etc.
                return Err(format!("{err}"));
            }
        }
    }

    let store = Store::open(&state_dir.join(DB_FILE_NAME)).map_err(|e| {
        format!(
            "callyard {action}: refused to proceed without durable intent store at {}: {e}",
            state_dir.display()
        )
    })?;
    let intent_id = store
        .record_external_intent(action, target_paths, summary, now_epoch_secs())
        .map_err(|e| format!("callyard {action}: record external intent failed: {e}"))?;
    Ok(IntentGuard {
        intent_id,
        via_daemon: false,
        runtime_dir: runtime_dir.to_path_buf(),
        state_dir: state_dir.to_path_buf(),
    })
}

/// Marks the durable `external_intent` `completed` or `interrupted` (`M9`).
fn finish_install_intent(guard: &IntentGuard, outcome: &str, details: &str, now: i64) {
    if guard.via_daemon {
        let sock = guard.runtime_dir.join(BROKER_SOCK_NAME);
        if sock.exists() {
            let client = BrokerClient::new(sock);
            if client
                .call(
                    true,
                    CallerClaim::default(),
                    RpcMethod::CompleteExternalIntent {
                        intent_id: guard.intent_id.clone(),
                        outcome: outcome.to_string(),
                        details: details.to_string(),
                    },
                )
                .is_ok()
            {
                return;
            }
        }
    }
    if let Ok(store) = Store::open(&guard.state_dir.join(DB_FILE_NAME)) {
        let _ = store.complete_external_intent(&guard.intent_id, outcome, details, now);
    }
}

fn load_full_manifest(path: &Path) -> Result<InstallManifest, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

fn save_full_manifest(path: &Path, manifest: &InstallManifest) -> Result<(), String> {
    let json = serde_json::to_string_pretty(manifest).map_err(|e| e.to_string())? + "\n";
    atomic_write_string(path, &json, Some(0o600))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_opts(tmp: &Path) -> FullInstallOptions {
        let fake_src = tmp.join("source-callyard-bin");
        fs::write(&fake_src, b"#!/bin/sh\necho callyard-test-bin\n").expect("write fake bin");
        fs::set_permissions(&fake_src, fs::Permissions::from_mode(0o755)).expect("chmod");
        FullInstallOptions {
            source_bin: fake_src,
            bin_dir: tmp.join("bin"),
            runtime_dir: tmp.join("run"),
            state_dir: tmp.join("state"),
            launch_agents_dir: tmp.join("LaunchAgents"),
            launchd_label: "dev.callyard.testinstall".to_string(),
            bootstrap_launchd: false,
            skip_launchd: false,
            notifier_app_src: None,
            notifier_app_dst: tmp.join("share/CallyardNotifier.app"),
            skip_notifier: true,
            companion_app_src: None,
            companion_app_dst: tmp.join("share/CallyardCompanion.app"),
            skip_companion: true,
            claude_dir: tmp.join("claude"),
            codex_home: tmp.join("codex"),
            devin_config_dir: tmp.join("devin-cfg"),
            devin_data_dir: tmp.join("devin-data"),
            agy_dir: tmp.join("agy"),
            pi_dir: tmp.join("pi"),
            omp_dir: tmp.join("omp"),
            opencode_dir: tmp.join("opencode"),
            workspace_dir: None,
            harnesses: vec![
                "claude".to_string(),
                "codex".to_string(),
                "devin".to_string(),
                "agy".to_string(),
                "pi".to_string(),
                "omp".to_string(),
                "opencode".to_string(),
            ],
            force: false,
            json: true,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn m6_install_creates_all_seven_harnesses_eight_claude_hooks_preserves_0600_and_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let opts = test_opts(tmp.path());

        // `H3`: Pre-create a dotfile-symlinked `0600` Claude `settings.json` with a user key.
        fs::create_dir_all(&opts.claude_dir).expect("mkdir claude");
        let real_settings = tmp.path().join("dotfiles-claude-settings.json");
        fs::write(&real_settings, r#"{"userSecret":"keep-0600"}"#).expect("write dotfiles");
        fs::set_permissions(&real_settings, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        let linked_settings = opts.claude_dir.join("settings.json");
        symlink(&real_settings, &linked_settings).expect("symlink settings");

        // Unknown harness must fail closed (`H6`).
        let mut bad_opts = opts.clone();
        bad_opts.harnesses = vec!["nonexistent-harness".to_string()];
        let mut bad_out = Vec::new();
        assert_eq!(
            run_full_install(&bad_opts, None, true, &mut bad_out),
            ExitCode::FAILURE
        );

        let mut out = Vec::new();
        let rc = run_full_install(&opts, None, true, &mut out);
        assert_eq!(
            rc,
            ExitCode::SUCCESS,
            "install output: {}",
            String::from_utf8_lossy(&out)
        );

        // `H1`: All 8 Claude hook events must be present in `settings.json`!
        let claude_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&real_settings).expect("read settings"))
                .expect("parse settings");
        let hooks = claude_json["hooks"].as_object().expect("hooks object");
        for ev in [
            "SessionStart",
            "SessionEnd",
            "PreToolUse",
            "PostToolUse",
            "PermissionRequest",
            "Stop",
            "UserPromptSubmit",
            "PostCompact",
        ] {
            assert!(
                hooks.contains_key(ev),
                "Claude settings.json missing required hook event `{ev}` (`H1`): {hooks:?}"
            );
        }
        assert_eq!(claude_json["userSecret"], "keep-0600");

        // `H3`: Symlink preserved AND underlying target kept `0600`!
        assert!(
            linked_settings.is_symlink(),
            "dotfile symlink must be preserved (`H3`)"
        );
        let mode = fs::metadata(&real_settings)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "0600 permission must be preserved (`H3`)");

        // `H6`: All 7 harnesses installed, including `agy`, `pi`, `omp`, `opencode`.
        let agy_hooks_txt = fs::read_to_string(opts.agy_dir.join("plugins/callyard/hooks.json"))
            .expect("read agy hooks.json");
        let expected_bin = opts.bin_dir.join("callyard").to_string_lossy().into_owned();
        assert!(
            agy_hooks_txt.contains(&expected_bin),
            "agy hooks.json must embed absolute installed callyard path ({expected_bin}): {agy_hooks_txt}"
        );
        let agy_sidecar_txt = fs::read_to_string(
            opts.agy_dir
                .join("plugins/callyard/sidecars/callyard-bridge/sidecar.json"),
        )
        .expect("read agy sidecar.json");
        assert!(
            agy_sidecar_txt.contains(&expected_bin),
            "agy sidecar.json must embed absolute installed callyard path ({expected_bin}): {agy_sidecar_txt}"
        );
        // Claude plugin MUST install into auto-loading `skills/callyard/hooks/register.js`
        // with the full `plugin.sock` path (NOT bare runtime dir, NOT `src/register.js`, NOT `commands/callyard.md`).
        let claude_reg = opts.claude_dir.join("skills/callyard/hooks/register.js");
        assert!(
            claude_reg.is_file(),
            "Claude plugin hooks/register.js must be installed in auto-loading skills/callyard"
        );
        let expected_plugin_sock = opts
            .runtime_dir
            .join(PLUGIN_SOCK_NAME)
            .to_string_lossy()
            .into_owned();
        let claude_reg_txt = fs::read_to_string(&claude_reg).expect("read register.js");
        assert!(
            claude_reg_txt.contains(&format!("const SOCK = \"{expected_plugin_sock}\";")),
            "Claude register.js must target plugin.sock ({expected_plugin_sock}): {claude_reg_txt}"
        );
        assert!(
            !opts.claude_dir.join("callyard-plugin").exists(),
            "legacy non-autoloaded callyard-plugin dir must not be created"
        );
        assert!(
            !opts.claude_dir.join("commands/callyard.md").exists(),
            "static commands/callyard.md stub must not shadow plugin $.command.register"
        );
        // Invariant C3 (`H2`): `broker.sock` IS allowlisted; `plugin.sock` MUST NOT be allowlisted!
        let allow_socks = claude_json["sandbox"]["network"]["allowUnixSockets"]
            .as_array()
            .expect("allowUnixSockets array");
        let expected_broker_sock = opts
            .runtime_dir
            .join(BROKER_SOCK_NAME)
            .to_string_lossy()
            .into_owned();
        assert!(
            allow_socks
                .iter()
                .any(|v| v.as_str() == Some(expected_broker_sock.as_str())),
            "broker.sock must be in Claude allowUnixSockets: {allow_socks:?}"
        );
        assert!(
            !allow_socks
                .iter()
                .any(|v| v.as_str() == Some(expected_plugin_sock.as_str())),
            "Invariant C3: plugin.sock must NEVER be in Claude allowUnixSockets: {allow_socks:?}"
        );

        assert!(opts.pi_dir.join("extensions/callyard/index.ts").is_file());
        assert!(
            opts.pi_dir
                .join("extensions/callyard/src/index.ts")
                .is_file()
        );
        assert!(opts.omp_dir.join("extensions/callyard/index.ts").is_file());
        assert!(
            opts.omp_dir
                .join("extensions/callyard/src/index.ts")
                .is_file()
        );
        assert!(opts.opencode_dir.join("plugins/callyard/index.ts").is_file());
        assert!(
            opts.opencode_dir
                .join("plugins/callyard/src/index.ts")
                .is_file()
        );
        // `M11`: Codex skill installed in user-level `<codex_home>/skills/callyard/SKILL.md`.
        assert!(opts.codex_home.join("skills/callyard/SKILL.md").is_file());

        // `H2`: User edits Codex SKILL.md -> reinstall without `--force` must preserve edit!
        let skill = opts.codex_home.join("skills/callyard/SKILL.md");
        let custom = "\n# USER_CUSTOM_EDIT_REINSTALL\n";
        fs::write(
            &skill,
            format!("{}{custom}", fs::read_to_string(&skill).expect("r")),
        )
        .expect("edit");
        let mut out2 = Vec::new();
        assert_eq!(
            run_full_install(&opts, None, true, &mut out2),
            ExitCode::SUCCESS
        );
        assert!(
            fs::read_to_string(&skill).expect("r2").contains(custom),
            "reinstall without --force must preserve user-edited file (`H2`)"
        );
        let sum2: InstallOutcomeSummary =
            serde_json::from_slice(&out2).expect("parse reinstall json");
        assert!(
            sum2.preserved_user_edited_files
                .iter()
                .any(|p| Path::new(p) == skill),
            "reinstall summary must report preserved edited file (`H2`)"
        );

        // `M9`: Durable intent recorded and marked `completed` in SQLite.
        let store = Store::open(&opts.state_dir.join(DB_FILE_NAME)).expect("store");
        let manifest =
            load_full_manifest(&opts.state_dir.join(MANIFEST_FILENAME)).expect("manifest");
        assert_eq!(
            store
                .get_external_intent_status(&manifest.intent_id)
                .expect("status")
                .as_deref(),
            Some("completed")
        );
    }

    #[test]
    fn m6_uninstall_preserves_edited_hooks_restores_backups_and_allows_force_cleanup() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut opts = test_opts(tmp.path());
        opts.harnesses = vec![
            "claude".to_string(),
            "codex".to_string(),
            "devin".to_string(),
        ];

        // `M7`: Pre-existing standalone file should be restored on uninstall, not deleted.
        let pre_cmd = opts
            .claude_dir
            .join("skills/callyard/.claude-plugin/plugin.json");
        fs::create_dir_all(pre_cmd.parent().expect("p")).expect("mkdir");
        fs::write(&pre_cmd, "{\"name\":\"pre-existing-user-plugin\"}\n").expect("write pre");

        // `L6`: Pre-existing Devin config with custom `process_model`.
        fs::create_dir_all(&opts.devin_config_dir).expect("mkdir devin");
        fs::write(
            opts.devin_config_dir.join("config.json"),
            r#"{"process_model":"single","theme":"dark"}"#,
        )
        .expect("write devin cfg");

        let mut out_in = Vec::new();
        assert_eq!(
            run_full_install(&opts, None, true, &mut out_in),
            ExitCode::SUCCESS
        );

        // User edits Codex SKILL.md and Devin `process_model` post-install (`L6`).
        let skill = opts.codex_home.join("skills/callyard/SKILL.md");
        let custom_note = "\n# USER_CUSTOM_CODEX_EDIT\n";
        fs::write(
            &skill,
            format!("{}{custom_note}", fs::read_to_string(&skill).expect("read")),
        )
        .expect("edit");
        fs::write(
            opts.devin_config_dir.join("config.json"),
            r#"{"process_model":"custom-user-mode","theme":"dark"}"#,
        )
        .expect("edit devin");

        // First uninstall without `--force`: preserves edited SKILL.md, restores pre-existing
        // `callyard.md` (`M7`), preserves user's `custom-user-mode` (`L6`), keeps slim manifest (`M8`),
        // and does NOT misclassify clean shared configs as user-edited (`L5`).
        let mut uninstall_out = Vec::new();
        assert_eq!(
            run_full_uninstall(&opts, None, true, &mut uninstall_out),
            ExitCode::SUCCESS
        );
        let un_sum: InstallOutcomeSummary =
            serde_json::from_slice(&uninstall_out).expect("parse uninstall json");
        assert!(un_sum.ok);
        assert_eq!(
            un_sum.preserved_user_edited_files,
            vec![skill.to_string_lossy().into_owned()],
            "only the genuinely user-edited SKILL.md should be reported (`L5`)"
        );
        assert!(fs::read_to_string(&skill).expect("r").contains(custom_note));
        assert_eq!(
            fs::read_to_string(&pre_cmd).expect("restored"),
            "{\"name\":\"pre-existing-user-plugin\"}\n",
            "pre-existing standalone file must be restored from backup (`M7`)"
        );
        let devin_after: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(opts.devin_config_dir.join("config.json")).expect("devin"),
        )
        .expect("json");
        assert_eq!(
            devin_after["process_model"], "custom-user-mode",
            "post-install user edit to process_model must not be clobbered (`L6`)"
        );
        // `M8`: Slim manifest survives so follow-up `--force` uninstall can clean up preserved file!
        assert!(opts.state_dir.join(MANIFEST_FILENAME).is_file());
        opts.force = true;
        let mut out_force = Vec::new();
        assert_eq!(
            run_full_uninstall(&opts, None, true, &mut out_force),
            ExitCode::SUCCESS
        );
        assert!(
            !skill.exists(),
            "--force uninstall must clean remaining preserved file (`M8`)"
        );
        assert!(!opts.state_dir.join(MANIFEST_FILENAME).exists());
        assert!(
            opts.state_dir.join(DB_FILE_NAME).is_file(),
            "user DB survives uninstall"
        );
    }

    #[test]
    fn m6_install_fails_closed_on_bad_runtime_dir_instead_of_skipping_confirmation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let opts = test_opts(tmp.path());
        fs::create_dir_all(&opts.runtime_dir).expect("mkdir rt");
        // `H4`: Permissive 0755 runtime dir + dummy broker.sock -> `EndpointInvalid` MUST fail closed!
        fs::set_permissions(&opts.runtime_dir, fs::Permissions::from_mode(0o755)).expect("chmod");
        fs::write(opts.runtime_dir.join(BROKER_SOCK_NAME), "dummy").expect("dummy sock");

        let mut out = Vec::new();
        assert_eq!(
            run_full_install(&opts, None, true, &mut out),
            ExitCode::FAILURE,
            "install must fail closed on non-connect RPC error (`H4`), output: {}",
            String::from_utf8_lossy(&out)
        );
    }

    #[test]
    fn agy_reinstall_migrates_legacy_plugin_dir_and_preserves_user_edits() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let legacy_agy_dir = tmp.path().join(".gemini/antigravity-cli");
        let new_agy_dir = tmp.path().join(".gemini/config");
        fs::create_dir_all(&legacy_agy_dir).expect("mkdir legacy");
        fs::create_dir_all(&new_agy_dir).expect("mkdir new");

        let mut opts = test_opts(tmp.path());
        opts.harnesses = vec!["agy".to_string()];
        opts.agy_dir = legacy_agy_dir.clone();

        let mut out1 = Vec::new();
        assert_eq!(
            run_full_install(&opts, None, true, &mut out1),
            ExitCode::SUCCESS,
            "legacy install: {}",
            String::from_utf8_lossy(&out1)
        );
        let legacy_hooks = legacy_agy_dir.join("plugins/callyard/hooks.json");
        let legacy_skill = legacy_agy_dir.join("plugins/callyard/skills/callyard/SKILL.md");
        assert!(legacy_hooks.is_file());
        assert!(legacy_skill.is_file());

        // Edit one legacy file to ensure migration preserves user edits while removing unmodified files.
        fs::write(&legacy_skill, "# user custom skill\n").expect("edit legacy skill");

        // Re-install targeting the canonical `~/.gemini/config` directory.
        opts.agy_dir = new_agy_dir.clone();
        let mut out2 = Vec::new();
        assert_eq!(
            run_full_install(&opts, None, true, &mut out2),
            ExitCode::SUCCESS,
            "migrated install: {}",
            String::from_utf8_lossy(&out2)
        );
        assert!(new_agy_dir.join("plugins/callyard/hooks.json").is_file());
        assert!(new_agy_dir.join("plugins/callyard/plugin.json").is_file());
        assert!(
            !legacy_hooks.exists(),
            "unmodified legacy hooks.json must be removed on migration"
        );
        assert!(
            legacy_skill.is_file(),
            "user-edited legacy skill must be preserved without --force"
        );

        // With `--force`, the edited legacy file is backed up and removed, and empty legacy dir is cleaned up cleanly.
        opts.force = true;
        let mut out3 = Vec::new();
        assert_eq!(
            run_full_install(&opts, None, true, &mut out3),
            ExitCode::SUCCESS,
            "force migrated install: {}",
            String::from_utf8_lossy(&out3)
        );
        assert!(!legacy_skill.exists());
        assert!(!legacy_agy_dir.join("plugins/callyard").exists());
        let has_legacy_backup = fs::read_dir(opts.state_dir.join("backups"))
            .expect("read backups dir")
            .filter_map(Result::ok)
            .filter(|d| d.path().is_dir())
            .flat_map(|d| fs::read_dir(d.path()).ok().into_iter().flatten())
            .filter_map(Result::ok)
            .any(|e| {
                e.file_name().to_string_lossy().contains("agy-legacy")
                    && fs::read_to_string(e.path()).is_ok_and(|s| s.contains("# user custom skill"))
            });
        assert!(
            has_legacy_backup,
            "--force legacy migration must back up user-edited legacy file (`Astra H2`)"
        );
    }

    #[test]
    fn agy_migration_refuses_symlink_alias_and_restores_preexisting_legacy_file() {
        // 1. Symlink alias: `~/.gemini/antigravity-cli` -> `~/.gemini/config` must NEVER delete active files (`Astra H1`).
        let tmp = tempfile::tempdir().expect("tempdir");
        let gemini = tmp.path().join(".gemini");
        let new_agy_dir = gemini.join("config");
        fs::create_dir_all(&new_agy_dir).expect("mkdir config");
        let legacy_agy_dir = gemini.join("antigravity-cli");
        symlink(&new_agy_dir, &legacy_agy_dir).expect("symlink alias");

        let mut opts = test_opts(tmp.path());
        opts.harnesses = vec!["agy".to_string()];
        opts.agy_dir = legacy_agy_dir.clone();
        let mut out1 = Vec::new();
        assert_eq!(
            run_full_install(&opts, None, true, &mut out1),
            ExitCode::SUCCESS
        );
        assert!(new_agy_dir.join("plugins/callyard/hooks.json").is_file());

        opts.agy_dir = new_agy_dir.clone();
        let mut out2 = Vec::new();
        assert_eq!(
            run_full_install(&opts, None, true, &mut out2),
            ExitCode::SUCCESS
        );
        assert!(
            new_agy_dir.join("plugins/callyard/hooks.json").is_file(),
            "symlinked legacy dir must NEVER delete active canonical hooks.json (`Astra H1`)"
        );

        // 2. Pre-existing legacy file (`existed_before=true`) is restored from backup instead of deleted (`Astra H2`).
        let tmp2 = tempfile::tempdir().expect("tempdir 2");
        let leg2 = tmp2.path().join(".gemini/antigravity-cli");
        let new2 = tmp2.path().join(".gemini/config");
        fs::create_dir_all(leg2.join("plugins/callyard/skills/callyard")).expect("mkdir leg2");
        fs::create_dir_all(&new2).expect("mkdir new2");
        let preexisting_skill = leg2.join("plugins/callyard/skills/callyard/SKILL.md");
        fs::write(&preexisting_skill, "# original user agy skill\n").expect("write preexisting");

        let mut opts2 = test_opts(tmp2.path());
        opts2.harnesses = vec!["agy".to_string()];
        opts2.agy_dir = leg2.clone();
        let mut out_a = Vec::new();
        assert_eq!(
            run_full_install(&opts2, None, true, &mut out_a),
            ExitCode::SUCCESS
        );

        opts2.agy_dir = new2.clone();
        let mut out_b = Vec::new();
        assert_eq!(
            run_full_install(&opts2, None, true, &mut out_b),
            ExitCode::SUCCESS
        );
        assert_eq!(
            fs::read_to_string(&preexisting_skill).expect("restored preexisting"),
            "# original user agy skill\n",
            "pre-existing legacy file must be restored from backup on migration (`Astra H2`)"
        );
    }

    #[test]
    fn claude_reinstall_migrates_legacy_plugin_dir_and_commands_stub_safely() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut opts = test_opts(tmp.path());
        opts.harnesses = vec!["claude".to_string()];

        // Seed an older manifest with legacy `callyard-plugin` + `commands/callyard.md` entries.
        let legacy_reg = opts.claude_dir.join("callyard-plugin/src/register.js");
        let legacy_cmd = opts.claude_dir.join("commands/callyard.md");
        fs::create_dir_all(legacy_reg.parent().expect("p")).expect("mkdir reg");
        fs::create_dir_all(legacy_cmd.parent().expect("p")).expect("mkdir cmd");
        let reg_body = "const SOCK = \"/tmp/callyard-501\";\n";
        let cmd_body = "Handled locally by the Callyard in-session plugin.\n";
        fs::write(&legacy_reg, reg_body).expect("write legacy reg");
        fs::write(&legacy_cmd, cmd_body).expect("write legacy cmd");
        fs::create_dir_all(&opts.state_dir).expect("mkdir state");

        let mut legacy_manifest = InstallManifest {
            schema_version: 1,
            callyard_version: "0.1.0".to_string(),
            installed_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            intent_id: "legacy-intent".to_string(),
            ..InstallManifest::default()
        };
        legacy_manifest.harnesses.insert(
            "claude".to_string(),
            HarnessManifestEntry {
                installed_at: 1_700_000_000,
                added_unix_sockets: Vec::new(),
                devin_had_process_model: false,
                devin_prior_process_model: None,
                managed_dirs: vec![
                    opts.claude_dir
                        .join("callyard-plugin")
                        .to_string_lossy()
                        .into_owned(),
                    opts.claude_dir
                        .join("commands")
                        .to_string_lossy()
                        .into_owned(),
                ],
                files: vec![
                    HashedFileEntry {
                        path: legacy_reg.to_string_lossy().into_owned(),
                        existed_before: false,
                        shared_json_config: false,
                        installed_sha256: sha256_hex(reg_body.as_bytes()),
                        backup_file: None,
                    },
                    HashedFileEntry {
                        path: legacy_cmd.to_string_lossy().into_owned(),
                        existed_before: false,
                        shared_json_config: false,
                        installed_sha256: sha256_hex(cmd_body.as_bytes()),
                        backup_file: None,
                    },
                ],
            },
        );
        save_full_manifest(&opts.state_dir.join(MANIFEST_FILENAME), &legacy_manifest)
            .expect("save legacy manifest");

        let mut out = Vec::new();
        assert_eq!(
            run_full_install(&opts, None, true, &mut out),
            ExitCode::SUCCESS,
            "migrated claude install: {}",
            String::from_utf8_lossy(&out)
        );
        assert!(
            opts.claude_dir
                .join("skills/callyard/hooks/register.js")
                .is_file()
        );
        assert!(
            !legacy_reg.exists(),
            "legacy callyard-plugin/src/register.js must be removed on upgrade"
        );
        assert!(
            !legacy_cmd.exists(),
            "legacy commands/callyard.md stub must be removed on upgrade"
        );
        assert!(
            !opts.claude_dir.join("callyard-plugin").exists(),
            "empty legacy callyard-plugin dir must be pruned"
        );
    }
}
