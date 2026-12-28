//! Reversible dev installer (`callyard dev-install claude codex` / `dev-uninstall`) with
//! durable `external_intents`, incremental per-harness manifests, non-destructive hook merging,
//! surgical uninstall preserving post-install user edits, ordered diffs printed BEFORE writes,
//! cold first-install support, and Codex one-time `/hooks` trust guidance (`M2a-06`, `C3`, `H8`, `H9`, `M16`, `L3`).

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use uuid::Uuid;

use callyard_daemon::{
    BROKER_SOCK_NAME, DB_FILE_NAME, OperatorProbe, OsOperatorProbe, PLUGIN_SOCK_NAME,
    default_runtime_dir, default_state_dir, now_epoch_secs,
};
use callyard_harnesses::claude::{
    CLAUDE_COMMAND_MD, CLAUDE_PLUGIN_HOOKS_JSON, CLAUDE_PLUGIN_MANIFEST,
    claude_settings_hooks_json, render_claude_register_js,
};
use callyard_harnesses::codex::{CODEX_SKILL_MD, codex_hooks_json};
use callyard_harnesses::devin::{DEVIN_PLUGIN_MANIFEST_JSON, DEVIN_SKILL_MD, devin_hooks_json};
use callyard_protocol::{CallerClaim, RpcMethod, RpcResult};
use callyard_store::Store;
use serde::{Deserialize, Serialize};

use crate::client::{BrokerClient, ClientError};

/// Target directories for `dev-install` / `dev-uninstall` (all overridable for disposable profiles).
#[derive(Debug, Clone)]
pub struct InstallPaths {
    pub callyard_bin: PathBuf,
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub claude_dir: PathBuf,
    pub codex_home: PathBuf,
    pub devin_config_dir: PathBuf,
    pub devin_data_dir: PathBuf,
    pub workspace_dir: PathBuf,
}

impl InstallPaths {
    /// Resolves install target paths from explicit flags or environment variables
    /// (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `CALLYARD_RUNTIME_DIR`, `CALLYARD_STATE_DIR`).
    pub fn resolve(
        claude_dir: Option<PathBuf>,
        codex_home: Option<PathBuf>,
        workspace_dir: Option<PathBuf>,
    ) -> Self {
        let home = PathBuf::from(env::var("HOME").unwrap_or_else(|_| "/tmp".to_string()));
        let callyard_bin = env::current_exe().unwrap_or_else(|_| PathBuf::from("callyard"));
        let runtime_dir = default_runtime_dir();
        let state_dir = default_state_dir();
        let claude_dir = claude_dir.unwrap_or_else(|| {
            env::var("CLAUDE_CONFIG_DIR").map_or_else(|_| home.join(".claude"), PathBuf::from)
        });
        let codex_home = codex_home.unwrap_or_else(|| {
            env::var("CODEX_HOME").map_or_else(|_| home.join(".codex"), PathBuf::from)
        });
        let devin_config_dir = env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| home.join(".config"), PathBuf::from)
            .join("devin");
        let devin_data_dir = env::var("XDG_DATA_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| home.join(".local/share"), PathBuf::from)
            .join("devin");
        let workspace_dir = workspace_dir
            .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        Self {
            callyard_bin,
            runtime_dir,
            state_dir,
            claude_dir,
            codex_home,
            devin_config_dir,
            devin_data_dir,
            workspace_dir,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BackupManifest {
    updated_at: i64,
    #[serde(default)]
    harnesses: BTreeMap<String, HarnessInstallRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HarnessInstallRecord {
    installed_at: i64,
    intent_id: String,
    #[serde(default)]
    added_unix_sockets: Vec<String>,
    /// Prior `process_model` value in Devin `config.json` before `dev-install devin` (`M5.5 M3`).
    #[serde(default)]
    devin_prior_process_model: Option<serde_json::Value>,
    #[serde(default)]
    devin_had_process_model: bool,
    #[serde(default)]
    entries: Vec<BackupEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupEntry {
    target_path: String,
    existed_before: bool,
    backup_file: Option<String>,
    /// True for shared user JSON configs (`settings.json`, `hooks.json`) that must be surgically
    /// merged on install and surgically stripped on uninstall so user hooks & later edits survive (`H8`, `H9`).
    #[serde(default)]
    shared_json_config: bool,
}

/// Runs `callyard dev-install [claude] [codex]` with durable intent tracking, non-destructive
/// JSON merging, incremental manifest persistence, and ordered pre-write diffs.
#[allow(clippy::too_many_lines)]
pub fn run_dev_install(
    harnesses: &[String],
    paths: &InstallPaths,
    confirmation_id: Option<&str>,
    skip_operator_check_for_tests: bool,
    out: &mut impl Write,
) -> ExitCode {
    let selected = normalize_harnesses(harnesses);
    if selected.is_empty() {
        let _ = writeln!(
            out,
            "callyard dev-install: specify one or more of `claude`, `codex`, `devin`"
        );
        return ExitCode::from(2);
    }

    let targets = planned_target_paths(&selected, paths);
    let summary = format!("dev-install {}", selected.join(" "));

    let intent_handle = match begin_external_intent(
        "dev-install",
        &targets,
        &summary,
        paths,
        confirmation_id,
        skip_operator_check_for_tests,
    ) {
        Ok(h) => h,
        Err(msg) => {
            let _ = writeln!(out, "{msg}");
            return ExitCode::FAILURE;
        }
    };

    let now = now_epoch_secs();
    let backup_dir = paths
        .state_dir
        .join("backups")
        .join(format!("dev-install-{now}"));
    // Medium 11: if a manifest already exists on disk but is corrupt, FAIL CLOSED instead of
    // silently overwriting it! Only default to empty when no manifest file exists yet.
    let manifest_path = paths.state_dir.join("dev-install-manifest.json");
    let mut manifest = if manifest_path.exists() {
        match load_manifest(paths) {
            Ok(m) => m,
            Err(err) => {
                let msg = format!(
                    "callyard dev-install refused to overwrite corrupt manifest at {}: {err}",
                    manifest_path.display()
                );
                let _ = finish_external_intent(&intent_handle, "interrupted", &msg, paths);
                let _ = writeln!(out, "{msg}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        BackupManifest::default()
    };
    manifest.updated_at = now;
    let mut outcome_err: Option<String> = None;

    for h in &selected {
        let res = match h.as_str() {
            "claude" => install_claude(
                paths,
                &backup_dir,
                &intent_handle.intent_id,
                now,
                &mut manifest,
                out,
            ),
            "codex" => install_codex(
                paths,
                &backup_dir,
                &intent_handle.intent_id,
                now,
                &mut manifest,
                out,
            ),
            "devin" => install_devin(
                paths,
                &backup_dir,
                &intent_handle.intent_id,
                now,
                &mut manifest,
                out,
            ),
            _ => Ok(()),
        };
        if let Err(err) = res {
            outcome_err = Some(err);
            break;
        }
    }

    if let Some(err) = outcome_err {
        let _ = save_manifest(paths, &manifest);
        let _ = finish_external_intent(&intent_handle, "interrupted", &err, paths);
        let _ = writeln!(out, "callyard dev-install interrupted: {err}");
        return ExitCode::FAILURE;
    }

    if let Err(err) = save_manifest(paths, &manifest) {
        let _ = finish_external_intent(&intent_handle, "interrupted", &err, paths);
        let _ = writeln!(out, "callyard dev-install failed to save manifest: {err}");
        return ExitCode::FAILURE;
    }

    let _ = finish_external_intent(&intent_handle, "completed", "installed cleanly", paths);
    let _ = writeln!(
        out,
        "callyard dev-install completed (intent: {}).",
        intent_handle.intent_id
    );
    if selected.iter().any(|h| h == "claude") {
        let _ = writeln!(
            out,
            "  Claude plugin dir: {}",
            paths.claude_dir.join("callyard-plugin").display()
        );
    }
    if selected.iter().any(|h| h == "codex") {
        let _ = writeln!(
            out,
            "  Codex note: on first launch, run `/hooks` in Codex (one-time trust) to approve Callyard's PreToolUse/SessionStart/PostCompact hooks."
        );
    }
    if selected.iter().any(|h| h == "devin") {
        let _ = writeln!(
            out,
            "  Devin plugin dir: {}",
            paths.devin_data_dir.join("cli/plugins/callyard").display()
        );
        let _ = writeln!(
            out,
            "  Devin config: {} (process_model=\"daemon\" enabled for live idle ACP push)",
            paths.devin_config_dir.join("config.json").display()
        );
    }
    ExitCode::SUCCESS
}

/// Runs `callyard dev-uninstall [claude] [codex]` surgically removing ONLY Callyard entries
/// for the requested harness(es) while preserving pre-existing user hooks and post-install edits (`H8`, `H9`).
#[allow(clippy::too_many_lines)]
pub fn run_dev_uninstall(
    harnesses: &[String],
    paths: &InstallPaths,
    confirmation_id: Option<&str>,
    skip_operator_check_for_tests: bool,
    out: &mut impl Write,
) -> ExitCode {
    let manifest_path = paths.state_dir.join("dev-install-manifest.json");
    let mut manifest = match load_manifest(paths) {
        Ok(m) => m,
        Err(err) => {
            let _ = writeln!(
                out,
                "callyard dev-uninstall: no valid install manifest found at {} ({err})",
                manifest_path.display()
            );
            return ExitCode::FAILURE;
        }
    };

    let selected: Vec<String> = if harnesses.is_empty() {
        manifest.harnesses.keys().cloned().collect()
    } else {
        normalize_harnesses(harnesses)
            .into_iter()
            .filter(|h| manifest.harnesses.contains_key(h))
            .collect()
    };

    if selected.is_empty() {
        let _ = writeln!(
            out,
            "callyard dev-uninstall: none of the requested harness(es) are tracked in {}",
            manifest_path.display()
        );
        return ExitCode::FAILURE;
    }

    let targets: Vec<String> = selected
        .iter()
        .filter_map(|h| manifest.harnesses.get(h))
        .flat_map(|rec| rec.entries.iter().map(|e| e.target_path.clone()))
        .collect();
    let summary = format!("dev-uninstall {}", selected.join(" "));
    let intent_handle = match begin_external_intent(
        "dev-uninstall",
        &targets,
        &summary,
        paths,
        confirmation_id,
        skip_operator_check_for_tests,
    ) {
        Ok(h) => h,
        Err(msg) => {
            let _ = writeln!(out, "{msg}");
            return ExitCode::FAILURE;
        }
    };

    let mut errors = Vec::new();
    for harness in &selected {
        let Some(rec) = manifest.harnesses.get(harness).cloned() else {
            continue;
        };
        let mut harness_errors = Vec::new();
        for entry in rec.entries.iter().rev() {
            let target = Path::new(&entry.target_path);
            if entry.shared_json_config {
                let res = match harness.as_str() {
                    "claude" => uninstall_claude_settings_surgically(
                        target,
                        &rec.added_unix_sockets,
                        entry.existed_before,
                        out,
                    ),
                    "codex" => uninstall_codex_hooks_surgically(target, entry.existed_before, out),
                    "devin" => uninstall_devin_config_surgically(
                        target,
                        rec.devin_had_process_model,
                        rec.devin_prior_process_model.as_ref(),
                        entry.existed_before,
                        out,
                    ),
                    _ => Ok(()),
                };
                if let Err(err) = res {
                    harness_errors.push(err);
                }
            } else if !entry.existed_before {
                if target.exists() {
                    if let Err(err) = fs::remove_file(target) {
                        harness_errors.push(format!("remove {}: {err}", target.display()));
                    } else {
                        let _ = writeln!(out, "removed {}", target.display());
                    }
                }
            } else if let Some(ref bpath) = entry.backup_file {
                match fs::read(bpath) {
                    Ok(bytes) => {
                        if let Err(err) = fs::write(target, bytes) {
                            harness_errors.push(format!("restore {}: {err}", target.display()));
                        } else {
                            let _ = writeln!(out, "restored {}", target.display());
                        }
                    }
                    Err(err) => harness_errors.push(format!("read backup {bpath}: {err}")),
                }
            }
        }

        if harness_errors.is_empty() {
            if harness == "claude" {
                let _ = fs::remove_dir_all(paths.claude_dir.join("callyard-plugin"));
            } else if harness == "codex" {
                let _ = fs::remove_dir_all(paths.workspace_dir.join(".agents/skills/callyard"));
            } else if harness == "devin" {
                let _ = fs::remove_dir_all(paths.devin_data_dir.join("cli/plugins/callyard"));
            }
            manifest.harnesses.remove(harness);
        } else {
            errors.extend(harness_errors);
        }
    }

    // Preserve manifest on partial error OR when other harnesses remain installed (`H9`).
    if manifest.harnesses.is_empty() && errors.is_empty() {
        let _ = fs::remove_file(&manifest_path);
    } else {
        manifest.updated_at = now_epoch_secs();
        let _ = save_manifest(paths, &manifest);
    }

    if !errors.is_empty() {
        let detail = errors.join("; ");
        let _ = finish_external_intent(&intent_handle, "interrupted", &detail, paths);
        let _ = writeln!(out, "callyard dev-uninstall had errors: {detail}");
        return ExitCode::FAILURE;
    }

    let _ = finish_external_intent(&intent_handle, "completed", "uninstalled cleanly", paths);
    let _ = writeln!(
        out,
        "callyard dev-uninstall completed cleanly (intent: {}).",
        intent_handle.intent_id
    );
    ExitCode::SUCCESS
}

struct IntentHandle {
    intent_id: String,
    via_daemon: bool,
}

fn begin_external_intent(
    kind: &str,
    target_paths: &[String],
    summary: &str,
    paths: &InstallPaths,
    confirmation_id: Option<&str>,
    skip_operator_check_for_tests: bool,
) -> Result<IntentHandle, String> {
    let broker_sock = paths.runtime_dir.join(BROKER_SOCK_NAME);
    if broker_sock.exists() {
        let client = BrokerClient::new(broker_sock);
        match client.call(
            false,
            CallerClaim::default(),
            RpcMethod::RecordExternalIntent {
                kind: kind.to_string(),
                target_paths: target_paths.to_vec(),
                summary: summary.to_string(),
                confirmation_id: confirmation_id.map(ToString::to_string),
            },
        ) {
            Ok(RpcResult::ExternalIntentRecorded { intent_id }) => {
                return Ok(IntentHandle {
                    intent_id,
                    via_daemon: true,
                });
            }
            Ok(_) => {
                return Err(format!(
                    "callyard {kind}: unexpected response from daemon RecordExternalIntent"
                ));
            }
            // ONLY fall back to cold local SQLite on `ConnectBeforeSend` (`NotFound`/`ConnectionRefused`
            // before any request bytes were sent, `M16`). Endpoint hygiene errors, post-send uncertain
            // errors, and daemon rejections ALWAYS fail closed!
            Err(ClientError::ConnectBeforeSend(_)) => {}
            Err(err) => {
                return Err(err.to_string());
            }
        }
    }

    // Cold first-install path (works when no daemon is running yet per `M2a-06`!):
    // still enforce positive operator-terminal check in production, and record durable
    // `external_intents` directly in SQLite BEFORE touching external files (`ADR-0004`).
    if !skip_operator_check_for_tests {
        let verdict = OsOperatorProbe.check_current_process();
        if !verdict.is_operator_terminal {
            return Err(format!(
                "callyard {kind}: requires a verified operator terminal ({})",
                verdict.reason
            ));
        }
    }

    let db_path = paths.state_dir.join(DB_FILE_NAME);
    let store = Store::open(&db_path).map_err(|e| format!("open state DB failed: {e}"))?;
    let intent_id = store
        .record_external_intent(kind, target_paths, summary, now_epoch_secs())
        .map_err(|e| format!("record external intent failed: {e}"))?;
    Ok(IntentHandle {
        intent_id,
        via_daemon: false,
    })
}

fn finish_external_intent(
    handle: &IntentHandle,
    outcome: &str,
    details: &str,
    paths: &InstallPaths,
) -> Result<(), String> {
    if handle.via_daemon {
        let client = BrokerClient::new(paths.runtime_dir.join(BROKER_SOCK_NAME));
        let _ = client
            .call(
                false,
                CallerClaim::default(),
                RpcMethod::CompleteExternalIntent {
                    intent_id: handle.intent_id.clone(),
                    outcome: outcome.to_string(),
                    details: details.to_string(),
                },
            )
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    let db_path = paths.state_dir.join(DB_FILE_NAME);
    let store = Store::open(&db_path).map_err(|e| e.to_string())?;
    store
        .complete_external_intent(&handle.intent_id, outcome, details, now_epoch_secs())
        .map_err(|e| e.to_string())
}

#[allow(clippy::too_many_lines)]
fn install_claude(
    paths: &InstallPaths,
    backup_dir: &Path,
    intent_id: &str,
    now: i64,
    manifest: &mut BackupManifest,
    out: &mut impl Write,
) -> Result<(), String> {
    let plugin_dir = paths.claude_dir.join("callyard-plugin");
    let broker_sock = paths.runtime_dir.join(BROKER_SOCK_NAME);
    let plugin_sock = paths.runtime_dir.join(PLUGIN_SOCK_NAME);

    let broker_sock_str = broker_sock.to_string_lossy().into_owned();
    let rec = manifest
        .harnesses
        .entry("claude".to_string())
        .or_insert_with(|| HarnessInstallRecord {
            installed_at: now,
            intent_id: intent_id.to_string(),
            added_unix_sockets: Vec::new(),
            devin_prior_process_model: None,
            devin_had_process_model: false,
            entries: Vec::new(),
        });
    rec.installed_at = now;
    rec.intent_id = intent_id.to_string();

    write_file_with_incremental_manifest(
        paths,
        manifest,
        "claude",
        &plugin_dir.join(".claude-plugin/plugin.json"),
        CLAUDE_PLUGIN_MANIFEST,
        backup_dir,
        false,
        out,
    )?;
    write_file_with_incremental_manifest(
        paths,
        manifest,
        "claude",
        &plugin_dir.join("hooks/hooks.json"),
        CLAUDE_PLUGIN_HOOKS_JSON,
        backup_dir,
        false,
        out,
    )?;
    write_file_with_incremental_manifest(
        paths,
        manifest,
        "claude",
        &plugin_dir.join("hooks/register.js"),
        &render_claude_register_js(&plugin_sock.to_string_lossy()),
        backup_dir,
        false,
        out,
    )?;
    write_file_with_incremental_manifest(
        paths,
        manifest,
        "claude",
        &plugin_dir.join("commands/callyard.md"),
        CLAUDE_COMMAND_MD,
        backup_dir,
        false,
        out,
    )?;

    // Non-destructively merge Callyard hooks into `settings.json` (`H8`) and allowlist ONLY
    // `broker.sock` (NEVER `plugin.sock` or `hook.sock`, `C3`) in `sandbox.network.allowUnixSockets`.
    let settings_path = paths.claude_dir.join("settings.json");
    let mut settings: serde_json::Value = if settings_path.exists() {
        let raw = fs::read_to_string(&settings_path).map_err(|e| e.to_string())?;
        serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", settings_path.display()))?
    } else {
        serde_json::json!({})
    };
    let obj = settings
        .as_object_mut()
        .ok_or_else(|| format!("{} must be a JSON object", settings_path.display()))?;

    let hooks_obj = obj
        .entry("hooks".to_string())
        .or_insert_with(|| serde_json::json!({}));
    merge_hook_events_nondestructively(
        hooks_obj,
        &claude_settings_hooks_json(&paths.callyard_bin.to_string_lossy()),
        "claude",
    )?;

    let mut added_broker_socket = false;
    let sandbox = obj
        .entry("sandbox".to_string())
        .or_insert_with(|| serde_json::json!({}));
    if let Some(sb_obj) = sandbox.as_object_mut() {
        let net = sb_obj
            .entry("network".to_string())
            .or_insert_with(|| serde_json::json!({}));
        if let Some(net_obj) = net.as_object_mut() {
            let allow = net_obj
                .entry("allowUnixSockets".to_string())
                .or_insert_with(|| serde_json::json!([]));
            if let Some(arr) = allow.as_array_mut() {
                // Remove any legacy `plugin.sock` / `hook.sock` entry and allowlist ONLY `broker.sock` (`C3`).
                let plugin_sock_str = plugin_sock.to_string_lossy().into_owned();
                arr.retain(|v| v.as_str() != Some(plugin_sock_str.as_str()));
                let broker_val = serde_json::Value::String(broker_sock_str.clone());
                if !arr.contains(&broker_val) {
                    arr.push(broker_val);
                    added_broker_socket = true;
                }
            }
        }
    }

    // Record `broker.sock` in `added_unix_sockets` ONLY if Callyard actually inserted it
    // (preserving any pre-existing user-configured entry across `dev-uninstall`)!
    if added_broker_socket
        && let Some(rec) = manifest.harnesses.get_mut("claude")
        && !rec.added_unix_sockets.contains(&broker_sock_str)
    {
        rec.added_unix_sockets.push(broker_sock_str);
        save_manifest(paths, manifest)?;
    }

    let rendered = serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())? + "\n";
    write_file_with_incremental_manifest(
        paths,
        manifest,
        "claude",
        &settings_path,
        &rendered,
        backup_dir,
        true,
        out,
    )?;
    Ok(())
}

fn install_codex(
    paths: &InstallPaths,
    backup_dir: &Path,
    intent_id: &str,
    now: i64,
    manifest: &mut BackupManifest,
    out: &mut impl Write,
) -> Result<(), String> {
    let rec = manifest
        .harnesses
        .entry("codex".to_string())
        .or_insert_with(|| HarnessInstallRecord {
            installed_at: now,
            intent_id: intent_id.to_string(),
            added_unix_sockets: Vec::new(),
            devin_prior_process_model: None,
            devin_had_process_model: false,
            entries: Vec::new(),
        });
    rec.installed_at = now;
    rec.intent_id = intent_id.to_string();

    // Non-destructively merge Callyard hooks into Codex's `hooks.json` (`H8`).
    let hooks_path = paths.codex_home.join("hooks.json");
    let mut existing: serde_json::Value = if hooks_path.exists() {
        let raw = fs::read_to_string(&hooks_path).map_err(|e| e.to_string())?;
        serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", hooks_path.display()))?
    } else {
        serde_json::json!({})
    };
    let root_obj = existing
        .as_object_mut()
        .ok_or_else(|| format!("{} must be a JSON object", hooks_path.display()))?;
    let hooks_obj = root_obj
        .entry("hooks".to_string())
        .or_insert_with(|| serde_json::json!({}));
    let callyard_codex = codex_hooks_json(&paths.callyard_bin.to_string_lossy());
    if let Some(src_hooks) = callyard_codex.get("hooks") {
        merge_hook_events_nondestructively(hooks_obj, src_hooks, "codex")?;
    }

    let rendered_hooks = serde_json::to_string_pretty(&existing).map_err(|e| e.to_string())? + "\n";
    write_file_with_incremental_manifest(
        paths,
        manifest,
        "codex",
        &hooks_path,
        &rendered_hooks,
        backup_dir,
        true,
        out,
    )?;

    // Install Codex's minimal static skill catalog entry (`.agents/skills/callyard/SKILL.md`),
    // NOT legacy `/prompts:callyard` (`ADR-0009`).
    let skill_path = paths.workspace_dir.join(".agents/skills/callyard/SKILL.md");
    write_file_with_incremental_manifest(
        paths,
        manifest,
        "codex",
        &skill_path,
        CODEX_SKILL_MD,
        backup_dir,
        false,
        out,
    )?;
    Ok(())
}

/// Surgically installs Callyard's zero-MCP Devin CLI plugin under `<devin_data_dir>/cli/plugins/callyard`
/// and merges `"process_model": "daemon"` into `<devin_config_dir>/config.json` with backup (`ADR-0013`, `M5.5 M3`).
fn install_devin(
    paths: &InstallPaths,
    backup_dir: &Path,
    intent_id: &str,
    now: i64,
    manifest: &mut BackupManifest,
    out: &mut impl Write,
) -> Result<(), String> {
    let cfg_path = paths.devin_config_dir.join("config.json");
    let mut existing = if cfg_path.exists() {
        let raw = fs::read_to_string(&cfg_path).map_err(|e| e.to_string())?;
        serde_json::from_str::<serde_json::Value>(&raw)
            .map_err(|e| format!("parse {}: {e}", cfg_path.display()))?
    } else {
        serde_json::json!({})
    };
    let root_obj = existing
        .as_object_mut()
        .ok_or_else(|| format!("{} must be a JSON object", cfg_path.display()))?;

    let prior_pm = root_obj.get("process_model").cloned();
    let had_pm = prior_pm.is_some();

    let rec = manifest
        .harnesses
        .entry("devin".to_string())
        .or_insert_with(|| HarnessInstallRecord {
            installed_at: now,
            intent_id: intent_id.to_string(),
            added_unix_sockets: Vec::new(),
            devin_prior_process_model: prior_pm,
            devin_had_process_model: had_pm,
            entries: Vec::new(),
        });
    rec.installed_at = now;
    rec.intent_id = intent_id.to_string();

    root_obj.insert(
        "process_model".to_string(),
        serde_json::Value::String("daemon".to_string()),
    );
    let rendered_cfg = serde_json::to_string_pretty(&existing).map_err(|e| e.to_string())? + "\n";
    write_file_with_incremental_manifest(
        paths,
        manifest,
        "devin",
        &cfg_path,
        &rendered_cfg,
        backup_dir,
        true,
        out,
    )?;

    let plugin_root = paths.devin_data_dir.join("cli/plugins/callyard");
    let manifest_file = plugin_root.join(".devin-plugin/plugin.json");
    write_file_with_incremental_manifest(
        paths,
        manifest,
        "devin",
        &manifest_file,
        DEVIN_PLUGIN_MANIFEST_JSON,
        backup_dir,
        false,
        out,
    )?;

    let hooks_file = plugin_root.join("hooks.json");
    let rendered_hooks =
        serde_json::to_string_pretty(&devin_hooks_json(&paths.callyard_bin.to_string_lossy()))
            .map_err(|e| e.to_string())?
            + "\n";
    write_file_with_incremental_manifest(
        paths,
        manifest,
        "devin",
        &hooks_file,
        &rendered_hooks,
        backup_dir,
        false,
        out,
    )?;

    let skill_file = plugin_root.join("skills/callyard/SKILL.md");
    write_file_with_incremental_manifest(
        paths,
        manifest,
        "devin",
        &skill_file,
        DEVIN_SKILL_MD,
        backup_dir,
        false,
        out,
    )?;
    Ok(())
}

/// Surgically restores or removes `"process_model"` in Devin's `config.json` on `dev-uninstall devin`,
/// preserving all other pre-existing and post-install user settings (`M5.5 M3`).
fn uninstall_devin_config_surgically(
    cfg_path: &Path,
    had_prior_process_model: bool,
    prior_process_model: Option<&serde_json::Value>,
    existed_before: bool,
    out: &mut impl Write,
) -> Result<(), String> {
    if !cfg_path.exists() {
        return Ok(());
    }
    let old_raw = fs::read_to_string(cfg_path).map_err(|e| e.to_string())?;
    let mut val: serde_json::Value =
        serde_json::from_str(&old_raw).map_err(|e| format!("parse {}: {e}", cfg_path.display()))?;
    let Some(obj) = val.as_object_mut() else {
        return Err(format!("{} is not a JSON object", cfg_path.display()));
    };

    if had_prior_process_model {
        if let Some(prev) = prior_process_model {
            obj.insert("process_model".to_string(), prev.clone());
        }
    } else if obj.get("process_model").and_then(serde_json::Value::as_str) == Some("daemon") {
        obj.remove("process_model");
    }

    if !existed_before && obj.is_empty() {
        fs::remove_file(cfg_path).map_err(|e| format!("remove {}: {e}", cfg_path.display()))?;
        let _ = writeln!(out, "removed {}", cfg_path.display());
        return Ok(());
    }

    let rendered = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())? + "\n";
    print_ordered_diff(out, cfg_path, &old_raw, &rendered, true);
    atomic_write_string(cfg_path, &rendered, None)?;
    Ok(())
}

/// Non-destructively merges Callyard hook entries into a `hooks` JSON object, replacing only
/// previous Callyard-owned entries while preserving all pre-existing user hooks (`H8`).
fn merge_hook_events_nondestructively(
    dst_hooks: &mut serde_json::Value,
    src_hooks: &serde_json::Value,
    harness: &str,
) -> Result<(), String> {
    let dst_obj = dst_hooks
        .as_object_mut()
        .ok_or_else(|| "hooks field must be a JSON object".to_string())?;
    let Some(src_obj) = src_hooks.as_object() else {
        return Ok(());
    };
    for (event_name, src_arr_val) in src_obj {
        let Some(src_arr) = src_arr_val.as_array() else {
            continue;
        };
        let dst_entry = dst_obj
            .entry(event_name.clone())
            .or_insert_with(|| serde_json::json!([]));
        let dst_arr = dst_entry
            .as_array_mut()
            .ok_or_else(|| format!("hooks.{event_name} must be a JSON array"))?;
        dst_arr.retain(|item| !is_callyard_hook_entry(item, harness));
        for item in src_arr {
            dst_arr.push(item.clone());
        }
    }
    Ok(())
}

/// Surgically removes ONLY Callyard hook entries & allowlisted Unix sockets from Claude's
/// `settings.json`, preserving pre-existing user hooks AND any edits made after install (`H9`).
fn uninstall_claude_settings_surgically(
    settings_path: &Path,
    added_sockets: &[String],
    existed_before: bool,
    out: &mut impl Write,
) -> Result<(), String> {
    if !settings_path.exists() {
        return Ok(());
    }
    let old_raw = fs::read_to_string(settings_path).map_err(|e| e.to_string())?;
    let mut val: serde_json::Value = serde_json::from_str(&old_raw)
        .map_err(|e| format!("parse {}: {e}", settings_path.display()))?;
    let Some(obj) = val.as_object_mut() else {
        return Err(format!("{} is not a JSON object", settings_path.display()));
    };

    if let Some(hooks_obj) = obj
        .get_mut("hooks")
        .and_then(serde_json::Value::as_object_mut)
    {
        for arr_val in hooks_obj.values_mut() {
            if let Some(arr) = arr_val.as_array_mut() {
                arr.retain(|item| !is_callyard_hook_entry(item, "claude"));
            }
        }
        hooks_obj.retain(|_, v| v.as_array().is_none_or(|a| !a.is_empty()));
        if hooks_obj.is_empty() {
            obj.remove("hooks");
        }
    }

    if let Some(sb) = obj
        .get_mut("sandbox")
        .and_then(serde_json::Value::as_object_mut)
    {
        if let Some(net) = sb
            .get_mut("network")
            .and_then(serde_json::Value::as_object_mut)
        {
            if let Some(arr) = net
                .get_mut("allowUnixSockets")
                .and_then(serde_json::Value::as_array_mut)
            {
                // Medium 11: surgically remove ONLY the exact socket path(s) recorded by Callyard
                // during install, never wildcard-stripping unrelated tools' `/broker.sock` entries!
                arr.retain(|v| {
                    let Some(s) = v.as_str() else {
                        return true;
                    };
                    !added_sockets.iter().any(|added| added == s)
                });
                if arr.is_empty() {
                    net.remove("allowUnixSockets");
                }
            }
            if net.is_empty() {
                sb.remove("network");
            }
        }
        if sb.is_empty() {
            obj.remove("sandbox");
        }
    }

    if !existed_before && obj.is_empty() {
        fs::remove_file(settings_path)
            .map_err(|e| format!("remove {}: {e}", settings_path.display()))?;
        let _ = writeln!(out, "removed {}", settings_path.display());
        return Ok(());
    }

    let rendered = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())? + "\n";
    print_ordered_diff(out, settings_path, &old_raw, &rendered, true);
    atomic_write_string(settings_path, &rendered, None)?;
    Ok(())
}

/// Surgically removes ONLY Callyard hook entries from Codex's `hooks.json`, preserving user hooks
/// and post-install edits (`H9`).
fn uninstall_codex_hooks_surgically(
    hooks_path: &Path,
    existed_before: bool,
    out: &mut impl Write,
) -> Result<(), String> {
    if !hooks_path.exists() {
        return Ok(());
    }
    let old_raw = fs::read_to_string(hooks_path).map_err(|e| e.to_string())?;
    let mut val: serde_json::Value = serde_json::from_str(&old_raw)
        .map_err(|e| format!("parse {}: {e}", hooks_path.display()))?;
    let Some(obj) = val.as_object_mut() else {
        return Err(format!("{} is not a JSON object", hooks_path.display()));
    };

    if let Some(hooks_obj) = obj
        .get_mut("hooks")
        .and_then(serde_json::Value::as_object_mut)
    {
        for arr_val in hooks_obj.values_mut() {
            if let Some(arr) = arr_val.as_array_mut() {
                arr.retain(|item| !is_callyard_hook_entry(item, "codex"));
            }
        }
        hooks_obj.retain(|_, v| v.as_array().is_none_or(|a| !a.is_empty()));
        if hooks_obj.is_empty() {
            obj.remove("hooks");
        }
    }

    if !existed_before && obj.is_empty() {
        fs::remove_file(hooks_path).map_err(|e| format!("remove {}: {e}", hooks_path.display()))?;
        let _ = writeln!(out, "removed {}", hooks_path.display());
        return Ok(());
    }

    let rendered = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())? + "\n";
    print_ordered_diff(out, hooks_path, &old_raw, &rendered, true);
    atomic_write_string(hooks_path, &rendered, None)?;
    Ok(())
}

fn is_callyard_hook_entry(entry: &serde_json::Value, harness: &str) -> bool {
    let needle = format!(" hook {harness} ");
    let Some(hooks) = entry.get("hooks").and_then(serde_json::Value::as_array) else {
        return false;
    };
    !hooks.is_empty()
        && hooks.iter().all(|h| {
            h.get("command")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|cmd| {
                    cmd.contains(&needle) && (cmd.contains("callyard") || cmd.contains("cyrd"))
                })
        })
}

/// Records the target in the manifest (preserving any original backup from an earlier install),
/// persists the manifest BEFORE writing (`H9`), prints an ordered diff BEFORE writing (`L3`),
/// and writes the updated file.
#[allow(clippy::too_many_arguments)]
fn write_file_with_incremental_manifest(
    paths: &InstallPaths,
    manifest: &mut BackupManifest,
    harness: &str,
    target: &Path,
    new_content: &str,
    backup_dir: &Path,
    shared_json_config: bool,
    out: &mut impl Write,
) -> Result<(), String> {
    let target_str = target.to_string_lossy().into_owned();
    let existed_now = target.exists();
    let old_content = if existed_now {
        fs::read_to_string(target).unwrap_or_default()
    } else {
        String::new()
    };

    // Preserve original `existed_before` + `backup_file` across repeated `dev-install` runs (`H9`)!
    let already_tracked = manifest
        .harnesses
        .get(harness)
        .is_some_and(|r| r.entries.iter().any(|e| e.target_path == target_str));

    if !already_tracked {
        let backup_file = if existed_now {
            fs::create_dir_all(backup_dir).map_err(|e| e.to_string())?;
            let _ = fs::set_permissions(backup_dir, fs::Permissions::from_mode(0o700));
            let count = manifest
                .harnesses
                .get(harness)
                .map_or(0, |r| r.entries.len());
            let safe_name = format!(
                "{harness}-{count:02}-{}.bak",
                target
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file")
            );
            let bpath = backup_dir.join(safe_name);
            fs::copy(target, &bpath).map_err(|e| e.to_string())?;
            Some(bpath.to_string_lossy().into_owned())
        } else {
            None
        };

        if let Some(rec) = manifest.harnesses.get_mut(harness) {
            rec.entries.push(BackupEntry {
                target_path: target_str,
                existed_before: existed_now,
                backup_file,
                shared_json_config,
            });
        }
        // Persist manifest BEFORE modifying the target file so an interrupted install stays reversible (`H9`).
        save_manifest(paths, manifest)?;
    }

    // Print ordered exact diff BEFORE writing the file (`L3`).
    print_ordered_diff(out, target, &old_content, new_content, existed_now);

    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    atomic_write_string(target, new_content, None)?;
    Ok(())
}

/// Prints an ordered line-by-line unified diff (preserving duplicates and line order, `L3`).
fn print_ordered_diff(
    out: &mut impl Write,
    target: &Path,
    old_content: &str,
    new_content: &str,
    existed_before: bool,
) {
    let label = if existed_before { "update" } else { "create" };
    let _ = writeln!(out, "--- {label}: {}", target.display());
    if !existed_before {
        for line in new_content.lines() {
            let _ = writeln!(out, "+ {line}");
        }
        return;
    }
    let old_lines: Vec<&str> = old_content.lines().collect();
    let new_lines: Vec<&str> = new_content.lines().collect();
    if old_lines == new_lines {
        let _ = writeln!(out, "  (no changes)");
        return;
    }
    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < old_lines.len()
        && suffix + prefix < new_lines.len()
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let old_end = old_lines.len() - suffix;
    let new_end = new_lines.len() - suffix;
    let _ = writeln!(
        out,
        "@@ -{},{} +{},{} @@",
        prefix + 1,
        old_end - prefix,
        prefix + 1,
        new_end - prefix
    );
    for line in &old_lines[prefix..old_end] {
        let _ = writeln!(out, "- {line}");
    }
    for line in &new_lines[prefix..new_end] {
        let _ = writeln!(out, "+ {line}");
    }
}

fn load_manifest(paths: &InstallPaths) -> Result<BackupManifest, String> {
    let path = paths.state_dir.join("dev-install-manifest.json");
    let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

fn save_manifest(paths: &InstallPaths, manifest: &BackupManifest) -> Result<(), String> {
    fs::create_dir_all(&paths.state_dir).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&paths.state_dir, fs::Permissions::from_mode(0o700));
    let path = paths.state_dir.join("dev-install-manifest.json");
    let raw = serde_json::to_string_pretty(manifest).map_err(|e| e.to_string())?;
    atomic_write_string(&path, &raw, Some(0o600))?;
    Ok(())
}

/// Resolves symlinks on `target` so atomic writes update the underlying dotfile target rather
/// than replacing a dotfile-manager symlink with a detached regular file (`Medium 11`).
fn resolve_write_target(target: &Path) -> Result<PathBuf, String> {
    let Ok(meta) = fs::symlink_metadata(target) else {
        return Ok(target.to_path_buf());
    };
    if !meta.file_type().is_symlink() {
        return Ok(target.to_path_buf());
    }
    if let Ok(canon) = fs::canonicalize(target) {
        return Ok(canon);
    }
    // Dangling symlink: resolve relative link target against the symlink's parent directory.
    let link_dst =
        fs::read_link(target).map_err(|e| format!("read_link {}: {e}", target.display()))?;
    if link_dst.is_absolute() {
        Ok(link_dst)
    } else {
        Ok(target
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(link_dst))
    }
}

/// Atomically writes `content` to `target` via a sibling temp file + `sync_all` + `rename`
/// (`Medium 11`), resolving symlinks and preserving existing file permission bits (e.g. `0600`).
pub(crate) fn atomic_write_string(
    target: &Path,
    content: &str,
    mode: Option<u32>,
) -> Result<(), String> {
    let resolved = resolve_write_target(target)?;
    let existing_mode = fs::metadata(&resolved)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777);
    let effective_mode = mode.or(existing_mode);

    let parent = resolved.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    let name = resolved
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        Uuid::now_v7().simple()
    ));

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    if let Some(m) = effective_mode {
        open_opts.mode(m);
    }
    let mut file = open_opts
        .open(&tmp)
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;

    let write_res = (|| -> Result<(), String> {
        file.write_all(content.as_bytes())
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);

    if let Some(m) = effective_mode {
        fs::set_permissions(&tmp, fs::Permissions::from_mode(m))
            .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
    }

    fs::rename(&tmp, &resolved).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), resolved.display())
    })?;

    // Best-effort parent directory sync for durability across crashes.
    if let Ok(dir_fh) = File::open(parent) {
        let _ = dir_fh.sync_all();
    }
    Ok(())
}

fn normalize_harnesses(harnesses: &[String]) -> Vec<String> {
    if harnesses.is_empty() {
        return vec!["claude".to_string(), "codex".to_string()];
    }
    let mut out = Vec::new();
    for h in harnesses {
        let lower = h.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "claude" | "codex" | "devin") && !out.contains(&lower) {
            out.push(lower);
        }
    }
    out
}

fn planned_target_paths(selected: &[String], paths: &InstallPaths) -> Vec<String> {
    let mut out = Vec::new();
    for h in selected {
        if h == "claude" {
            out.push(
                paths
                    .claude_dir
                    .join("settings.json")
                    .to_string_lossy()
                    .into_owned(),
            );
            out.push(
                paths
                    .claude_dir
                    .join("callyard-plugin")
                    .to_string_lossy()
                    .into_owned(),
            );
        } else if h == "codex" {
            out.push(
                paths
                    .codex_home
                    .join("hooks.json")
                    .to_string_lossy()
                    .into_owned(),
            );
            out.push(
                paths
                    .workspace_dir
                    .join(".agents/skills/callyard/SKILL.md")
                    .to_string_lossy()
                    .into_owned(),
            );
        } else if h == "devin" {
            out.push(
                paths
                    .devin_config_dir
                    .join("config.json")
                    .to_string_lossy()
                    .into_owned(),
            );
            out.push(
                paths
                    .devin_data_dir
                    .join("cli/plugins/callyard")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dev_install_preserves_user_hooks_allowlists_only_broker_sock_and_uninstalls_surgically() {
        let tmp = tempfile::tempdir().expect("tmp");
        let paths = InstallPaths {
            callyard_bin: PathBuf::from("/usr/local/bin/callyard"),
            runtime_dir: tmp.path().join("rt"),
            state_dir: tmp.path().join("state"),
            claude_dir: tmp.path().join("claude"),
            codex_home: tmp.path().join("codex"),
            devin_config_dir: tmp.path().join("devin-cfg"),
            devin_data_dir: tmp.path().join("devin-data"),
            workspace_dir: tmp.path().join("ws"),
        };

        // Pre-populate BOTH Claude settings.json AND Codex hooks.json with existing user hooks (`H8`)!
        fs::create_dir_all(&paths.claude_dir).expect("mkdir claude");
        fs::create_dir_all(&paths.codex_home).expect("mkdir codex");
        let orig_claude = serde_json::json!({
            "theme": "dark",
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [{"type": "command", "command": "/usr/local/bin/user-audit-hook"}]
                    }
                ]
            }
        });
        fs::write(
            paths.claude_dir.join("settings.json"),
            serde_json::to_string_pretty(&orig_claude).unwrap() + "\n",
        )
        .expect("write claude");

        let orig_codex = serde_json::json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [{"type": "command", "command": "/usr/local/bin/user-codex-hook"}]
                    }
                ]
            }
        });
        fs::write(
            paths.codex_home.join("hooks.json"),
            serde_json::to_string_pretty(&orig_codex).unwrap() + "\n",
        )
        .expect("write codex");

        // Install BOTH harnesses twice (verifying idempotency and backup preservation, `H9`)!
        for _ in 0..2 {
            let mut out = Vec::new();
            let rc = run_dev_install(
                &["claude".to_string(), "codex".to_string()],
                &paths,
                None,
                true,
                &mut out,
            );
            assert_eq!(rc, ExitCode::SUCCESS);
        }

        // Verify Claude settings:
        // - user hook preserved alongside single Callyard hook (not duplicated on 2nd install!)
        // - allowUnixSockets contains ONLY `broker.sock`, NEVER `plugin.sock` (`C3`)!
        let merged_claude: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(paths.claude_dir.join("settings.json")).expect("read claude"),
        )
        .expect("json");
        assert_eq!(merged_claude["theme"], "dark");
        let claude_ptu = merged_claude["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(
            claude_ptu.len(),
            2,
            "must have 1 user hook + 1 callyard hook"
        );
        assert!(
            claude_ptu[0]["hooks"][0]["command"]
                .as_str()
                .unwrap()
                .contains("user-audit-hook")
        );
        let allow_socks = merged_claude["sandbox"]["network"]["allowUnixSockets"]
            .as_array()
            .unwrap();
        assert_eq!(allow_socks.len(), 1);
        assert!(allow_socks[0].as_str().unwrap().ends_with("/broker.sock"));

        // Verify Codex hooks.json preserved user hook + added Callyard hooks (including PostCompact, `M9`)!
        let merged_codex: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(paths.codex_home.join("hooks.json")).expect("read codex"),
        )
        .expect("json");
        let codex_ptu = merged_codex["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(codex_ptu.len(), 2);
        assert!(merged_codex["hooks"]["PostCompact"].is_array());

        // Simulate a user edit made AFTER dev-install (`H9`): must survive surgical uninstall!
        let mut edited_claude = merged_claude.clone();
        edited_claude["postInstallUserPref"] = serde_json::json!(true);
        fs::write(
            paths.claude_dir.join("settings.json"),
            serde_json::to_string_pretty(&edited_claude).unwrap() + "\n",
        )
        .expect("write post-install edit");

        // Uninstall ONLY `claude` (`H9`): `codex` MUST remain installed!
        let mut un_claude = Vec::new();
        assert_eq!(
            run_dev_uninstall(&["claude".to_string()], &paths, None, true, &mut un_claude),
            ExitCode::SUCCESS
        );
        assert!(!paths.claude_dir.join("callyard-plugin").exists());
        assert!(
            paths
                .workspace_dir
                .join(".agents/skills/callyard/SKILL.md")
                .is_file()
        );
        let after_claude: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(paths.claude_dir.join("settings.json")).expect("read"),
        )
        .expect("json");
        assert_eq!(
            after_claude["postInstallUserPref"], true,
            "later user edit must survive uninstall"
        );
        assert_eq!(
            after_claude["hooks"]["PreToolUse"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(after_claude.get("sandbox").is_none());

        // Now uninstall `codex`: user Codex hook survives, Callyard hooks & skill removed, manifest cleaned!
        let mut un_codex = Vec::new();
        assert_eq!(
            run_dev_uninstall(&["codex".to_string()], &paths, None, true, &mut un_codex),
            ExitCode::SUCCESS
        );
        assert!(
            !paths
                .workspace_dir
                .join(".agents/skills/callyard/SKILL.md")
                .exists()
        );
        assert!(!paths.state_dir.join("dev-install-manifest.json").exists());
        let after_codex: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(paths.codex_home.join("hooks.json")).expect("read"),
        )
        .expect("json");
        assert_eq!(
            after_codex["hooks"]["PreToolUse"].as_array().unwrap().len(),
            1
        );
        assert!(after_codex["hooks"].get("PostCompact").is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dev_install_and_uninstall_preserve_0600_mode_symlinks_and_preexisting_broker_socket() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = InstallPaths {
            callyard_bin: PathBuf::from("/usr/local/bin/callyard"),
            runtime_dir: tmp.path().join("rt"),
            state_dir: tmp.path().join("state"),
            claude_dir: tmp.path().join("claude"),
            codex_home: tmp.path().join("codex"),
            devin_config_dir: tmp.path().join("devin-cfg"),
            devin_data_dir: tmp.path().join("devin-data"),
            workspace_dir: tmp.path().join("ws"),
        };
        fs::create_dir_all(&paths.claude_dir).expect("mkdir claude");
        fs::create_dir_all(&paths.codex_home).expect("mkdir codex");

        // 1. Symlinked `settings.json` (dotfile manager) with `0600` target permissions AND
        //    a pre-existing `broker.sock` entry already in `allowUnixSockets`.
        let dotfiles = tmp.path().join("dotfiles");
        fs::create_dir_all(&dotfiles).expect("mkdir dotfiles");
        let real_settings = dotfiles.join("claude-settings.json");
        let broker_sock_str = paths
            .runtime_dir
            .join(BROKER_SOCK_NAME)
            .to_string_lossy()
            .into_owned();
        let initial_settings = serde_json::json!({
            "sandbox": {
                "enabled": true,
                "network": {
                    "allowUnixSockets": [broker_sock_str.clone()]
                }
            }
        });
        fs::write(
            &real_settings,
            serde_json::to_string_pretty(&initial_settings).unwrap() + "\n",
        )
        .expect("write real settings");
        fs::set_permissions(&real_settings, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 settings");
        let settings_link = paths.claude_dir.join("settings.json");
        symlink(&real_settings, &settings_link).expect("symlink settings");

        // 2. Direct `0600` `hooks.json` in `codex_home`.
        let codex_hooks = paths.codex_home.join("hooks.json");
        fs::write(&codex_hooks, "{}\n").expect("write codex hooks");
        fs::set_permissions(&codex_hooks, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 codex");

        // Install both harnesses.
        let mut out = Vec::new();
        assert_eq!(
            run_dev_install(
                &["claude".to_string(), "codex".to_string()],
                &paths,
                None,
                true,
                &mut out,
            ),
            ExitCode::SUCCESS
        );

        // Symlink MUST remain a symlink, and `0600` modes MUST be preserved!
        assert!(
            fs::symlink_metadata(&settings_link)
                .expect("lstat")
                .file_type()
                .is_symlink(),
            "settings.json symlink must not be replaced by a regular file"
        );
        assert_eq!(
            fs::metadata(&real_settings)
                .expect("stat")
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "settings.json 0600 permissions must survive dev-install"
        );
        assert_eq!(
            fs::metadata(&codex_hooks)
                .expect("stat")
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "hooks.json 0600 permissions must survive dev-install"
        );

        // Uninstall both harnesses: symlink, 0600 modes, AND pre-existing `broker.sock` MUST survive!
        let mut un_out = Vec::new();
        assert_eq!(
            run_dev_uninstall(&[], &paths, None, true, &mut un_out),
            ExitCode::SUCCESS
        );
        assert!(
            fs::symlink_metadata(&settings_link)
                .expect("lstat after")
                .file_type()
                .is_symlink(),
            "settings.json symlink must survive dev-uninstall"
        );
        assert_eq!(
            fs::metadata(&real_settings)
                .expect("stat after")
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "settings.json 0600 permissions must survive dev-uninstall"
        );
        assert_eq!(
            fs::metadata(&codex_hooks)
                .expect("stat after")
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "hooks.json 0600 permissions must survive dev-uninstall"
        );
        let after_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&real_settings).expect("read after"))
                .expect("json");
        let after_socks = after_val["sandbox"]["network"]["allowUnixSockets"]
            .as_array()
            .expect("pre-existing allowUnixSockets must survive");
        assert!(
            after_socks
                .iter()
                .any(|v| v.as_str() == Some(broker_sock_str.as_str())),
            "pre-existing broker.sock must NOT be removed by dev-uninstall"
        );
    }

    #[test]
    fn dev_install_devin_sets_daemon_and_uninstalls_surgically() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = InstallPaths {
            callyard_bin: PathBuf::from("/usr/local/bin/callyard"),
            runtime_dir: tmp.path().join("rt"),
            state_dir: tmp.path().join("state"),
            claude_dir: tmp.path().join("claude"),
            codex_home: tmp.path().join("codex"),
            devin_config_dir: tmp.path().join("devin-cfg"),
            devin_data_dir: tmp.path().join("devin-data"),
            workspace_dir: tmp.path().join("ws"),
        };
        fs::create_dir_all(&paths.devin_config_dir).expect("mkdir cfg");
        let cfg_path = paths.devin_config_dir.join("config.json");
        fs::write(&cfg_path, "{\n  \"theme\": \"midnight\"\n}\n").expect("write cfg");

        let mut out = Vec::new();
        assert_eq!(
            run_dev_install(&["devin".to_string()], &paths, None, true, &mut out),
            ExitCode::SUCCESS
        );
        let installed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path).expect("read")).expect("json");
        assert_eq!(installed["process_model"], "daemon");
        assert_eq!(installed["theme"], "midnight");
        let plugin_hooks = paths.devin_data_dir.join("cli/plugins/callyard/hooks.json");
        assert!(plugin_hooks.is_file());
        let hooks_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&plugin_hooks).expect("read hooks"))
                .expect("hooks json");
        assert!(hooks_json.get("SubagentStop").is_some());

        // Simulate user adding a post-install config key.
        let mut edited = installed;
        edited["model"] = serde_json::json!("swe-2-1-low");
        fs::write(
            &cfg_path,
            serde_json::to_string_pretty(&edited).unwrap() + "\n",
        )
        .expect("write edited");

        let mut un_out = Vec::new();
        assert_eq!(
            run_dev_uninstall(&["devin".to_string()], &paths, None, true, &mut un_out),
            ExitCode::SUCCESS
        );
        let after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path).expect("read after"))
                .expect("json");
        assert!(after.get("process_model").is_none());
        assert_eq!(after["theme"], "midnight");
        assert_eq!(after["model"], "swe-2-1-low");
        assert!(!paths.devin_data_dir.join("cli/plugins/callyard").exists());
    }
}
