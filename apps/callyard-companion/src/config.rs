//! Persistent user preferences for Callyard Companion (`~/.config/callyard/companion.json`).
//!
//! Uses a uniquely named private (`0600` on Unix) temporary file + atomic rename so crashes or
//! parallel writers never truncate or expose config, and surfaces persistence errors to the UI
//! (`Astra L1`). In unit/GPUI tests (`#[cfg(test)]`), never falls back to the operator's real
//! `$HOME/.config/callyard/companion.json` unless `CALLYARD_COMPANION_CONFIG` is explicitly set
//! (`Astra H6 / Opus M-4`).

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::theme::ThemeId;

/// Persisted UI preferences for Callyard Companion.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompanionConfig {
    #[serde(default)]
    pub theme: ThemeId,
    /// Precision UI scale factor applied via GPUI `window.set_rem_size(16.0 * ui_scale)`.
    /// Defaults to `0.78` (crisp high-DPI Retina HUD density); configurable live in GUI Settings (`0.65..=1.30`).
    #[serde(default = "default_ui_scale")]
    pub ui_scale: f32,
    /// Target active animation cadence during live traffic bursts (`120` `ProMotion` default, `60`, or `30`).
    #[serde(default = "default_canvas_fps")]
    pub canvas_fps: u32,
    /// When `true` (default), renders crisp micro labels directly on the Switchboard Canvas instead
    /// of spending vertical height on a duplicate chip button row beneath the graph.
    #[serde(default = "default_true")]
    pub compact_canvas_legend: bool,
    /// Optional explicit Reduce Motion override (`None` = follow macOS Accessibility setting).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reduce_motion_override: Option<bool>,
    #[serde(default = "default_window_width")]
    pub window_width: f32,
    #[serde(default = "default_window_height")]
    pub window_height: f32,
    #[serde(default)]
    pub canvas_collapsed: bool,
    #[serde(default)]
    pub attention_collapsed: bool,
}

pub const DEFAULT_UI_SCALE: f32 = 0.78;

const fn default_ui_scale() -> f32 {
    DEFAULT_UI_SCALE
}

const fn default_canvas_fps() -> u32 {
    120
}

const fn default_true() -> bool {
    true
}

pub const fn normalize_canvas_fps(fps: u32) -> u32 {
    if fps >= 90 {
        120
    } else if fps >= 45 {
        60
    } else {
        30
    }
}

const fn default_window_width() -> f32 {
    380.0
}

const fn default_window_height() -> f32 {
    720.0
}

impl Default for CompanionConfig {
    fn default() -> Self {
        Self {
            theme: ThemeId::default(),
            ui_scale: default_ui_scale(),
            canvas_fps: default_canvas_fps(),
            compact_canvas_legend: true,
            reduce_motion_override: None,
            window_width: default_window_width(),
            window_height: default_window_height(),
            canvas_collapsed: false,
            attention_collapsed: false,
        }
    }
}

impl CompanionConfig {
    /// Resolves `~/.config/callyard/companion.json` (or `CALLYARD_COMPANION_CONFIG`).
    ///
    /// Under `#[cfg(test)]`, strictly refuses to fall back to `$HOME/.config/callyard/companion.json`
    /// so automated tests can NEVER overwrite the operator's live preferences (`Astra H6 / Opus M-4`).
    pub fn config_path() -> Option<PathBuf> {
        if let Ok(explicit) = env::var("CALLYARD_COMPANION_CONFIG")
            && !explicit.trim().is_empty()
        {
            return Some(PathBuf::from(explicit));
        }
        #[cfg(test)]
        {
            None
        }
        #[cfg(not(test))]
        {
            env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(|h| PathBuf::from(h).join(".config/callyard/companion.json"))
        }
    }

    pub fn load() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        let Ok(raw) = fs::read_to_string(&path) else {
            return Self::default();
        };
        let mut cfg = serde_json::from_str::<Self>(&raw).unwrap_or_default();
        cfg.ui_scale = if cfg.ui_scale.is_finite() {
            cfg.ui_scale.clamp(0.65, 1.30)
        } else {
            DEFAULT_UI_SCALE
        };
        cfg.canvas_fps = normalize_canvas_fps(cfg.canvas_fps);
        cfg.window_width = cfg.window_width.clamp(300.0, 1600.0);
        cfg.window_height = cfg.window_height.clamp(420.0, 1400.0);
        cfg
    }

    /// Saves preferences atomically via a uniquely named `0600` temp file (`Astra L1`).
    pub fn save(&self) -> Result<(), String> {
        let Some(path) = Self::config_path() else {
            return Ok(());
        };
        Self::save_to_path(self, &path)
    }

    pub fn save_to_path(&self, path: &std::path::Path) -> Result<(), String> {
        let parent = path.parent().ok_or_else(|| {
            format!(
                "invalid config path `{}` (no parent directory)",
                path.display()
            )
        })?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating config dir {}: {e}", parent.display()))?;

        let body = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed serializing companion config: {e}"))?;
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("companion.json");
        let tmp = parent.join(format!(
            ".{fname}.{}.{}.tmp",
            std::process::id(),
            Uuid::new_v4().simple()
        ));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("failed creating private temp config {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("failed setting 0600 mode on {}: {e}", tmp.display())
            })?;
        }
        if let Err(e) = file
            .write_all(body.as_bytes())
            .and_then(|()| file.sync_all())
        {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(format!("failed writing {}: {e}", tmp.display()));
        }
        drop(file);

        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("failed renaming config to {}: {e}", path.display())
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trips_json_clamps_bounds_and_isolates_tests_from_home() {
        // Under `#[cfg(test)]` without explicit `CALLYARD_COMPANION_CONFIG`, `config_path()`
        // MUST return `None` so tests NEVER touch `$HOME/.config/callyard/companion.json` (`H6`)!
        if env::var("CALLYARD_COMPANION_CONFIG")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
        {
            assert!(
                CompanionConfig::config_path().is_none(),
                "tests must never fall back to real operator HOME config path"
            );
        }

        let cfg = CompanionConfig {
            theme: ThemeId::DraftingVellum,
            ui_scale: 0.90,
            canvas_fps: 120,
            compact_canvas_legend: false,
            reduce_motion_override: Some(true),
            window_width: 760.0,
            window_height: 840.0,
            canvas_collapsed: true,
            attention_collapsed: false,
        };
        let json = serde_json::to_string(&cfg).expect("ser");
        let parsed: CompanionConfig = serde_json::from_str(&json).expect("de");
        assert_eq!(parsed, cfg);

        // Save to an explicit temp path and verify private 0600 permissions + atomic replace (`L1`).
        let tmp_dir = env::temp_dir().join(format!(
            "callyard-companion-cfg-test-{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let tmp_cfg = tmp_dir.join("companion.json");
        cfg.save_to_path(&tmp_cfg).expect("atomic private save");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&tmp_cfg).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "saved config file must be mode 0600");
        }
        let _ = fs::remove_dir_all(&tmp_dir);

        // Legacy JSON missing new fields deserializes cleanly to crisp precision HUD defaults.
        let legacy: CompanionConfig = serde_json::from_str(
            r#"{"theme":"switchboard_obsidian","window_width":360.0,"window_height":680.0}"#,
        )
        .expect("legacy de");
        assert!((legacy.ui_scale - DEFAULT_UI_SCALE).abs() < f32::EPSILON);
        assert_eq!(legacy.canvas_fps, 120);
        assert!(legacy.compact_canvas_legend);
        assert_eq!(legacy.reduce_motion_override, None);
        assert_eq!(normalize_canvas_fps(144), 120);
        assert_eq!(normalize_canvas_fps(60), 60);
        assert_eq!(normalize_canvas_fps(24), 30);
    }
}
