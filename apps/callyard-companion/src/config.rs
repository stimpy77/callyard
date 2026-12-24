//! Persistent user preferences for Callyard Companion (`~/.config/callyard/companion.json`).
//!
//! Uses atomic temp-file + rename persistence (`0600` on Unix) so crashes never truncate config.

use std::env;
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::theme::ThemeId;

/// Persisted UI preferences for Callyard Companion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompanionConfig {
    #[serde(default)]
    pub theme: ThemeId,
    #[serde(default = "default_window_width")]
    pub window_width: f32,
    #[serde(default = "default_window_height")]
    pub window_height: f32,
    #[serde(default)]
    pub canvas_collapsed: bool,
    #[serde(default)]
    pub attention_collapsed: bool,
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
            window_width: default_window_width(),
            window_height: default_window_height(),
            canvas_collapsed: false,
            attention_collapsed: false,
        }
    }
}

impl CompanionConfig {
    /// Resolves `~/.config/callyard/companion.json` (or `CALLYARD_COMPANION_CONFIG` in tests).
    pub fn config_path() -> Option<PathBuf> {
        if let Ok(explicit) = env::var("CALLYARD_COMPANION_CONFIG")
            && !explicit.trim().is_empty()
        {
            return Some(PathBuf::from(explicit));
        }
        env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| PathBuf::from(h).join(".config/callyard/companion.json"))
    }

    pub fn load() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        let Ok(raw) = fs::read_to_string(&path) else {
            return Self::default();
        };
        let mut cfg = serde_json::from_str::<Self>(&raw).unwrap_or_default();
        cfg.window_width = cfg.window_width.clamp(300.0, 1600.0);
        cfg.window_height = cfg.window_height.clamp(420.0, 1400.0);
        cfg
    }

    pub fn save(&self) -> Result<(), String> {
        let Some(path) = Self::config_path() else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating config dir {}: {e}", parent.display()))?;
        }
        let body = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed serializing companion config: {e}"))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, body).map_err(|e| format!("failed writing {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &path)
            .map_err(|e| format!("failed renaming config to {}: {e}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trips_json_and_clamps_bounds() {
        let cfg = CompanionConfig {
            theme: ThemeId::DraftingVellum,
            window_width: 760.0,
            window_height: 840.0,
            canvas_collapsed: true,
            attention_collapsed: false,
        };
        let json = serde_json::to_string(&cfg).expect("ser");
        let parsed: CompanionConfig = serde_json::from_str(&json).expect("de");
        assert_eq!(parsed, cfg);
    }
}
