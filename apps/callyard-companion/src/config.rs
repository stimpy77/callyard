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

use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use crate::docking::{
    DEFAULT_GLOBAL_HOTKEY, DockMode, HotkeySpec, MAX_SAVED_LAYOUTS, MAX_SLOTS_PER_LAYOUT,
    ManagedDockRecord, SIDEBAR_MAX_WIDTH, SIDEBAR_MIN_WIDTH, SavedLayout, sanitize_layout_text,
};
use crate::theme::ThemeId;

/// Leniently deserializes an optional string field so malformed non-string JSON never wipes
/// unrelated preferences (`Astra L2`).
fn deserialize_lenient_opt_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match val {
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        _ => None,
    })
}

/// Leniently deserializes `preferred_dock_side` so an unknown string in a hand-edited
/// `companion.json` degrades cleanly to `DockedLeft` without wiping `managed_dock` (`L5`).
fn deserialize_lenient_dock_mode<'de, D>(deserializer: D) -> Result<DockMode, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(val
        .and_then(|v| serde_json::from_value::<DockMode>(v).ok())
        .unwrap_or(DockMode::DockedLeft))
}

/// Leniently deserializes `managed_dock` so a malformed legacy record degrades safely to `None`.
fn deserialize_lenient_managed_dock<'de, D>(
    deserializer: D,
) -> Result<Option<ManagedDockRecord>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(val.and_then(|v| serde_json::from_value::<ManagedDockRecord>(v).ok()))
}

/// Leniently deserializes `saved_layouts`, dropping individual malformed entries and bounding size.
fn deserialize_lenient_layouts<'de, D>(deserializer: D) -> Result<Vec<SavedLayout>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    let Some(serde_json::Value::Array(items)) = val else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in items.into_iter().take(MAX_SAVED_LAYOUTS) {
        if let Ok(mut layout) = serde_json::from_value::<SavedLayout>(item) {
            layout.name = sanitize_layout_text(&layout.name, 48);
            layout.id = sanitize_layout_text(&layout.id, 64);
            if layout.name.is_empty() || layout.id.is_empty() {
                continue;
            }
            #[allow(clippy::cast_possible_truncation)]
            {
                layout.companion_width = if layout.companion_width.is_finite() {
                    layout
                        .companion_width
                        .clamp(SIDEBAR_MIN_WIDTH as f32, SIDEBAR_MAX_WIDTH as f32)
                } else {
                    380.0
                };
            }
            layout.hotkey = layout
                .hotkey
                .as_deref()
                .and_then(|h| HotkeySpec::parse(h).ok())
                .map(|s| s.canonical_string());
            layout.slots.truncate(MAX_SLOTS_PER_LAYOUT);
            out.push(layout);
        }
    }
    Ok(out)
}

/// Deserializes `ui_font_family` leniently so a malformed non-string value (e.g. number, array,
/// or object in a hand-edited `companion.json`) degrades to `None` without wiping unrelated
/// user preferences (`Astra L2`).
fn deserialize_optional_font_family<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match val {
        Some(serde_json::Value::String(s)) => sanitize_font_family(&s),
        _ => None,
    })
}

/// Virtual GPUI font family representing the platform's default UI typeface.
pub const SYSTEM_UI_FONT_FAMILY: &str = ".SystemUIFont";

/// Maximum accepted UTF-8 byte length for a persisted font family name.
pub const MAX_FONT_FAMILY_LEN: usize = 128;

/// Sanitizes a configured or user-supplied UI font family name.
///
/// Rejects empty strings, `.SystemUIFont` (normalized to `None`), hidden `.`-prefixed system
/// CoreText faces, excessively long strings, and control/bidi/invisible formatting characters so
/// a malformed `companion.json` can never inject invisible characters or hidden private faces.
pub fn sanitize_font_family(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == SYSTEM_UI_FONT_FAMILY
        || trimmed.starts_with('.')
        || trimmed.len() > MAX_FONT_FAMILY_LEN
    {
        return None;
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{0085}'
                    | '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{115F}'..='\u{1160}'
                    | '\u{180B}'..='\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{3164}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{FEFF}'
                    | '\u{FFA0}'
                    | '\u{FFF9}'..='\u{FFFB}'
                    | '\u{E0000}'..='\u{E01EF}'
            )
    }) {
        return None;
    }
    Some(trimmed.to_string())
}

/// Persisted UI preferences for Callyard Companion.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompanionConfig {
    #[serde(default)]
    pub theme: ThemeId,
    /// Optional user-selected UI font family (`None` = OS default `.SystemUIFont`).
    #[serde(
        default,
        deserialize_with = "deserialize_optional_font_family",
        skip_serializing_if = "Option::is_none"
    )]
    pub ui_font_family: Option<String>,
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
    /// Optional macOS Dock icon mode (default `false` = menubar-only `Accessory`; when `true`,
    /// runs as `Regular` with bright Dock icon while visible and half-lit background icon while
    /// hidden with daemon running).
    #[serde(default)]
    pub show_in_dock: bool,
    /// When `false` (default), Companion uses normal macOS window z-order (`NSNormalWindowLevel`)
    /// so other apps naturally cover it instead of floating always-on-top over your desktop.
    #[serde(default)]
    pub always_on_top: bool,
    /// When `true` (default) and `always_on_top` is `false`, Companion surfaces alongside its
    /// paired/docked harness host app (e.g. `cmux`, `Rex`, `Terminal`) whenever that app gains
    /// focus, without stealing keyboard focus.
    #[serde(default = "default_true")]
    pub surface_with_host_app: bool,
    /// When `true` (default), Companion automatically pairs (and magnetically docks if window-control
    /// access is already granted) to whichever GUI host app runs the first active joined session.
    #[serde(default = "default_true")]
    pub auto_pair_on_first_join: bool,
    /// Preferred docking edge when attaching to a host window (`M4.5b-02`).
    #[serde(
        default = "default_preferred_dock_side",
        deserialize_with = "deserialize_lenient_dock_mode"
    )]
    pub preferred_dock_side: DockMode,
    /// Global toggle hotkey (`"ctrl+opt+space"` default, `"none"` to disable, `M4.5b-02`).
    #[serde(
        default = "default_global_hotkey",
        deserialize_with = "deserialize_lenient_opt_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub global_hotkey: Option<String>,
    /// Binary stamp recorded the last time macOS Accessibility was granted (detects stale TCC
    /// grants after ad-hoc rebuilds, `M4.5b-01`).
    #[serde(
        default,
        deserialize_with = "deserialize_lenient_opt_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_trusted_binary_stamp: Option<String>,
    /// Ownership-aware crash-safe frame recovery record persisted atomically BEFORE shrinking a
    /// docked host window (`M4.5b-02`).
    #[serde(
        default,
        deserialize_with = "deserialize_lenient_managed_dock",
        skip_serializing_if = "Option::is_none"
    )]
    pub managed_dock: Option<ManagedDockRecord>,
    /// Vorssaint-plus named multi-window layouts with optional hotkeys & group bindings (`M4.5b-04`).
    #[serde(
        default,
        deserialize_with = "deserialize_lenient_layouts",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub saved_layouts: Vec<SavedLayout>,
}

const fn default_preferred_dock_side() -> DockMode {
    DockMode::DockedLeft
}

#[allow(clippy::unnecessary_wraps)]
fn default_global_hotkey() -> Option<String> {
    Some(DEFAULT_GLOBAL_HOTKEY.to_string())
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
            ui_font_family: None,
            ui_scale: default_ui_scale(),
            canvas_fps: default_canvas_fps(),
            compact_canvas_legend: true,
            reduce_motion_override: None,
            window_width: default_window_width(),
            window_height: default_window_height(),
            canvas_collapsed: false,
            attention_collapsed: false,
            show_in_dock: false,
            always_on_top: false,
            surface_with_host_app: true,
            auto_pair_on_first_join: true,
            preferred_dock_side: default_preferred_dock_side(),
            global_hotkey: default_global_hotkey(),
            last_trusted_binary_stamp: None,
            managed_dock: None,
            saved_layouts: Vec::new(),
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
        Self::load_from_path(&path)
    }

    pub fn load_from_path(path: &std::path::Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        let mut cfg = serde_json::from_str::<Self>(&raw).unwrap_or_default();
        cfg.ui_font_family = cfg.ui_font_family.as_deref().and_then(sanitize_font_family);
        cfg.ui_scale = if cfg.ui_scale.is_finite() {
            cfg.ui_scale.clamp(0.65, 1.30)
        } else {
            DEFAULT_UI_SCALE
        };
        cfg.canvas_fps = normalize_canvas_fps(cfg.canvas_fps);
        cfg.window_width = cfg.window_width.clamp(300.0, 1600.0);
        cfg.window_height = cfg.window_height.clamp(420.0, 1400.0);
        cfg.global_hotkey = match cfg.global_hotkey.as_deref() {
            Some(raw) if raw.eq_ignore_ascii_case("none") || raw.eq_ignore_ascii_case("off") => {
                Some("none".to_string())
            }
            Some(raw) => HotkeySpec::parse(raw)
                .ok()
                .map(|s| s.canonical_string())
                .or_else(default_global_hotkey),
            None => default_global_hotkey(),
        };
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
            ui_font_family: Some("Avenir Next".to_string()),
            ui_scale: 0.90,
            canvas_fps: 120,
            compact_canvas_legend: false,
            reduce_motion_override: Some(true),
            window_width: 760.0,
            window_height: 840.0,
            canvas_collapsed: true,
            attention_collapsed: false,
            show_in_dock: true,
            always_on_top: true,
            surface_with_host_app: false,
            auto_pair_on_first_join: false,
            preferred_dock_side: DockMode::DockedRight,
            global_hotkey: Some("ctrl+opt+space".to_string()),
            last_trusted_binary_stamp: Some("stamp-abc123".to_string()),
            managed_dock: None,
            saved_layouts: Vec::new(),
        };
        let json = serde_json::to_string(&cfg).expect("ser");
        let parsed: CompanionConfig = serde_json::from_str(&json).expect("de");
        assert_eq!(parsed, cfg);

        // Sanitizer rejects hidden private macOS faces, control/bidi chars, and normalizes `.SystemUIFont`.
        assert_eq!(
            sanitize_font_family("  DIN Alternate  ").as_deref(),
            Some("DIN Alternate")
        );
        assert_eq!(sanitize_font_family(""), None);
        assert_eq!(sanitize_font_family("   "), None);
        assert_eq!(sanitize_font_family(SYSTEM_UI_FONT_FAMILY), None);
        assert_eq!(sanitize_font_family(".Al Bayan PUA"), None);
        assert_eq!(sanitize_font_family("Inter\nInjected"), None);
        assert_eq!(sanitize_font_family("Inter\u{202E}Spoof"), None);
        assert_eq!(
            sanitize_font_family(&"A".repeat(MAX_FONT_FAMILY_LEN + 1)),
            None
        );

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
        assert_eq!(legacy.ui_font_family, None);
        assert_eq!(legacy.canvas_fps, 120);

        // Astra L2: malformed non-string `ui_font_family` MUST NOT reset unrelated preferences!
        let malformed_font: CompanionConfig = serde_json::from_str(
            r#"{"theme":"drafting_vellum","ui_font_family":12345,"ui_scale":1.10,"canvas_fps":60}"#,
        )
        .expect("lenient font de");
        assert_eq!(malformed_font.theme, ThemeId::DraftingVellum);
        assert_eq!(malformed_font.ui_font_family, None);
        assert!((malformed_font.ui_scale - 1.10).abs() < f32::EPSILON);
        assert_eq!(malformed_font.canvas_fps, 60);
        assert!(legacy.compact_canvas_legend);
        assert_eq!(legacy.reduce_motion_override, None);
        assert_eq!(normalize_canvas_fps(144), 120);
        assert_eq!(normalize_canvas_fps(60), 60);
        assert_eq!(normalize_canvas_fps(24), 30);
    }

    #[test]
    fn m45b_docking_config_persists_managed_dock_layouts_and_hotkey_leniently() {
        use crate::docking::{LayoutWindowSlot, ScreenRect};

        let cfg = CompanionConfig {
            preferred_dock_side: DockMode::DockedRight,
            global_hotkey: Some("ctrl+opt+c".to_string()),
            last_trusted_binary_stamp: Some("sha256-deadbeef".to_string()),
            managed_dock: Some(ManagedDockRecord {
                app_id: "com.cmuxterm.app".to_string(),
                pid: 9999,
                pid_start_time: 1_700_000_000,
                window_id: 42,
                display_id: 1,
                side: DockMode::DockedRight,
                original_frame: ScreenRect::new(0.0, 38.0, 1512.0, 884.0),
                last_applied_frame: ScreenRect::new(0.0, 38.0, 1132.0, 884.0),
                last_observed_frame: ScreenRect::new(0.0, 38.0, 1128.0, 880.0),
                docking_gen: 3,
                collapsed: false,
                user_repositioned: false,
            }),
            saved_layouts: vec![SavedLayout {
                id: "work-1".to_string(),
                name: "Work Pair".to_string(),
                slots: vec![LayoutWindowSlot {
                    app_id: "com.cmuxterm.app".to_string(),
                    app_name: "cmux".to_string(),
                    title_hint: Some("callyard".to_string()),
                    strict_title_match: false,
                    display_id: 1,
                    norm_x: 0.0,
                    norm_y: 0.0,
                    norm_w: 0.5,
                    norm_h: 1.0,
                }],
                companion_side: DockMode::DockedRight,
                companion_width: 400.0,
                dock_target_app_id: Some("com.cmuxterm.app".to_string()),
                dock_target_slot_index: Some(0),
                hotkey: Some("ctrl+opt+1".to_string()),
                bound_group_id: Some("grp-be".to_string()),
            }],
            ..CompanionConfig::default()
        };

        let tmp_dir = env::temp_dir().join(format!(
            "callyard-m45b-cfg-test-{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let tmp_cfg = tmp_dir.join("companion.json");
        cfg.save_to_path(&tmp_cfg).expect("save m45b config");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&tmp_cfg).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "companion.json with managed_dock must be 0600");
        }
        let raw = fs::read_to_string(&tmp_cfg).expect("read");
        let parsed: CompanionConfig = serde_json::from_str(&raw).expect("round-trip");
        assert_eq!(parsed.managed_dock, cfg.managed_dock);
        assert_eq!(parsed.saved_layouts, cfg.saved_layouts);
        assert_eq!(parsed.global_hotkey.as_deref(), Some("ctrl+opt+c"));
        let _ = fs::remove_dir_all(&tmp_dir);

        // Lenient deserialization drops bad layouts/managed_dock/preferred_dock_side without wiping
        // unrelated theme, scale, or valid recovery records (`L5`)!
        let corrupted: CompanionConfig = serde_json::from_str(
            r#"{
                "theme": "amber_constellation",
                "ui_scale": 0.85,
                "preferred_dock_side": "docked_top_invalid",
                "managed_dock": "not-an-object",
                "saved_layouts": [
                    {"id": "", "name": "invalid-empty-id"},
                    {"id": "ok-1", "name": "Good", "slots": [], "hotkey": "cmd+shift+y"}
                ]
            }"#,
        )
        .expect("lenient de");
        assert_eq!(corrupted.theme, ThemeId::AmberConstellation);
        assert_eq!(corrupted.preferred_dock_side, DockMode::DockedLeft);
        assert!((corrupted.ui_scale - 0.85).abs() < f32::EPSILON);
        assert!(corrupted.managed_dock.is_none());
        assert_eq!(corrupted.saved_layouts.len(), 1);
        assert_eq!(
            corrupted.saved_layouts[0].hotkey, None,
            "Stickies conflict cmd+shift+y must be stripped on load"
        );
    }
}
