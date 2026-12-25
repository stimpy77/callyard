//! WCAG-verified Switchboard theme tokens for Callyard Companion (`SIDEBAR_DESIGN_SPEC.md` §2).
//!
//! All four selectable themes provide distinct opaque resting, hover, and active/pressed color
//! tokens so primary text, muted text, offline labels, and primary/danger/secondary buttons meet
//! WCAG AA (`>= 4.5:1`) contrast across every interactive state (`Astra M11 / Opus M-6`).

use gpui_kit::component::{Theme, ThemeMode, ThemeTokens};
use gpui_kit::{App, Hsla, SharedString, rgb};
use serde::{Deserialize, Serialize};

use crate::config::{SYSTEM_UI_FONT_FAMILY, sanitize_font_family};

/// Curated technical HUD, geometric sans, and crisp monospace quick-pick candidates shown in
/// Preferences when actually installed on the local OS.
const CURATED_UI_FONT_CANDIDATES: &[&str] = &[
    "Inter",
    "Geist",
    "SF Pro Text",
    "Avenir Next",
    "DIN Alternate",
    "Helvetica Neue",
    "GeistMono Nerd Font",
    "JetBrainsMono Nerd Font",
    "CommitMono Nerd Font",
    "FiraCode Nerd Font",
    "Iosevka Nerd Font",
    "SF Mono",
    "Menlo",
    "Segoe UI",
    "Ubuntu",
];

/// Known non-text symbol, pictogram, ornament, braille, and emoji font families whose Latin
/// codepoints render as unreadable symbols (`Astra M1`).
pub fn is_non_text_symbol_font(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "webdings"
            | "wingdings"
            | "wingdings 2"
            | "wingdings 3"
            | "zapf dingbats"
            | "symbol"
            | "apple symbols"
            | "apple braille"
            | "apple color emoji"
            | "bodoni ornaments"
            | "hoefler text ornaments"
            | "gb18030 bitmap"
            | "marlett"
            | "segoe ui symbol"
            | "segoe ui emoji"
            | "noto color emoji"
    ) || lower.contains("dingbat")
        || lower.contains("wingding")
        || lower.contains("webding")
        || lower.contains("braille")
        || lower.contains("ornament")
        || lower.ends_with(" emoji")
}

/// Enumerates sorted, deduplicated, user-selectable OS font families from GPUI's platform text
/// system, excluding hidden `.`-prefixed internal system faces and non-text symbol/pictogram fonts.
pub fn enumerate_user_font_families(cx: &App) -> Vec<String> {
    let mut names: Vec<String> = cx
        .text_system()
        .all_font_names()
        .into_iter()
        .filter_map(|raw| sanitize_font_family(&raw))
        .filter(|name| !is_non_text_symbol_font(name))
        .collect();
    names.sort_by(|a, b| {
        a.to_ascii_lowercase()
            .cmp(&b.to_ascii_lowercase())
            .then_with(|| a.cmp(b))
    });
    names.dedup();
    names
}

/// Picks up to 6 crisp, installed quick-pick UI font presets from `available` spanning geometric
/// sans, condensed HUD, and monospace families.
pub fn curated_installed_ui_fonts(available: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(6);
    for candidate in CURATED_UI_FONT_CANDIDATES {
        if let Some(exact) = available.iter().find(|f| f.as_str() == *candidate) {
            out.push(exact.clone());
            if out.len() >= 6 {
                break;
            }
        }
    }
    out
}

/// Resolves a configured UI font family safely against the installed system font list so an
/// uninstalled or manually edited family in `companion.json` never crashes GPUI text layout.
///
/// Returns `(gpui_font_family, is_missing_fallback)`:
/// - `configured == None` -> `(".SystemUIFont", false)`
/// - `available == Some(list)` with `!list.is_empty()` -> exact match `(name, false)` or safe
///   fallback `(".SystemUIFont", true)`
/// - `available == Some([])` (headless `TestTextSystem` stub) -> `(".SystemUIFont", false)`
/// - `available == None` (not yet enumerated) -> `(".SystemUIFont", false)`
pub fn resolve_active_ui_font(
    configured: Option<&str>,
    available: Option<&[String]>,
) -> (SharedString, bool) {
    let Some(clean) = configured.and_then(sanitize_font_family) else {
        return (SharedString::from(SYSTEM_UI_FONT_FAMILY), false);
    };
    if is_non_text_symbol_font(&clean) {
        // Astra R6 M1: signal fallback=true so excluded symbol fonts never render as an active
        // custom pill and transparently report fallback to System UI!
        return (SharedString::from(SYSTEM_UI_FONT_FAMILY), true);
    }
    match available {
        Some(list) if !list.is_empty() => {
            if list.iter().any(|f| f == &clean) {
                (SharedString::from(clean), false)
            } else {
                (SharedString::from(SYSTEM_UI_FONT_FAMILY), true)
            }
        }
        _ => (SharedString::from(SYSTEM_UI_FONT_FAMILY), false),
    }
}

/// Applies the resolved UI font family directly onto GPUI Kit's global `Theme` and syncs the
/// `gpui-base` projection (`BaseTheme.tokens.typography.sans`) so every widget stays in step.
pub fn apply_ui_font_to_gpui_theme(ui_font_family: &SharedString, cx: &mut App) {
    Theme::global_mut(cx).font_family = ui_font_family.clone();
    Theme::sync_base(cx);
}

/// Selectable visual themes matching `docs/SIDEBAR_DESIGN_SPEC.md` §2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeId {
    #[default]
    SwitchboardObsidian,
    DraftingVellum,
    AmberConstellation,
    DaylightTelemetry,
}

impl ThemeId {
    pub const ALL: [Self; 4] = [
        Self::SwitchboardObsidian,
        Self::DraftingVellum,
        Self::AmberConstellation,
        Self::DaylightTelemetry,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::SwitchboardObsidian => "Switchboard Obsidian",
            Self::DraftingVellum => "Drafting Vellum",
            Self::AmberConstellation => "Amber Constellation",
            Self::DaylightTelemetry => "Daylight Telemetry",
        }
    }

    pub const fn is_dark(self) -> bool {
        matches!(self, Self::SwitchboardObsidian | Self::AmberConstellation)
    }

    /// Synchronizes GPUI Kit's global component `Theme` (`ThemeMode`, resolved UI `font_family`,
    /// and opaque WCAG-verified resting/hover/active button, input, and text tokens) with this
    /// Switchboard palette.
    pub fn apply_gpui_theme(self, ui_font_family: &SharedString, cx: &mut App) {
        let mode = if self.is_dark() {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        };
        Theme::change(mode, None, cx);
        let p = self.palette();
        let theme = Theme::global_mut(cx);
        theme.font_family = ui_font_family.clone();
        theme.colors.background = rgb(p.bg).into();
        theme.colors.foreground = rgb(p.text).into();
        theme.colors.border = rgb(p.border).into();
        theme.colors.input = rgb(p.border).into();
        theme.colors.muted = rgb(p.surface_elevated).into();
        theme.colors.muted_foreground = rgb(p.muted).into();
        theme.colors.accent = rgb(p.surface_elevated).into();
        theme.colors.accent_foreground = rgb(p.text).into();
        theme.colors.secondary = rgb(p.surface_elevated).into();
        theme.colors.secondary_hover = rgb(p.secondary_hover).into();
        theme.colors.secondary_active = rgb(p.secondary_active).into();
        theme.colors.secondary_foreground = rgb(p.text).into();
        theme.colors.button = rgb(p.surface_elevated).into();
        theme.colors.button_hover = rgb(p.secondary_hover).into();
        theme.colors.button_active = rgb(p.secondary_active).into();
        theme.colors.button_foreground = rgb(p.text).into();
        theme.colors.primary = rgb(p.accent).into();
        theme.colors.primary_hover = rgb(p.accent_hover).into();
        theme.colors.primary_active = rgb(p.accent_active).into();
        theme.colors.primary_foreground = rgb(p.badge_text_on_accent).into();
        theme.colors.button_primary = rgb(p.accent).into();
        theme.colors.button_primary_hover = rgb(p.accent_hover).into();
        theme.colors.button_primary_active = rgb(p.accent_active).into();
        theme.colors.button_primary_foreground = rgb(p.badge_text_on_accent).into();
        let danger_fg = if p.is_dark { 0x0B_0E_11 } else { 0xFF_FF_FF };
        theme.colors.danger = rgb(p.urgent).into();
        theme.colors.danger_hover = rgb(p.urgent_hover).into();
        theme.colors.danger_active = rgb(p.urgent_active).into();
        theme.colors.danger_foreground = rgb(danger_fg).into();
        theme.colors.button_danger = rgb(p.urgent).into();
        theme.colors.button_danger_hover = rgb(p.urgent_hover).into();
        theme.colors.button_danger_active = rgb(p.urgent_active).into();
        theme.colors.button_danger_foreground = rgb(danger_fg).into();
        theme.colors.ring = rgb(p.accent).into();
        theme.colors.caret = rgb(p.accent).into();
        theme.colors.popover = rgb(p.surface).into();
        theme.colors.popover_foreground = rgb(p.text).into();
        theme.tokens = ThemeTokens::from(theme.colors);
        Theme::sync_base(cx);
    }

    #[allow(clippy::too_many_lines)]
    pub const fn palette(self) -> ThemePalette {
        match self {
            Self::SwitchboardObsidian => ThemePalette {
                id: self,
                is_dark: true,
                bg: 0x0B_0E_11,
                surface: 0x12_17_1D,
                surface_elevated: 0x18_20_28,
                secondary_hover: 0x20_2B_36,
                secondary_active: 0x27_34_41,
                border: 0x24_30_3B,
                text: 0xE6_ED_F3,
                muted: 0x8A_9B_A8,
                accent: 0x38_E8_B0,
                accent_hover: 0x52_EE_BC,
                accent_active: 0x29_CC_99,
                accent_text: 0x38_E8_B0,
                attention: 0xF5_A6_23,
                attention_text: 0xF5_A6_23,
                urgent: 0xF0_5A_5A,
                urgent_hover: 0xF4_73_73,
                urgent_active: 0xE0_48_48,
                urgent_text: 0xF0_5A_5A,
                reply: 0x58_B4_FF,
                reply_text: 0x58_B4_FF,
                badge_text_on_accent: 0x0B_0E_11,
            },
            Self::DraftingVellum => ThemePalette {
                id: self,
                is_dark: false,
                bg: 0xF4_F5_F2,
                surface: 0xFF_FF_FF,
                surface_elevated: 0xEA_EC_E7,
                secondary_hover: 0xDE_E2_DA,
                secondary_active: 0xD1_D6_CC,
                border: 0xD0_D5_CC,
                text: 0x0014_1916,
                muted: 0x4E_59_52,
                // Opaque darkened emerald states so Resting (5.38:1), Hover (6.89:1), and Pressed
                // (8.94:1) all exceed WCAG AA 4.5:1 against `#FFFFFF` (`Astra M11`).
                accent: 0x13_7A_47,
                accent_hover: 0x0F_66_3B,
                accent_active: 0x0B_52_2F,
                accent_text: 0x11_6B_3D,
                attention: 0xC9_7A_10,
                attention_text: 0x8F_4B_00,
                urgent: 0xB4_23_23,
                urgent_hover: 0x98_1C_1C,
                urgent_active: 0x007D_1616,
                urgent_text: 0xB4_23_23,
                reply: 0x15_57_9C,
                reply_text: 0x15_57_9C,
                badge_text_on_accent: 0xFF_FF_FF,
            },
            Self::AmberConstellation => ThemePalette {
                id: self,
                is_dark: true,
                bg: 0x10_0E_0C,
                surface: 0x19_16_13,
                surface_elevated: 0x22_1E_19,
                secondary_hover: 0x2C_26_20,
                secondary_active: 0x36_2F_27,
                border: 0x33_2B_24,
                text: 0xF0_EA_E2,
                muted: 0xA3_96_88,
                accent: 0xF2_99_4A,
                accent_hover: 0xF6_AC_68,
                accent_active: 0xDF_84_34,
                accent_text: 0xF2_99_4A,
                attention: 0xF5_C4_51,
                attention_text: 0xF5_C4_51,
                urgent: 0xE0_5A_47,
                urgent_hover: 0xED_7D_6D,
                urgent_active: 0xE2_67_55,
                urgent_text: 0xE0_5A_47,
                reply: 0x7C_C4_B8,
                reply_text: 0x7C_C4_B8,
                badge_text_on_accent: 0x10_0E_0C,
            },
            Self::DaylightTelemetry => ThemePalette {
                id: self,
                is_dark: false,
                bg: 0xFA_FA_FB,
                surface: 0xFF_FF_FF,
                surface_elevated: 0xEC_EF_F3,
                secondary_hover: 0xE0_E5_EC,
                secondary_active: 0xD2_D9_E3,
                border: 0xD5_DC_E4,
                text: 0x11_18_27,
                muted: 0x4B_58_68,
                accent: 0x25_63_EB,
                accent_hover: 0x1D_4E_D8,
                accent_active: 0x1E_40_AF,
                accent_text: 0x1D_4E_D8,
                attention: 0xB4_53_09,
                attention_text: 0x92_40_0E,
                urgent: 0xB9_1C_1C,
                urgent_hover: 0x99_1B_1B,
                urgent_active: 0x7F_1D_1D,
                urgent_text: 0xB9_1C_1C,
                reply: 0x0A_66_5F,
                reply_text: 0x0A_66_5F,
                badge_text_on_accent: 0xFF_FF_FF,
            },
        }
    }
}

/// Concrete RGB hex tokens for one Companion theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemePalette {
    pub id: ThemeId,
    pub is_dark: bool,
    pub bg: u32,
    pub surface: u32,
    pub surface_elevated: u32,
    pub secondary_hover: u32,
    pub secondary_active: u32,
    pub border: u32,
    pub text: u32,
    pub muted: u32,
    pub accent: u32,
    pub accent_hover: u32,
    pub accent_active: u32,
    pub accent_text: u32,
    pub attention: u32,
    pub attention_text: u32,
    pub urgent: u32,
    pub urgent_hover: u32,
    pub urgent_active: u32,
    pub urgent_text: u32,
    pub reply: u32,
    pub reply_text: u32,
    pub badge_text_on_accent: u32,
}

impl ThemePalette {
    pub fn hsla(hex: u32, alpha: f32) -> Hsla {
        let mut c: Hsla = rgb(hex).into();
        c.a = alpha;
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relative_luminance(hex: u32) -> f64 {
        let comp = |shift: u32| -> f64 {
            let v = f64::from((hex >> shift) & 0xFF) / 255.0;
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * comp(16) + 0.7152 * comp(8) + 0.0722 * comp(0)
    }

    fn contrast_ratio(fg: u32, bg: u32) -> f64 {
        let l1 = relative_luminance(fg);
        let l2 = relative_luminance(bg);
        let (hi, lo) = if l1 > l2 { (l1, l2) } else { (l2, l1) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn ui_font_resolution_picks_installed_presets_and_falls_back_safely() {
        let installed: Vec<String> = vec![
            "Avenir Next",
            "CommitMono Nerd Font",
            "DIN Alternate",
            "GeistMono Nerd Font",
            "Helvetica Neue",
            "Iosevka Nerd Font",
            "Menlo",
            "SF Mono",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let curated = curated_installed_ui_fonts(&installed);
        assert_eq!(
            curated,
            vec![
                "Avenir Next",
                "DIN Alternate",
                "Helvetica Neue",
                "GeistMono Nerd Font",
                "CommitMono Nerd Font",
                "Iosevka Nerd Font",
            ]
        );

        assert_eq!(
            resolve_active_ui_font(None, Some(&installed)),
            (SharedString::from(SYSTEM_UI_FONT_FAMILY), false)
        );
        assert_eq!(
            resolve_active_ui_font(Some("DIN Alternate"), Some(&installed)),
            (SharedString::from("DIN Alternate"), false)
        );
        assert_eq!(
            resolve_active_ui_font(Some("Uninstalled Custom Font"), Some(&installed)),
            (SharedString::from(SYSTEM_UI_FONT_FAMILY), true)
        );
        // Astra M1: symbol/pictogram fonts are rejected and transparently flag fallback=true!
        for bad_sym in [
            "Webdings",
            "Wingdings",
            "Wingdings 2",
            "Wingdings 3",
            "Zapf Dingbats",
            "Apple Braille",
        ] {
            assert!(is_non_text_symbol_font(bad_sym));
            assert_eq!(
                resolve_active_ui_font(Some(bad_sym), Some(&installed)),
                (SharedString::from(SYSTEM_UI_FONT_FAMILY), true)
            );
        }
        // Headless test text system with empty font list never crashes or flags missing.
        assert_eq!(
            resolve_active_ui_font(Some("DIN Alternate"), Some(&[])),
            (SharedString::from(SYSTEM_UI_FONT_FAMILY), false)
        );
    }

    #[test]
    fn all_four_themes_meet_wcag_aa_text_and_interactive_button_contrast() {
        for id in ThemeId::ALL {
            let p = id.palette();
            for surface in [p.bg, p.surface, p.surface_elevated] {
                for (name, fg) in [
                    ("text", p.text),
                    ("muted_and_offline_canvas_label", p.muted),
                    ("accent_text", p.accent_text),
                    ("attention_text", p.attention_text),
                    ("urgent_text", p.urgent_text),
                    ("reply_text", p.reply_text),
                ] {
                    let ratio = contrast_ratio(fg, surface);
                    assert!(
                        ratio >= 4.5,
                        "theme `{}` token `{name}` ({fg:#08x}) on surface ({surface:#08x}) has contrast {ratio:.2}:1 < 4.5:1",
                        id.label()
                    );
                }
            }
            // Verify resting, hover, AND pressed/active states of primary, danger, and secondary
            // buttons across all 4 themes (`Astra M11`).
            for (state_name, bg) in [
                ("primary_rest", p.accent),
                ("primary_hover", p.accent_hover),
                ("primary_active", p.accent_active),
            ] {
                let ratio = contrast_ratio(p.badge_text_on_accent, bg);
                assert!(
                    ratio >= 4.5,
                    "theme `{}` {state_name} ({:#08x} on {bg:#08x}) has contrast {ratio:.2}:1 < 4.5:1",
                    id.label(),
                    p.badge_text_on_accent
                );
            }
            let danger_fg = if p.is_dark { 0x0B_0E_11 } else { 0xFF_FF_FF };
            for (state_name, bg) in [
                ("danger_rest", p.urgent),
                ("danger_hover", p.urgent_hover),
                ("danger_active", p.urgent_active),
            ] {
                let ratio = contrast_ratio(danger_fg, bg);
                assert!(
                    ratio >= 4.5,
                    "theme `{}` {state_name} ({danger_fg:#08x} on {bg:#08x}) has contrast {ratio:.2}:1 < 4.5:1",
                    id.label()
                );
            }
            for (state_name, bg) in [
                ("secondary_rest", p.surface_elevated),
                ("secondary_hover", p.secondary_hover),
                ("secondary_active", p.secondary_active),
            ] {
                let ratio = contrast_ratio(p.text, bg);
                assert!(
                    ratio >= 4.5,
                    "theme `{}` {state_name} ({:#08x} on {bg:#08x}) has contrast {ratio:.2}:1 < 4.5:1",
                    id.label(),
                    p.text
                );
            }
        }
    }
}
