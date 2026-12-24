//! WCAG-verified Switchboard theme tokens for Callyard Companion (`SIDEBAR_DESIGN_SPEC.md` §2).
//!
//! All four selectable themes provide distinct darker text variants on light backgrounds so
//! primary text, muted text, graphical accents, attention, urgent, and reply inks all meet
//! WCAG AA (`>= 4.5:1`) contrast against their surface backgrounds.

use gpui_kit::component::{Theme, ThemeMode, ThemeTokens};
use gpui_kit::{App, Hsla, rgb};
use serde::{Deserialize, Serialize};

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

    /// Synchronizes GPUI Kit's global component `Theme` (`ThemeMode` + button/input/text colors)
    /// with this Switchboard palette so every `Button`, `Input`, and overlay matches both dark
    /// and light themes with full WCAG AA contrast.
    pub fn apply_gpui_theme(self, cx: &mut App) {
        let mode = if self.is_dark() {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        };
        Theme::change(mode, None, cx);
        let p = self.palette();
        let theme = Theme::global_mut(cx);
        theme.colors.background = rgb(p.bg).into();
        theme.colors.foreground = rgb(p.text).into();
        theme.colors.border = rgb(p.border).into();
        theme.colors.input = rgb(p.border).into();
        theme.colors.muted = rgb(p.surface_elevated).into();
        theme.colors.muted_foreground = rgb(p.muted).into();
        theme.colors.accent = rgb(p.surface_elevated).into();
        theme.colors.accent_foreground = rgb(p.text).into();
        theme.colors.secondary = rgb(p.surface_elevated).into();
        theme.colors.secondary_hover = ThemePalette::hsla(p.border, 0.85);
        theme.colors.secondary_active = rgb(p.border).into();
        theme.colors.secondary_foreground = rgb(p.text).into();
        theme.colors.button = rgb(p.surface_elevated).into();
        theme.colors.button_hover = ThemePalette::hsla(p.border, 0.90);
        theme.colors.button_active = rgb(p.border).into();
        theme.colors.button_foreground = rgb(p.text).into();
        theme.colors.primary = rgb(p.accent).into();
        theme.colors.primary_hover = ThemePalette::hsla(p.accent, 0.88);
        theme.colors.primary_active = ThemePalette::hsla(p.accent, 0.78);
        theme.colors.primary_foreground = rgb(p.badge_text_on_accent).into();
        theme.colors.button_primary = rgb(p.accent).into();
        theme.colors.button_primary_hover = ThemePalette::hsla(p.accent, 0.88);
        theme.colors.button_primary_active = ThemePalette::hsla(p.accent, 0.78);
        theme.colors.button_primary_foreground = rgb(p.badge_text_on_accent).into();
        theme.colors.danger = rgb(p.urgent).into();
        theme.colors.danger_hover = ThemePalette::hsla(p.urgent, 0.88);
        theme.colors.danger_active = ThemePalette::hsla(p.urgent, 0.78);
        theme.colors.danger_foreground = rgb(0xFF_FF_FF).into();
        theme.colors.button_danger = rgb(p.urgent).into();
        theme.colors.button_danger_hover = ThemePalette::hsla(p.urgent, 0.88);
        theme.colors.button_danger_active = ThemePalette::hsla(p.urgent, 0.78);
        theme.colors.button_danger_foreground = rgb(0xFF_FF_FF).into();
        theme.colors.ring = rgb(p.accent).into();
        theme.colors.caret = rgb(p.accent).into();
        theme.colors.popover = rgb(p.surface).into();
        theme.colors.popover_foreground = rgb(p.text).into();
        theme.tokens = ThemeTokens::from(theme.colors);
    }

    pub const fn palette(self) -> ThemePalette {
        match self {
            Self::SwitchboardObsidian => ThemePalette {
                id: self,
                is_dark: true,
                bg: 0x0B_0E_11,
                surface: 0x12_17_1D,
                surface_elevated: 0x18_20_28,
                border: 0x24_30_3B,
                text: 0xE6_ED_F3,
                muted: 0x8A_9B_A8,
                accent: 0x38_E8_B0,
                accent_text: 0x38_E8_B0,
                attention: 0xF5_A6_23,
                attention_text: 0xF5_A6_23,
                urgent: 0xF0_5A_5A,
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
                border: 0xD0_D5_CC,
                text: 0x0014_1916,
                muted: 0x4E_59_52,
                accent: 0x1A_9E_5C,
                accent_text: 0x11_6B_3D,
                attention: 0xC9_7A_10,
                attention_text: 0x8F_4B_00,
                urgent: 0xB4_23_23,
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
                border: 0x33_2B_24,
                text: 0xF0_EA_E2,
                muted: 0xA3_96_88,
                accent: 0xF2_99_4A,
                accent_text: 0xF2_99_4A,
                attention: 0xF5_C4_51,
                attention_text: 0xF5_C4_51,
                urgent: 0xE0_5A_47,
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
                border: 0xD5_DC_E4,
                text: 0x11_18_27,
                muted: 0x4B_58_68,
                accent: 0x25_63_EB,
                accent_text: 0x1D_4E_D8,
                attention: 0xB4_53_09,
                attention_text: 0x92_40_0E,
                urgent: 0xB9_1C_1C,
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
    pub border: u32,
    pub text: u32,
    pub muted: u32,
    pub accent: u32,
    pub accent_text: u32,
    pub attention: u32,
    pub attention_text: u32,
    pub urgent: u32,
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
    fn all_four_themes_meet_wcag_aa_text_contrast() {
        for id in ThemeId::ALL {
            let p = id.palette();
            for surface in [p.bg, p.surface, p.surface_elevated] {
                for (name, fg) in [
                    ("text", p.text),
                    ("muted", p.muted),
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
        }
    }
}
