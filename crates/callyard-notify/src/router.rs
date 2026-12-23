//! Human alert routing policy (`callyard alert [--urgent]`, `M4-02`, `ADR-0011`, `H5`, `M1`):
//! - Normal alerts: capable host (`cmux 2`) -> Focus-respecting OS normal notification
//!   (`/usr/bin/osascript` via pure `argv`). NEVER routes through the Focus-allowed
//!   `dev.callyard.notifier` app so normal alerts always respect macOS Focus!
//! - Urgent alerts: `CallyardNotifier.app` (`dev.callyard.notifier`, Focus Allowed App) with
//!   `.timeSensitive` + configured `alerts.urgent_sound` + opt-in paired audio fallback.
//!   On definite `Unavailable` / `Rejected` failure, falls back to Focus-respecting plain OS
//!   notification; on `Uncertain` (timeout/ambiguous), NEVER auto-resubmits!
//! - Quiet hours: silences sound, disables paired audio fallback, downgrades `Urgent -> Normal`,
//!   and routes through Focus-respecting silent OS notification.

use std::path::PathBuf;

use callyard_hosts::{HostSurfaceLocation, NotifyNormalOutcome, TerminalHost};
use serde::{Deserialize, Serialize};

use crate::{
    AlertSoundPolicy, AlertUrgency, BasicAlert, NotifierBackend, NotifyDispatchOutcome, RichAlert,
};

/// Input payload for routing a single human alert after policy checks (ACL, mute, coalesce, cap).
#[derive(Debug, Clone)]
pub struct RoutedAlertRequest {
    pub alert_id: String,
    pub sender_name: String,
    pub title: String,
    pub body: String,
    pub urgency: AlertUrgency,
    pub configured_urgent_sound: AlertSoundPolicy,
    pub paired_audio_fallback_opt_in: bool,
    pub quiet_hours_active: bool,
    pub focus_bin: Option<PathBuf>,
    pub focus_runtime_dir: Option<PathBuf>,
    pub resume_cmd: Option<String>,
    pub host_surface: Option<HostSurfaceLocation>,
}

/// Structured outcome of routing a human alert.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutedAlertOutcome {
    pub route_taken: String,
    pub delivered: bool,
    #[serde(default)]
    pub uncertain: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed_reason: Option<String>,
    pub effective_urgency: AlertUrgency,
    pub effective_sound: AlertSoundPolicy,
    pub paired_audio_fallback_used: bool,
    pub quiet_hours_silenced: bool,
    pub fallback_reason: Option<String>,
}

/// Routes a human alert strictly according to `M4-02`, `ADR-0011`, `H5`, and `M1`:
/// 1. **Quiet hours active:** silence sound (`AlertSoundPolicy::Silent`), disable paired audio
///    fallback, downgrade `Urgent -> Normal`, and dispatch via Focus-respecting silent OS
///    notification (`send_os_normal_fallback`) without touching `dev.callyard.notifier`.
/// 2. **Normal alert (non-urgent):** try `host.notify_normal(...)` on capable host (`cmux 2`)
///    -> on `FallbackRequired` (`rex`, `tmux`, `plain`) or error, dispatch via Focus-respecting
///    `send_os_normal_fallback` (NEVER routing normal alerts through Focus-allowed `dev.callyard.notifier`).
/// 3. **Urgent alert (outside quiet hours):** skip `cmux notify` and dispatch directly via
///    `notifier.send_rich_alert(...)` (`dev.callyard.notifier`, Focus Allowed App).
///    - `Submitted`: confirmed delivered.
///    - `Uncertain`: NEVER auto-resubmit to fallback (`H5`); record `swift_notifier:uncertain`.
///    - `Unavailable` / `Rejected`: definite pre-delivery failure -> try Focus-respecting
///      `send_os_normal_fallback`; if that also fails, set `delivered = false` and non-null
///      `suppressed_reason` so failed dispatches never consume coalesce or 3/min urgent cap!
#[allow(clippy::too_many_lines)]
pub fn route_human_alert(
    req: &RoutedAlertRequest,
    host: Option<&dyn TerminalHost>,
    notifier: &dyn NotifierBackend,
) -> RoutedAlertOutcome {
    let quiet_silenced = req.quiet_hours_active;
    let effective_urgency = if quiet_silenced {
        AlertUrgency::Normal
    } else {
        req.urgency
    };
    let effective_sound = if quiet_silenced {
        AlertSoundPolicy::Silent
    } else {
        match effective_urgency {
            AlertUrgency::Normal => AlertSoundPolicy::SystemDefault,
            AlertUrgency::Urgent => req.configured_urgent_sound.clone(),
        }
    };
    let paired_audio_fallback = !quiet_silenced
        && effective_urgency == AlertUrgency::Urgent
        && req.paired_audio_fallback_opt_in;

    let basic_normal = BasicAlert {
        alert_id: req.alert_id.clone(),
        title: req.title.clone(),
        body: req.body.clone(),
        urgency: AlertUrgency::Normal,
        sound: effective_sound.clone(),
    };

    // 1. Quiet hours OR normal alerts: NEVER touch Focus-allowed `dev.callyard.notifier` (`ADR-0011`, `M1`).
    if quiet_silenced || effective_urgency == AlertUrgency::Normal {
        let mut host_fallback_reason: Option<String> = None;
        if !quiet_silenced && let (Some(h), Some(surf)) = (host, req.host_surface.as_ref()) {
            match h.notify_normal(surf, &req.title, &req.body) {
                Ok(NotifyNormalOutcome::Delivered) => {
                    return RoutedAlertOutcome {
                        route_taken: format!("host:{}", surf.host_kind.as_str()),
                        delivered: true,
                        uncertain: false,
                        suppressed_reason: None,
                        effective_urgency,
                        effective_sound,
                        paired_audio_fallback_used: false,
                        quiet_hours_silenced: quiet_silenced,
                        fallback_reason: None,
                    };
                }
                Ok(NotifyNormalOutcome::FallbackRequired { reason }) => {
                    host_fallback_reason = Some(reason);
                }
                Err(err) => {
                    host_fallback_reason = Some(err.to_string());
                }
            }
        }

        return match notifier.send_os_normal_fallback(&basic_normal) {
            NotifyDispatchOutcome::Submitted { route, .. } => RoutedAlertOutcome {
                route_taken: route,
                delivered: true,
                uncertain: false,
                suppressed_reason: None,
                effective_urgency,
                effective_sound,
                paired_audio_fallback_used: false,
                quiet_hours_silenced: quiet_silenced,
                fallback_reason: host_fallback_reason,
            },
            NotifyDispatchOutcome::Uncertain { reason } => RoutedAlertOutcome {
                route_taken: "os_fallback:uncertain".to_string(),
                delivered: false,
                uncertain: true,
                suppressed_reason: None,
                effective_urgency,
                effective_sound,
                paired_audio_fallback_used: false,
                quiet_hours_silenced: quiet_silenced,
                fallback_reason: Some(reason),
            },
            NotifyDispatchOutcome::Unavailable { reason } => RoutedAlertOutcome {
                route_taken: "notifier_unavailable".to_string(),
                delivered: false,
                uncertain: false,
                suppressed_reason: Some("notifier_unavailable".to_string()),
                effective_urgency,
                effective_sound,
                paired_audio_fallback_used: false,
                quiet_hours_silenced: quiet_silenced,
                fallback_reason: Some(reason),
            },
            NotifyDispatchOutcome::Rejected { reason } => RoutedAlertOutcome {
                route_taken: "delivery_failed".to_string(),
                delivered: false,
                uncertain: false,
                suppressed_reason: Some("delivery_failed".to_string()),
                effective_urgency,
                effective_sound,
                paired_audio_fallback_used: false,
                quiet_hours_silenced: quiet_silenced,
                fallback_reason: Some(reason),
            },
        };
    }

    // 2. Urgent alerts (outside quiet hours): dispatch via `CallyardNotifier.app` (`dev.callyard.notifier`).
    let rich = RichAlert {
        alert_id: req.alert_id.clone(),
        title: req.title.clone(),
        body: req.body.clone(),
        urgency: AlertUrgency::Urgent,
        sound: effective_sound.clone(),
        paired_audio_fallback,
        focus_bin: req.focus_bin.clone(),
        focus_runtime_dir: req.focus_runtime_dir.clone(),
        resume_cmd: req.resume_cmd.clone(),
    };
    match notifier.send_rich_alert(&rich) {
        NotifyDispatchOutcome::Submitted { route, .. } => RoutedAlertOutcome {
            route_taken: route,
            delivered: true,
            uncertain: false,
            suppressed_reason: None,
            effective_urgency,
            effective_sound,
            paired_audio_fallback_used: paired_audio_fallback,
            quiet_hours_silenced: false,
            fallback_reason: None,
        },
        NotifyDispatchOutcome::Uncertain { reason } => RoutedAlertOutcome {
            // Ambiguous Swift submission: NEVER auto-resubmit (`H5`)!
            route_taken: "swift_notifier:uncertain".to_string(),
            delivered: false,
            uncertain: true,
            suppressed_reason: None,
            effective_urgency,
            effective_sound,
            paired_audio_fallback_used: false,
            quiet_hours_silenced: false,
            fallback_reason: Some(reason),
        },
        NotifyDispatchOutcome::Unavailable { reason }
        | NotifyDispatchOutcome::Rejected { reason } => {
            // Definite pre-delivery failure: fall back ONCE to Focus-respecting plain OS notification (`H5`).
            match notifier.send_os_normal_fallback(&basic_normal) {
                NotifyDispatchOutcome::Submitted { route, .. } => RoutedAlertOutcome {
                    route_taken: route,
                    delivered: true,
                    uncertain: false,
                    suppressed_reason: None,
                    effective_urgency: AlertUrgency::Normal,
                    effective_sound: AlertSoundPolicy::SystemDefault,
                    paired_audio_fallback_used: false,
                    quiet_hours_silenced: false,
                    fallback_reason: Some(reason),
                },
                NotifyDispatchOutcome::Uncertain { reason: fb_reason } => RoutedAlertOutcome {
                    route_taken: "os_fallback:uncertain".to_string(),
                    delivered: false,
                    uncertain: true,
                    suppressed_reason: None,
                    effective_urgency,
                    effective_sound,
                    paired_audio_fallback_used: false,
                    quiet_hours_silenced: false,
                    fallback_reason: Some(format!("{reason}; fallback: {fb_reason}")),
                },
                NotifyDispatchOutcome::Unavailable { reason: fb_reason } => RoutedAlertOutcome {
                    route_taken: "notifier_unavailable".to_string(),
                    delivered: false,
                    uncertain: false,
                    suppressed_reason: Some("notifier_unavailable".to_string()),
                    effective_urgency,
                    effective_sound,
                    paired_audio_fallback_used: false,
                    quiet_hours_silenced: false,
                    fallback_reason: Some(format!("{reason}; fallback: {fb_reason}")),
                },
                NotifyDispatchOutcome::Rejected { reason: fb_reason } => RoutedAlertOutcome {
                    route_taken: "delivery_failed".to_string(),
                    delivered: false,
                    uncertain: false,
                    suppressed_reason: Some("delivery_failed".to_string()),
                    effective_urgency,
                    effective_sound,
                    paired_audio_fallback_used: false,
                    quiet_hours_silenced: false,
                    fallback_reason: Some(format!("{reason}; fallback: {fb_reason}")),
                },
            }
        }
    }
}
