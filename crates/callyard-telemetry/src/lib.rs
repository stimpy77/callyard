//! Optional OpenTelemetry exporter (Milestone M6).
//!
//! Off by default; strictly omits message bodies, descriptions, and resume notes
//! unless explicitly enabled by the operator.

/// Telemetry export configuration defaults (strictly opt-in).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TelemetryPolicy {
    pub enabled: bool,
    pub allow_message_bodies: bool,
}
