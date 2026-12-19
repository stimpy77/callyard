//! Human notification routing, mute, quiet hours, urgent ACLs, and click-to-focus.
//!
//! Backed by `adapters/swift-notifier` (`CallyardNotifier.app`) on macOS (Milestone M4)
//! and freedesktop / Windows Toast backends in Milestone M7.

/// Alert urgency levels supported by `callyard alert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlertUrgency {
    Normal,
    Urgent,
}
