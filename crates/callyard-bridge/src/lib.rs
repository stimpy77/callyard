//! Cross-machine federation bridges (Milestone M7b LAN paired bridge & M7d A2A Internet bridge).
//!
//! Version 1 (`M0`–`M6`) opens zero network ports.

/// Federation transport modes introduced in Milestone M7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BridgeTransport {
    LanPaired,
    A2aInternet,
}
