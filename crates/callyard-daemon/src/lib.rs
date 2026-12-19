//! Per-user Callyard broker daemon.
//!
//! Owns the Unix domain socket server, Operator Authority Gate, registry, mailbox,
//! crash-safe commit-before-I/O delivery worker, `brb` orchestrator, and event stream.
//! Implemented in Milestone M2a/M2b (extended in M3, M4, M6).

use callyard_protocol::PROTOCOL_VERSION;

/// Returns the wire protocol version served by this daemon build.
pub const fn served_protocol_version() -> u16 {
    PROTOCOL_VERSION
}
