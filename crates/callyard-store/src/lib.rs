//! Durable SQLite storage layer (`WAL`, `synchronous=FULL`, transactional migrations).
//!
//! Only `callyard daemon` opens the database file. Implemented in Milestone M2a/M2b.

/// Schema version placeholder incremented when M2 migrations land.
pub const TARGET_SCHEMA_VERSION: u32 = 1;
