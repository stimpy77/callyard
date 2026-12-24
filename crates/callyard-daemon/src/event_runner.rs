//! Safe non-shell `execve` event command runner and authorized operator live event stream hub
//! (`ADR-0004`, `Codex #7`, `M2b-05`, hardened for `H1`, `M4`, `M8`).
//!
//! Security & backpressure invariants:
//! - Event commands are operator-only (configured strictly from verified outside terminals,
//!   never callable by agents even in bounded `yolo` mode).
//! - Direct `execve` (`Command::new(&canonical_exe).args(&spec.args)`) with `env_clear()` +
//!   minimal environment + canonical trusted `cwd`; event JSON is passed strictly on `stdin`
//!   via a dedicated writer thread under the timeout deadline (never deadlocks pipe buffers!),
//!   NEVER interpolated into shell strings!
//! - Path trust (`M8`): canonicalizes `executable` and `cwd`, rejects `/tmp`/`/var/tmp`/
//!   `/var/folders/.../T/` executables, requires root or current-user ownership with zero
//!   group/world write bits on the executable and zero writable ancestor directories, and pins
//!   the executable's SHA-256 digest checked immediately before every `execve`.
//! - Process-group termination (`H1`): ALWAYS kills the entire child process group (`-pgid`)
//!   after exit or timeout so backgrounded grandchildren can never wedge stdout/stderr pipes
//!   or leak orphans, and bounds helper thread joins cleanly.
//! - [`EventStreamHub`] serializes `event_log` append + live publish under ONE shared lock
//!   (`M4`) so sequence numbers are strictly monotonic across all subscribers (including
//!   `event_cmd_*` audit entries!), with bounded per-subscriber ring buffers emitting explicit
//!   [`EventStreamPacket::Gap`] notifications without ever blocking publishers!

use std::collections::VecDeque;
use std::env;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use callyard_protocol::{
    EventCmdPolicy, EventCommandSpec, EventLogEntry, EventStreamPacket, sanitize_inline_text,
    sha256_hex,
};
use callyard_store::Store;

use crate::sys::{current_euid, now_epoch_secs};

/// Maximum concurrent child processes allowed by [`EventCommandRunner`].
pub const MAX_CONCURRENT_EVENT_CMDS: usize = 4;

/// Maximum queued event command jobs before applying backpressure (drop/skip with audit log).
pub const MAX_EVENT_CMD_QUEUE: usize = 128;

/// Maximum retry attempts when `EventCmdPolicy::Retry` is configured.
pub const MAX_EVENT_CMD_RETRIES: usize = 2;

/// Environment variable guarding against recursive event-command invocation loops.
pub const EVENT_RUNNER_DEPTH_ENV: &str = "CALLYARD_EVENT_RUNNER_DEPTH";

/// Default bounded per-subscriber buffer size for [`EventStreamHub`] (`ADR-0012` §8: 512).
pub const DEFAULT_EVENT_STREAM_CAPACITY: usize = 512;

/// Validated canonical event kind, paths, and pinned SHA-256 digest for an operator event command (`M8`, `R2-M3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEventCommand {
    pub canonical_event_kind: String,
    pub canonical_executable: PathBuf,
    pub canonical_cwd: PathBuf,
    pub executable_sha256: String,
}

/// Canonical event names accepted by `callyard event-cmd add` (`R2-M3`).
pub const CANONICAL_EVENT_CMD_KINDS: &[&str] = &[
    "member_joined",
    "member_reclaimed",
    "member_left",
    "member_renamed",
    "member_described",
    "subscription_added",
    "subscription_removed",
    "yard_paused",
    "yard_resumed",
    "message_sent",
    "message_replied",
    "session_ended",
    "guardrails_changed",
    "retention_days_changed",
];

/// Normalizes operator event-command kinds to canonical broker event names (`R2-M3`),
/// rejecting internal `event_cmd_*` audit kinds (recursion guard) and unknown names.
pub fn normalize_event_cmd_kind(raw: &str) -> Result<&'static str, String> {
    let kind = raw.trim().to_ascii_lowercase();
    if kind.is_empty() || kind.len() > 64 {
        return Err("event_kind must be 1..=64 characters".to_string());
    }
    if kind.starts_with("event_cmd_") {
        return Err(
            "event commands cannot subscribe to internal `event_cmd_*` audit events (recursion guard)"
                .to_string(),
        );
    }
    match kind.as_str() {
        "member_joined" | "join" => Ok("member_joined"),
        "member_reclaimed" | "reclaim" => Ok("member_reclaimed"),
        "member_left" | "leave" => Ok("member_left"),
        "member_renamed" | "rename" => Ok("member_renamed"),
        "member_described" | "describe" => Ok("member_described"),
        "subscription_added" => Ok("subscription_added"),
        "subscription_removed" => Ok("subscription_removed"),
        "yard_paused" | "paused" | "pause" => Ok("yard_paused"),
        "yard_resumed" | "resumed" | "resume" => Ok("yard_resumed"),
        "message_sent" => Ok("message_sent"),
        "message_replied" => Ok("message_replied"),
        "session_ended" => Ok("session_ended"),
        "guardrails_changed" => Ok("guardrails_changed"),
        "retention_days_changed" => Ok("retention_days_changed"),
        other => Err(format!(
            "unknown event_kind `{other}`; valid kinds: {}",
            CANONICAL_EVENT_CMD_KINDS.join(", ")
        )),
    }
}

/// Sanitizes and bounds an event-command failure/skip reason to a single clean line (`<= 512` chars)
/// so verbose or control-heavy stderr can never blow up `event_log` or the 1 MiB UDS frame ceiling (`R2-M1`).
fn sanitize_reason_bounded(raw: &str, max_chars: usize) -> String {
    let clean = sanitize_inline_text(raw);
    let mut out = String::with_capacity(clean.len().min(max_chars + 3));
    let mut truncated = false;
    for (idx, ch) in clean.chars().enumerate() {
        if idx >= max_chars {
            truncated = true;
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    if truncated {
        out.push_str("...");
    }
    out
}

fn is_temp_dir_path(path: &Path) -> bool {
    let text = path.to_string_lossy();
    text == "/tmp"
        || text.starts_with("/tmp/")
        || text == "/private/tmp"
        || text.starts_with("/private/tmp/")
        || text == "/var/tmp"
        || text.starts_with("/var/tmp/")
        || text == "/private/var/tmp"
        || text.starts_with("/private/var/tmp/")
        || ((text.starts_with("/var/folders/") || text.starts_with("/private/var/folders/"))
            && (text.contains("/T/") || text.ends_with("/T")))
}

fn check_trusted_dir_chain(dir: &Path, my_uid: u32, label: &str) -> Result<(), String> {
    let mut cur = Some(dir);
    while let Some(d) = cur {
        let meta = fs::metadata(d)
            .map_err(|e| format!("{label} ancestor `{}` unavailable: {e}", d.display()))?;
        let uid = meta.uid();
        let mode = meta.permissions().mode();
        if uid != 0 && uid != my_uid {
            return Err(format!(
                "refusing {label}: ancestor directory `{}` is owned by uid {uid} (expected 0 or {my_uid})",
                d.display()
            ));
        }
        // Reject group- or world-writable bits on ALL ancestor directories (including root-owned, `R2-L5`).
        if (mode & 0o022) != 0 {
            return Err(format!(
                "refusing {label}: ancestor directory `{}` is group- or world-writable (mode {:o})",
                d.display(),
                mode & 0o7777
            ));
        }
        cur = d.parent();
    }
    Ok(())
}

/// Validates and canonicalizes an operator-configured event command specification (`M8`, `R2-M3`, `R2-L5`):
/// - `event_kind` must map to a canonical broker event kind (and never `event_cmd_*`).
/// - `executable` must be an absolute path that canonicalizes outside temporary directories,
///   is a regular executable file owned by root or the current user with zero group/world write
///   bits, and has zero untrusted or writable ancestor directories.
/// - `cwd` must be an absolute existing directory outside temporary directories, owned by root or
///   the current user, with zero group/world write bits across itself and all ancestors.
/// - Computes and returns the SHA-256 digest of the canonical executable to pin before `execve`.
#[allow(clippy::too_many_lines)]
pub fn validate_event_command_spec(
    event_kind: &str,
    executable: &str,
    cwd: &str,
) -> Result<ValidatedEventCommand, String> {
    let canonical_event_kind = normalize_event_cmd_kind(event_kind)?.to_string();

    let my_uid = current_euid();
    let exe_path = Path::new(executable);
    if !exe_path.is_absolute() {
        return Err(format!(
            "event command executable `{executable}` must be an absolute path"
        ));
    }
    let canonical_exe = fs::canonicalize(exe_path)
        .map_err(|e| format!("event command executable `{executable}` unavailable: {e}"))?;
    if is_temp_dir_path(&canonical_exe) {
        return Err(format!(
            "refusing event command executable inside temporary directory `{}`",
            canonical_exe.display()
        ));
    }
    let exe_meta = fs::metadata(&canonical_exe).map_err(|e| {
        format!(
            "event command executable `{}` unavailable: {e}",
            canonical_exe.display()
        )
    })?;
    if !exe_meta.is_file() {
        return Err(format!(
            "event command executable `{}` must be a regular file",
            canonical_exe.display()
        ));
    }
    let exe_uid = exe_meta.uid();
    if exe_uid != 0 && exe_uid != my_uid {
        return Err(format!(
            "refusing event command executable `{}` owned by uid {exe_uid} (expected 0 or {my_uid})",
            canonical_exe.display()
        ));
    }
    let mode = exe_meta.permissions().mode();
    if (mode & 0o111) == 0 {
        return Err(format!(
            "event command executable `{}` is not executable",
            canonical_exe.display()
        ));
    }
    if (mode & 0o022) != 0 {
        return Err(format!(
            "refusing group- or world-writable event command executable `{}` (mode {:o})",
            canonical_exe.display(),
            mode & 0o7777
        ));
    }
    if let Some(parent) = canonical_exe.parent() {
        check_trusted_dir_chain(parent, my_uid, "event command executable")?;
    }
    let exe_bytes = fs::read(&canonical_exe).map_err(|e| {
        format!(
            "failed to read event command executable `{}` for digest pinning: {e}",
            canonical_exe.display()
        )
    })?;
    let executable_sha256 = sha256_hex(&exe_bytes);

    let cwd_path = Path::new(cwd);
    if !cwd_path.is_absolute() {
        return Err(format!(
            "event command cwd `{cwd}` must be an absolute directory path"
        ));
    }
    let canonical_cwd = fs::canonicalize(cwd_path)
        .map_err(|e| format!("event command cwd `{cwd}` unavailable: {e}"))?;
    if is_temp_dir_path(&canonical_cwd) {
        return Err(format!(
            "refusing event command cwd inside temporary directory `{}`",
            canonical_cwd.display()
        ));
    }
    let cwd_meta = fs::metadata(&canonical_cwd).map_err(|e| {
        format!(
            "event command cwd `{}` unavailable: {e}",
            canonical_cwd.display()
        )
    })?;
    if !cwd_meta.is_dir() {
        return Err(format!(
            "event command cwd `{}` must be an existing directory",
            canonical_cwd.display()
        ));
    }
    check_trusted_dir_chain(&canonical_cwd, my_uid, "event command cwd")?;

    Ok(ValidatedEventCommand {
        canonical_event_kind,
        canonical_executable: canonical_exe,
        canonical_cwd,
        executable_sha256,
    })
}

// ---------------------------------------------------------------------------
// Bounded Operator Live Event Stream Hub (`M2b-05`, `M4`)
// ---------------------------------------------------------------------------

struct SubscriberInner {
    capacity: usize,
    queue: VecDeque<EventLogEntry>,
    dropped_count: usize,
    first_missed_seq: Option<i64>,
    last_missed_seq: Option<i64>,
    closed: bool,
    revoked: bool,
}

type SharedSub = Arc<(Mutex<SubscriberInner>, Condvar)>;
type EventDispatcherFn = Arc<dyn Fn(&[EventLogEntry]) + Send + Sync>;

/// Handle held by an authorized operator event-stream consumer.
pub struct EventStreamSubscriber {
    id: u64,
    inner: SharedSub,
    hub: Arc<EventStreamHub>,
}

impl EventStreamSubscriber {
    /// Waits up to `timeout` for the next [`EventStreamPacket`], emitting any accumulated
    /// [`EventStreamPacket::Gap`] BEFORE returning subsequent events!
    ///
    /// Immediately returns `None` when the subscriber was forcefully revoked (e.g. Companion
    /// trust revoked or replaced, `ADR-0012` §4 / `B1`).
    pub fn recv_timeout(&self, timeout: Duration) -> Option<EventStreamPacket> {
        let (lock, cv) = &*self.inner;
        let deadline = Instant::now() + timeout;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if st.revoked {
                return None;
            }
            if st.dropped_count > 0 {
                let pkt = EventStreamPacket::Gap {
                    dropped_count: st.dropped_count,
                    first_missed_seq: st.first_missed_seq.unwrap_or(0),
                    last_missed_seq: st.last_missed_seq.unwrap_or(0),
                };
                st.dropped_count = 0;
                st.first_missed_seq = None;
                st.last_missed_seq = None;
                return Some(pkt);
            }
            if let Some(ev) = st.queue.pop_front() {
                return Some(EventStreamPacket::Event(ev));
            }
            if st.closed {
                return None;
            }
            let rem = deadline.checked_duration_since(Instant::now())?;
            let (next, _) = cv
                .wait_timeout(st, rem)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st = next;
        }
    }

    /// Returns `true` if this subscriber has been closed or revoked.
    pub fn is_closed(&self) -> bool {
        let (lock, _) = &*self.inner;
        let st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.closed || st.revoked
    }
}

impl Drop for EventStreamSubscriber {
    fn drop(&mut self) {
        self.hub.unsubscribe(self.id);
    }
}

/// Non-blocking publish/subscribe hub for authorized operator event streams with explicit
/// per-subscriber bounded ring buffers, sequence-gap reporting, Companion stream revocation,
/// and strictly monotonic committed-`event_log` publishing (`M2b-05`, `M4`, `ADR-0012` §8 / `B8`).
pub struct EventStreamHub {
    capacity: usize,
    next_id: AtomicU64,
    seeded: AtomicBool,
    last_published_seq: AtomicI64,
    publish_lock: Mutex<()>,
    subscribers: Mutex<Vec<(u64, bool, SharedSub)>>,
    dispatcher: Mutex<Option<EventDispatcherFn>>,
}

impl Default for EventStreamHub {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_EVENT_STREAM_CAPACITY)
    }
}

impl EventStreamHub {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_id: AtomicU64::new(1),
            seeded: AtomicBool::new(false),
            last_published_seq: AtomicI64::new(0),
            publish_lock: Mutex::new(()),
            subscribers: Mutex::new(Vec::new()),
            dispatcher: Mutex::new(None),
        }
    }

    /// Registers an asynchronous post-commit event dispatcher (e.g. `EventCommandRunner`)
    /// invoked strictly AFTER releasing `publish_lock` for every newly published `event_log` row,
    /// guaranteeing zero swallowed events and zero duplicate dispatches across concurrent writers.
    pub fn set_dispatcher(&self, cb: EventDispatcherFn) {
        *self
            .dispatcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cb);
    }

    fn notify_dispatcher(&self, entries: &[EventLogEntry]) {
        if entries.is_empty() {
            return;
        }
        let cb = self
            .dispatcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(cb) = cb {
            cb(entries);
        }
    }

    /// Seeds the monotonic committed-`event_log` publisher cursor once from the store's current
    /// `latest_seq` so historical pre-startup rows are not replayed as live events on restart (`B8`).
    pub fn seed_from_store(&self, store: &Store) {
        if self
            .seeded
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
            && let Ok((_, latest, _)) = store.poll_event_log(i64::MAX, 1)
        {
            let _guard = self
                .publish_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let cur = self.last_published_seq.load(Ordering::SeqCst);
            if latest > cur {
                self.last_published_seq.store(latest, Ordering::SeqCst);
            }
        }
    }

    /// Registers a new authorized outside-terminal operator stream subscriber.
    pub fn subscribe(self: &Arc<Self>) -> EventStreamSubscriber {
        self.subscribe_with_kind(false)
    }

    /// Registers a new authorized operator stream subscriber tagged with `is_companion` so
    /// `companion trust --revoke` can sever all live Companion streams immediately (`B1`).
    pub fn subscribe_with_kind(self: &Arc<Self>, is_companion: bool) -> EventStreamSubscriber {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let inner: SharedSub = Arc::new((
            Mutex::new(SubscriberInner {
                capacity: self.capacity,
                queue: VecDeque::with_capacity(self.capacity),
                dropped_count: 0,
                first_missed_seq: None,
                last_missed_seq: None,
                closed: false,
                revoked: false,
            }),
            Condvar::new(),
        ));
        self.subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((id, is_companion, Arc::clone(&inner)));
        EventStreamSubscriber {
            id,
            inner,
            hub: Arc::clone(self),
        }
    }

    /// Immediately severs and wakes every active Companion event stream subscriber (`ADR-0012` §4, `B1`).
    pub fn disconnect_companion_streams(&self) -> usize {
        let mut subs = self
            .subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut severed = Vec::new();
        subs.retain(|(_, is_comp, sub)| {
            if *is_comp {
                severed.push(Arc::clone(sub));
                false
            } else {
                true
            }
        });
        drop(subs);
        let count = severed.len();
        for sub in severed {
            let (lock, cv) = &*sub;
            let mut st = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.closed = true;
            st.revoked = true;
            st.queue.clear();
            cv.notify_all();
        }
        count
    }

    fn unsubscribe(&self, id: u64) {
        let mut subs = self
            .subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        subs.retain(|(sid, _, _)| *sid != id);
    }

    /// Reads strictly committed `event_log` rows newer than `last_published_seq` in ascending
    /// `seq` order, publishes them to all live subscribers without holding any SQLite transaction
    /// across publish or command execution, dispatches matching event commands post-lock, and
    /// returns the published entries (`ADR-0012` §8, `B8`).
    pub fn drain_committed_events(&self, store: &Store) -> Vec<EventLogEntry> {
        let published = {
            let _guard = self
                .publish_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.drain_committed_events_locked(store)
        };
        self.notify_dispatcher(&published);
        published
    }

    fn drain_committed_events_locked(&self, store: &Store) -> Vec<EventLogEntry> {
        let mut cursor = self.last_published_seq.load(Ordering::SeqCst);
        let mut published = Vec::new();
        loop {
            let Ok((page, latest, _)) = store.poll_event_log(cursor, 200) else {
                break;
            };
            if page.is_empty() {
                if latest > cursor {
                    cursor = latest;
                }
                break;
            }
            for entry in page {
                if entry.seq > cursor {
                    cursor = entry.seq;
                    self.publish_locked(&entry);
                    published.push(entry);
                }
            }
            if cursor >= latest {
                break;
            }
        }
        self.last_published_seq.store(cursor, Ordering::SeqCst);
        published
    }

    /// Appends a new `event_log` entry in SQLite FIRST and then publishes exclusively through
    /// `drain_committed_events` so concurrent in-transaction writers can NEVER have their lower
    /// sequence numbers skipped by a cursor jump (`H3`, `ADR-0012` §8, `B8`).
    pub fn append_and_publish(
        &self,
        store: &Store,
        event_kind: &str,
        payload: serde_json::Value,
        now: i64,
    ) -> Option<EventLogEntry> {
        let seq = store.append_event_log(event_kind, &payload, now).ok()?;
        let published = self.drain_committed_events(store);
        published
            .into_iter()
            .find(|entry| entry.seq == seq)
            .or_else(|| {
                Some(EventLogEntry {
                    seq,
                    event_kind: event_kind.to_string(),
                    payload,
                    created_at: now,
                })
            })
    }

    /// Publishes a pre-constructed event to all live operator subscribers without blocking.
    pub fn publish(&self, entry: &EventLogEntry) {
        let _guard = self
            .publish_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = self.last_published_seq.load(Ordering::SeqCst);
        if entry.seq > prev {
            self.last_published_seq.store(entry.seq, Ordering::SeqCst);
        }
        self.publish_locked(entry);
    }

    fn publish_locked(&self, entry: &EventLogEntry) {
        let subs: Vec<SharedSub> = self
            .subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(_, _, s)| Arc::clone(s))
            .collect();
        for sub in subs {
            let (lock, cv) = &*sub;
            let mut st = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.closed || st.revoked {
                continue;
            }
            if st.queue.len() >= st.capacity
                && let Some(evicted) = st.queue.pop_front()
            {
                st.dropped_count += 1;
                if st.first_missed_seq.is_none() {
                    st.first_missed_seq = Some(evicted.seq);
                }
                st.last_missed_seq = Some(evicted.seq);
            }
            st.queue.push_back(entry.clone());
            cv.notify_all();
        }
    }

    /// Signals shutdown to all active subscribers.
    pub fn signal_shutdown(&self) {
        let subs: Vec<SharedSub> = self
            .subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(_, _, s)| Arc::clone(s))
            .collect();
        for sub in subs {
            let (lock, cv) = &*sub;
            let mut st = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.closed = true;
            cv.notify_all();
        }
    }
}

// ---------------------------------------------------------------------------
// Safe Non-Shell `execve` Event Command Runner (`M2b-05`, `H1`, `M4`, `M8`)
// ---------------------------------------------------------------------------

struct EventJob {
    spec: EventCommandSpec,
    event: EventLogEntry,
}

#[derive(Default)]
struct JobQueueState {
    jobs: VecDeque<EventJob>,
    shutdown: bool,
}

/// Bounded asynchronous worker pool running operator-configured event commands strictly via
/// direct `execve` (fixed argv, minimal env, JSON on stdin — NEVER shell interpolation!).
pub struct EventCommandRunner {
    store: Arc<Store>,
    event_hub: Arc<EventStreamHub>,
    queue: Arc<(Mutex<JobQueueState>, Condvar)>,
    shutdown: Arc<AtomicBool>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl EventCommandRunner {
    /// Starts a bounded `execve` worker pool (`concurrency` capped to `1..=MAX_CONCURRENT_EVENT_CMDS`).
    pub fn start(
        store: Arc<Store>,
        event_hub: Arc<EventStreamHub>,
        concurrency: usize,
    ) -> Arc<Self> {
        let count = concurrency.clamp(1, MAX_CONCURRENT_EVENT_CMDS);
        let queue = Arc::new((Mutex::new(JobQueueState::default()), Condvar::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let runner = Arc::new(Self {
            store,
            event_hub,
            queue,
            shutdown,
            workers: Mutex::new(Vec::with_capacity(count)),
        });

        let weak = Arc::downgrade(&runner);
        runner.event_hub.set_dispatcher(Arc::new(move |entries| {
            if let Some(r) = weak.upgrade() {
                for ev in entries {
                    r.dispatch_event(ev);
                }
            }
        }));

        let mut handles = runner
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for _ in 0..count {
            let r = Arc::clone(&runner);
            handles.push(thread::spawn(move || r.worker_loop()));
        }
        drop(handles);
        runner
    }

    /// Enqueues matching enabled event commands for `entry` without ever blocking the caller.
    ///
    /// Skips internal `event_cmd_*` audit kinds (recursion prevention) and applies explicit
    /// backpressure when the bounded job queue is full.
    pub fn dispatch_event(&self, entry: &EventLogEntry) {
        if entry.event_kind.starts_with("event_cmd_") {
            return;
        }
        if env::var(EVENT_RUNNER_DEPTH_ENV)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .is_some_and(|d| d >= 1)
        {
            return;
        }
        let Ok(cmds) = self
            .store
            .list_enabled_event_commands_for_kind(&entry.event_kind)
        else {
            return;
        };
        if cmds.is_empty() {
            return;
        }

        let (lock, cv) = &*self.queue;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.shutdown {
            return;
        }
        let mut dropped_specs = Vec::new();
        for spec in cmds {
            if st.jobs.len() >= MAX_EVENT_CMD_QUEUE {
                dropped_specs.push(spec.command_id);
                continue;
            }
            st.jobs.push_back(EventJob {
                spec,
                event: entry.clone(),
            });
        }
        cv.notify_all();
        drop(st);

        for command_id in dropped_specs {
            let _ = self.event_hub.append_and_publish(
                &self.store,
                "event_cmd_skipped",
                serde_json::json!({
                    "command_id": command_id,
                    "event_seq": entry.seq,
                    "reason": "event command queue full (backpressure)",
                }),
                now_epoch_secs(),
            );
        }
    }

    /// Stops accepting jobs and joins all background worker threads cleanly.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        {
            let (lock, cv) = &*self.queue;
            let mut st = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.shutdown = true;
            st.jobs.clear();
            cv.notify_all();
        }
        let handles: Vec<JoinHandle<()>> = self
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
            .collect();
        for h in handles {
            let _ = h.join();
        }
    }

    fn worker_loop(&self) {
        let (lock, cv) = &*self.queue;
        loop {
            let job = {
                let mut st = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while st.jobs.is_empty() && !st.shutdown {
                    st = cv
                        .wait(st)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                if st.jobs.is_empty() && st.shutdown {
                    return;
                }
                st.jobs.pop_front()
            };

            if let Some(job) = job {
                self.execute_job_with_policy(&job);
            }
        }
    }

    fn execute_job_with_policy(&self, job: &EventJob) {
        let max_attempts = match job.spec.policy {
            EventCmdPolicy::Skip => 1,
            EventCmdPolicy::Retry => 1 + MAX_EVENT_CMD_RETRIES,
        };
        let payload_bytes = serde_json::to_vec(&job.event).unwrap_or_else(|_| b"{}".to_vec());

        for attempt in 1..=max_attempts {
            match run_single_execve(&job.spec, &payload_bytes, &self.shutdown) {
                Ok(out) => {
                    let _ = self.event_hub.append_and_publish(
                        &self.store,
                        "event_cmd_ok",
                        serde_json::json!({
                            "command_id": job.spec.command_id,
                            "event_seq": job.event.seq,
                            "attempt": attempt,
                            "output_bytes": out.len(),
                        }),
                        now_epoch_secs(),
                    );
                    return;
                }
                Err(reason) => {
                    let will_retry =
                        attempt < max_attempts && !self.shutdown.load(Ordering::SeqCst);
                    if will_retry {
                        let backoff_ms = 100u64.saturating_mul(u64::try_from(attempt).unwrap_or(1));
                        thread::sleep(Duration::from_millis(backoff_ms));
                        continue;
                    }
                    let audit_kind = match job.spec.policy {
                        EventCmdPolicy::Skip => "event_cmd_skipped",
                        EventCmdPolicy::Retry => "event_cmd_failed",
                    };
                    let _ = self.event_hub.append_and_publish(
                        &self.store,
                        audit_kind,
                        serde_json::json!({
                            "command_id": job.spec.command_id,
                            "event_seq": job.event.seq,
                            "attempt": attempt,
                            "policy": job.spec.policy.as_str(),
                            "reason": sanitize_reason_bounded(&reason, 512),
                        }),
                        now_epoch_secs(),
                    );
                    return;
                }
            }
        }
    }
}

impl Drop for EventCommandRunner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Executes a single operator-configured event command strictly via direct `execve`
/// (NEVER `/bin/sh -c`), verifying canonical path trust + non-empty pinned SHA-256 (`M8`, `R2-L5`),
/// multiplexing non-blocking stdin/stdout/stderr with `libc::poll` under ONE hard deadline
/// (ZERO background reader/writer threads to leak, `H1` + `R2-H1`), and ALWAYS killing the
/// process group (`-pgid`) + closing pipe FDs after a bounded grace window so even `setsid()`
/// detached grandchildren holding stdout/stderr open can NEVER hang a worker or block shutdown!
#[allow(unsafe_code, clippy::too_many_lines)]
fn run_single_execve(
    spec: &EventCommandSpec,
    stdin_json: &[u8],
    shutdown: &AtomicBool,
) -> Result<Vec<u8>, String> {
    let validated = validate_event_command_spec(&spec.event_kind, &spec.executable, &spec.cwd)?;
    if spec.executable_sha256.trim().is_empty() {
        return Err(format!(
            "refusing event command `{}`: missing pinned executable SHA-256 (`R2-L5`)",
            validated.canonical_executable.display()
        ));
    }
    if validated.executable_sha256 != spec.executable_sha256 {
        return Err(format!(
            "executable SHA-256 mismatch for `{}` (pinned digest changed since registration)",
            validated.canonical_executable.display()
        ));
    }

    let deadline = Instant::now() + Duration::from_millis(spec.timeout_ms.clamp(100, 30_000));

    let mut cmd = Command::new(&validated.canonical_executable);
    cmd.args(&spec.args)
        .current_dir(&validated.canonical_cwd)
        .env_clear()
        .env(
            "PATH",
            "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
        )
        .env(
            "HOME",
            env::var("HOME").unwrap_or_else(|_| "/tmp".to_string()),
        )
        .env("USER", env::var("USER").unwrap_or_default())
        .env(EVENT_RUNNER_DEPTH_ENV, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    let mut child = cmd.spawn().map_err(|e| {
        format!(
            "execve `{}` failed: {e}",
            validated.canonical_executable.display()
        )
    })?;
    let child_pid = child.id();

    let cap = spec.max_output_bytes.clamp(256, 262_144);
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let mut stdin_pipe = child.stdin.take();
    let nb_ok = stdout_pipe
        .as_ref()
        .map_or(Ok(()), |s| set_nonblocking(s.as_raw_fd()))
        .and_then(|()| {
            stderr_pipe
                .as_ref()
                .map_or(Ok(()), |s| set_nonblocking(s.as_raw_fd()))
        })
        .and_then(|()| {
            stdin_pipe
                .as_ref()
                .map_or(Ok(()), |s| set_nonblocking(s.as_raw_fd()))
        });
    if let Err(err) = nb_ok {
        kill_process_group(child_pid);
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }

    let mut stdin_buf = Vec::with_capacity(stdin_json.len() + 1);
    stdin_buf.extend_from_slice(stdin_json);
    stdin_buf.push(b'\n');
    let mut stdin_pos = 0usize;
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();

    let mut timed_out = false;
    let mut aborted_for_shutdown = false;
    let status = loop {
        if shutdown.load(Ordering::SeqCst) {
            aborted_for_shutdown = true;
            break None;
        }
        pump_nonblocking_pipes(
            &mut stdin_pipe,
            &stdin_buf,
            &mut stdin_pos,
            &mut stdout_pipe,
            &mut stdout_bytes,
            &mut stderr_pipe,
            &mut stderr_bytes,
            cap,
            deadline,
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(10)),
        );

        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    break None;
                }
            }
            Err(_) => break None,
        }
    };

    // Close stdin and kill the entire process group immediately (`H1`).
    drop(stdin_pipe);
    kill_process_group(child_pid);

    if aborted_for_shutdown {
        let _ = child.kill();
        let _ = child.wait();
        drop(stdout_pipe);
        drop(stderr_pipe);
        return Err("aborted on daemon shutdown".to_string());
    }
    if timed_out {
        let _ = child.kill();
        let _ = child.wait();
        drop(stdout_pipe);
        drop(stderr_pipe);
        return Err(format!("timed out after {} ms", spec.timeout_ms));
    }
    let Some(st) = status else {
        let _ = child.kill();
        let _ = child.wait();
        drop(stdout_pipe);
        drop(stderr_pipe);
        return Err("failed waiting for event command exit".to_string());
    };

    // Short bounded grace drain (<= 50 ms) after leader exit so normal buffered stdout/stderr
    // finishes flushing while any `setsid()` detached grandchild (even a nonstop continuous
    // flood writer!) can NEVER block the worker or daemon shutdown (`R2-H1`, `R3-M1`)!
    let grace_deadline = deadline.min(Instant::now() + Duration::from_millis(50));
    let mut no_stdin: Option<ChildStdin> = None;
    let mut zero_pos = 0usize;
    while (stdout_pipe.is_some() || stderr_pipe.is_some()) && Instant::now() < grace_deadline {
        let rem = grace_deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(10));
        pump_nonblocking_pipes(
            &mut no_stdin,
            &[],
            &mut zero_pos,
            &mut stdout_pipe,
            &mut stdout_bytes,
            &mut stderr_pipe,
            &mut stderr_bytes,
            cap,
            grace_deadline,
            rem,
        );
    }
    drop(stdout_pipe);
    drop(stderr_pipe);

    if !st.success() {
        let err_snippet = sanitize_reason_bounded(&String::from_utf8_lossy(&stderr_bytes), 400);
        return Err(format!(
            "exit status {:?} ({})",
            st.code(),
            err_snippet.trim()
        ));
    }
    Ok(stdout_bytes)
}

#[allow(unsafe_code)]
fn set_nonblocking(fd: libc::c_int) -> Result<(), String> {
    // SAFETY: valid open pipe descriptor owned by this process.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err("fcntl(F_GETFL) failed on event command pipe".to_string());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err("fcntl(F_SETFL, O_NONBLOCK) failed on event command pipe".to_string());
        }
    }
    Ok(())
}

#[allow(unsafe_code, clippy::too_many_arguments)]
fn pump_nonblocking_pipes<R1: Read + AsRawFd, R2: Read + AsRawFd>(
    stdin_pipe: &mut Option<ChildStdin>,
    stdin_buf: &[u8],
    stdin_pos: &mut usize,
    stdout_pipe: &mut Option<R1>,
    stdout_kept: &mut Vec<u8>,
    stderr_pipe: &mut Option<R2>,
    stderr_kept: &mut Vec<u8>,
    cap: usize,
    deadline: Instant,
    wait_budget: Duration,
) {
    const MAX_IO_PER_TICK: usize = 64 * 1024;

    let mut pfds = [libc::pollfd {
        fd: -1,
        events: 0,
        revents: 0,
    }; 3];
    let mut nfds = 0usize;
    if let Some(ref s) = *stdin_pipe
        && *stdin_pos < stdin_buf.len()
    {
        pfds[nfds] = libc::pollfd {
            fd: s.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        nfds += 1;
    }
    if let Some(ref s) = *stdout_pipe {
        pfds[nfds] = libc::pollfd {
            fd: s.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        nfds += 1;
    }
    if let Some(ref s) = *stderr_pipe {
        pfds[nfds] = libc::pollfd {
            fd: s.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        nfds += 1;
    }

    let timeout_ms = i32::try_from(wait_budget.as_millis())
        .unwrap_or(10)
        .clamp(0, 50);
    if nfds > 0 {
        // SAFETY: `pfds` contains `nfds <= 3` valid open descriptors.
        unsafe {
            let _ = libc::poll(
                pfds.as_mut_ptr(),
                libc::nfds_t::try_from(nfds).unwrap_or(0),
                timeout_ms,
            );
        }
    } else if timeout_ms > 0 {
        thread::sleep(wait_budget);
    }

    if let Some(mut s) = stdin_pipe.take() {
        let mut keep = true;
        let mut written_tick = 0usize;
        while *stdin_pos < stdin_buf.len()
            && written_tick < MAX_IO_PER_TICK
            && Instant::now() < deadline
        {
            let max_write = MAX_IO_PER_TICK - written_tick;
            let end = (*stdin_pos + max_write).min(stdin_buf.len());
            match s.write(&stdin_buf[*stdin_pos..end]) {
                Ok(0) => {
                    keep = false;
                    break;
                }
                Ok(n) => {
                    *stdin_pos += n;
                    written_tick = written_tick.saturating_add(n);
                    if *stdin_pos >= stdin_buf.len() {
                        keep = false;
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => {
                    keep = false;
                    break;
                }
            }
        }
        if keep && *stdin_pos < stdin_buf.len() {
            *stdin_pipe = Some(s);
        }
    }

    drain_nonblocking_fd(stdout_pipe, stdout_kept, cap, deadline, MAX_IO_PER_TICK);
    drain_nonblocking_fd(stderr_pipe, stderr_kept, cap, deadline, MAX_IO_PER_TICK);
}

/// Drains a non-blocking pipe bounded strictly by BOTH `deadline` AND `max_bytes_per_tick`
/// so a continuous flood writer (same-group or `setsid()` detached) can NEVER starve the
/// timeout or grace-window check (`R3-M1`, `R4-L1`).
fn drain_nonblocking_fd<R: Read>(
    pipe_opt: &mut Option<R>,
    kept: &mut Vec<u8>,
    cap: usize,
    deadline: Instant,
    max_bytes_per_tick: usize,
) {
    let Some(mut r) = pipe_opt.take() else {
        return;
    };
    let mut buf = [0u8; 4096];
    let mut keep = true;
    let mut drained_tick = 0usize;
    while drained_tick < max_bytes_per_tick && Instant::now() < deadline {
        let max_read = (max_bytes_per_tick - drained_tick).min(buf.len());
        match r.read(&mut buf[..max_read]) {
            Ok(0) => {
                keep = false;
                break;
            }
            Ok(n) => {
                drained_tick = drained_tick.saturating_add(n);
                if kept.len() < cap {
                    let take = (cap - kept.len()).min(n);
                    kept.extend_from_slice(&buf[..take]);
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => {
                keep = false;
                break;
            }
        }
    }
    if keep {
        *pipe_opt = Some(r);
    }
}

#[allow(unsafe_code)]
fn kill_process_group(leader_pid: u32) {
    if let Ok(pgid) = libc::pid_t::try_from(leader_pid)
        && pgid > 1
    {
        // SAFETY: `leader_pid` was spawned in its own process group (`process_group(0)`).
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}
