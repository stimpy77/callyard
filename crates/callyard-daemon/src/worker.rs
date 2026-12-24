//! Crash-safe, commit-before-I/O 1-envelope-per-submission delivery worker and per-conversation
//! dispatch barrier (`ADR-0004`, `ADR-0006`, `M2a-04`).

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};

use callyard_harnesses::{
    DeliveryAttemptOutcome, DeliveryDispatch, HarnessDeliverer, STANDING_GUIDANCE,
};
use callyard_protocol::{
    DEFAULT_INLINE_BODY_LIMIT, DeliveryStatus, MessageType, RestartCause, format_agent_brb_notice,
    format_incoming_message, format_join_event, format_operator_incoming_message,
    format_operator_notice, sha256_hex,
};
use callyard_store::{ClaimedDelivery, DeliveryLane, Store, StoreError};
use uuid::Uuid;

use crate::broker::{Clock, SystemClock};
use crate::sys::{OperatorProbe, OsOperatorProbe};

#[derive(Default)]
struct GateState {
    locked: bool,
}

type ConversationGate = Arc<(Mutex<GateState>, Condvar)>;

#[derive(Default)]
struct GlobalPauseState {
    active_peer_dispatches: usize,
    pause_waiting: usize,
    pause_exclusive: bool,
}

type GlobalPauseGate = Arc<(Mutex<GlobalPauseState>, Condvar)>;

/// `Send + Sync` RAII permit for a per-conversation [`DispatchBarrier`] slot.
///
/// Unlike `std::sync::MutexGuard`, this permit is `Send` so [`DeliveryWorker`] can hold the
/// barrier continuously across `commit_attempting` AND right through native harness handoff
/// initiation (`deliver_with_handoff`), then release it immediately before awaiting native
/// acknowledgement (`H11`, `ADR-0004`).
pub struct BarrierPermit {
    gate: ConversationGate,
}

impl Drop for BarrierPermit {
    fn drop(&mut self) {
        let (lock, cv) = &*self.gate;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.locked = false;
        cv.notify_one();
    }
}

/// `Send + Sync` RAII permit held by a `peer` delivery worker across `commit_attempting`
/// and native handoff initiation so `pause` waits for all in-flight peer handoff starts to
/// finish and blocks any new peer submission once `pause` completes (`Codex #5`, `M2b-04`).
pub struct PeerDispatchPermit {
    _conv: BarrierPermit,
    global: GlobalPauseGate,
}

impl Drop for PeerDispatchPermit {
    fn drop(&mut self) {
        let (lock, cv) = &*self.global;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.active_peer_dispatches = st.active_peer_dispatches.saturating_sub(1);
        if st.active_peer_dispatches == 0 && st.pause_waiting > 0 {
            cv.notify_all();
        }
    }
}

/// Exclusive global pause permit acquired by `callyard pause` (`Codex #5`, `M2b-04`).
pub struct GlobalPausePermit {
    global: GlobalPauseGate,
}

impl Drop for GlobalPausePermit {
    fn drop(&mut self) {
        let (lock, cv) = &*self.global;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.pause_exclusive = false;
        cv.notify_all();
    }
}

/// Per-conversation & global-pause dispatch barrier serializing `leave`, attachment replacement,
/// `/clear --reclaim`, `pause`, and `dnd` against the worker's
/// `claim -> commit_attempting -> native handoff initiation` decision without ever holding a
/// SQLite transaction across native harness I/O (`ADR-0004`, `H11`, `M2b-04`).
///
/// Lock ordering invariant (`H-C`, `M2b-04`):
/// `global_pause` (when applicable) -> `per-conversation gate(s)` (lexicographical order for pairs)
/// -> `GuardrailState` -> `Store`.
#[derive(Default)]
pub struct DispatchBarrier {
    global_pause: GlobalPauseGate,
    gates: Mutex<HashMap<String, ConversationGate>>,
}

impl DispatchBarrier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquires exclusive ownership of `conversation_id`'s dispatch barrier.
    pub fn acquire(&self, conversation_id: &str) -> BarrierPermit {
        let gate = {
            let mut map = self
                .gates
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.entry(conversation_id.to_string())
                .or_insert_with(|| Arc::new((Mutex::new(GateState::default()), Condvar::new())))
                .clone()
        };
        let (lock, cv) = &*gate;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while st.locked {
            st = cv
                .wait(st)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        st.locked = true;
        drop(st);
        BarrierPermit { gate }
    }

    /// Acquires exclusive barriers for two conversations in deterministic lexicographical order
    /// (used by atomic `/clear --reclaim` to fence both predecessor & new conversation without deadlock).
    pub fn acquire_ordered_pair(&self, conv_a: &str, conv_b: &str) -> Vec<BarrierPermit> {
        match conv_a.cmp(conv_b) {
            std::cmp::Ordering::Equal => vec![self.acquire(conv_a)],
            std::cmp::Ordering::Less => vec![self.acquire(conv_a), self.acquire(conv_b)],
            std::cmp::Ordering::Greater => vec![self.acquire(conv_b), self.acquire(conv_a)],
        }
    }

    /// Acquires a shared peer-dispatch slot + per-conversation exclusive permit (`M2b-04`).
    /// Blocks while `callyard pause` holds the global pause barrier.
    pub fn acquire_peer_dispatch(&self, conversation_id: &str) -> PeerDispatchPermit {
        let global = Arc::clone(&self.global_pause);
        {
            let (lock, cv) = &*global;
            let mut st = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while st.pause_exclusive || st.pause_waiting > 0 {
                st = cv
                    .wait(st)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            st.active_peer_dispatches += 1;
        }
        let conv = self.acquire(conversation_id);
        PeerDispatchPermit {
            _conv: conv,
            global,
        }
    }

    /// Acquires an exclusive global pause permit, waiting until all currently active peer
    /// `commit_attempting -> native handoff initiation` critical sections finish while blocking
    /// any new peer workers from starting (`Codex #5`, `M2b-04`).
    ///
    /// Type-5 (`OperatorPriority`) dispatches do NOT take the global pause gate and bypass pause!
    pub fn acquire_global_pause(&self) -> GlobalPausePermit {
        let global = Arc::clone(&self.global_pause);
        let (lock, cv) = &*global;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.pause_waiting += 1;
        while st.pause_exclusive || st.active_peer_dispatches > 0 {
            st = cv
                .wait(st)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        st.pause_waiting -= 1;
        st.pause_exclusive = true;
        drop(st);
        GlobalPausePermit { global }
    }
}

/// Unified `Send` barrier permit held by [`DeliveryWorker`] (peer-gated vs priority-only).
#[allow(dead_code)]
enum WorkerDispatchPermit {
    Peer(PeerDispatchPermit),
    Priority(BarrierPermit),
}

/// Optional deterministic hooks injected by `M2a-05` failure-mode tests to pause, crash,
/// or race operations at exact worker state boundaries.
pub trait WorkerStepHooks: Send + Sync {
    /// Invoked immediately after `Stored -> Claimed` commits and before acquiring the barrier.
    /// Returning `false` simulates an abrupt worker crash while in `claimed`.
    fn after_claim(&self, _claimed: &ClaimedDelivery) -> bool {
        true
    }

    /// Invoked immediately after `Claimed -> Attempting` commits and strictly before native I/O.
    /// Returning `false` simulates an abrupt worker crash after committing `attempting` (zero writes).
    fn after_attempting_commit(&self, _dispatch: &DeliveryDispatch) -> bool {
        true
    }

    /// Invoked immediately after native `deliver_with_handoff()` returns and before recording
    /// the outcome in SQLite. Used to simulate a reply beating the worker callback (`M2a-05` #6).
    fn after_native_write(&self, _dispatch: &DeliveryDispatch, _outcome: &DeliveryAttemptOutcome) {}
}

/// Default no-op hooks used in production.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopWorkerHooks;

impl WorkerStepHooks for NoopWorkerHooks {}

/// Outcome of a single [`DeliveryWorker::step_once`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepOutcome {
    Idle,
    SimulatedCrashInClaimed {
        delivery_id: String,
    },
    FencedOutBeforeAttempting {
        delivery_id: String,
    },
    SimulatedCrashAfterAttempting {
        delivery_id: String,
        attempt_id: String,
    },
    Dispatched {
        delivery_id: String,
        attempt_id: String,
        final_status: DeliveryStatus,
    },
}

/// Callback reconciling macOS sleep/wake clock offsets before expiry/dispatch (`H4`).
pub type SleepReconcilerFn = Arc<dyn Fn() -> Result<(), StoreError> + Send + Sync>;

/// Callback notifying the monotonic committed-`event_log` publisher after a SQLite delivery commit (`B8`).
pub type EventCommitNotifierFn = Arc<dyn Fn() + Send + Sync>;

/// Crash-safe 1-envelope-per-submission delivery worker.
pub struct DeliveryWorker {
    store: Arc<Store>,
    barrier: Arc<DispatchBarrier>,
    deliverer: Arc<dyn HarnessDeliverer>,
    hooks: Arc<dyn WorkerStepHooks>,
    clock: Arc<dyn Clock>,
    has_custom_clock: bool,
    probe: Arc<dyn OperatorProbe>,
    sleep_reconciler: Option<SleepReconcilerFn>,
    event_notifier: Option<EventCommitNotifierFn>,
    lane_filter: Option<DeliveryLane>,
    claim_owner: String,
    daemon_gen: i64,
    /// Any `claimed` delivery whose immediate rollback hit a transient SQLite error is queued
    /// here and retried at the start of every tick before new claims (`M2`).
    pending_reverts: std::sync::Mutex<Vec<String>>,
}

impl DeliveryWorker {
    pub fn new(
        store: Arc<Store>,
        barrier: Arc<DispatchBarrier>,
        deliverer: Arc<dyn HarnessDeliverer>,
        claim_owner: impl Into<String>,
        daemon_gen: i64,
    ) -> Self {
        Self {
            store,
            barrier,
            deliverer,
            hooks: Arc::new(NoopWorkerHooks),
            clock: Arc::new(SystemClock),
            has_custom_clock: false,
            probe: Arc::new(OsOperatorProbe),
            sleep_reconciler: None,
            event_notifier: None,
            lane_filter: None,
            claim_owner: claim_owner.into(),
            daemon_gen,
            pending_reverts: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Reverts a `claimed` row back to `stored` with short bounded retries; if every retry still
    /// fails transiently, tracks the delivery ID in `pending_reverts` so the next tick drains it
    /// before claiming new work rather than stranding the recipient lane until restart (`M2`).
    fn revert_claim_reliably(&self, delivery_id: &str, now: i64) {
        const BACKOFFS_MS: [u64; 3] = [15, 45, 100];
        for (idx, delay_ms) in BACKOFFS_MS.iter().enumerate() {
            match self.store.revert_claim_to_stored(
                delivery_id,
                &self.claim_owner,
                self.daemon_gen,
                now,
            ) {
                Ok(()) => return,
                Err(err) => {
                    if idx + 1 < BACKOFFS_MS.len() {
                        std::thread::sleep(std::time::Duration::from_millis(*delay_ms));
                    } else {
                        eprintln!(
                            "callyard worker `{}` failed to revert claimed delivery `{delivery_id}` after retries (queued for retry): {err}",
                            self.claim_owner
                        );
                        let mut guard = self
                            .pending_reverts
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if !guard.iter().any(|id| id == delivery_id) {
                            guard.push(delivery_id.to_string());
                        }
                    }
                }
            }
        }
    }

    fn drain_pending_reverts(&self, now: i64) -> Result<(), StoreError> {
        let to_retry: Vec<String> = {
            let mut guard = self
                .pending_reverts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.is_empty() {
                return Ok(());
            }
            std::mem::take(&mut *guard)
        };
        let mut remaining = Vec::new();
        let mut first_err: Option<StoreError> = None;
        for delivery_id in to_retry {
            if let Err(err) = self.store.revert_claim_to_stored(
                &delivery_id,
                &self.claim_owner,
                self.daemon_gen,
                now,
            ) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
                remaining.push(delivery_id);
            }
        }
        if !remaining.is_empty() {
            let mut guard = self
                .pending_reverts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for id in remaining {
                if !guard.iter().any(|x| x == &id) {
                    guard.push(id);
                }
            }
            if let Some(err) = first_err {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Installs deterministic lifecycle hooks for failure/race testing.
    #[must_use]
    pub fn with_hooks(mut self, hooks: Arc<dyn WorkerStepHooks>) -> Self {
        self.hooks = hooks;
        self
    }

    /// Injects a custom clock so post-barrier and post-handoff timestamps track real or test time (`H2`, `H3`).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self.has_custom_clock = true;
        self
    }

    /// Injects a serialized wake-reconciliation callback invoked before expiry/claim/commit (`H4`).
    #[must_use]
    pub fn with_sleep_reconciler(mut self, reconciler: SleepReconcilerFn) -> Self {
        self.sleep_reconciler = Some(reconciler);
        self
    }

    /// Injects a process-liveness probe for dead-attachment offline detection (`H3`).
    #[must_use]
    pub fn with_probe(mut self, probe: Arc<dyn OperatorProbe>) -> Self {
        self.probe = probe;
        self
    }

    /// Restricts this worker to a single delivery lane (`OperatorPriority` vs `Peer`) (`H3`).
    #[must_use]
    pub const fn with_lane_filter(mut self, lane: Option<DeliveryLane>) -> Self {
        self.lane_filter = lane;
        self
    }

    /// Registers a post-commit wakeup callback draining committed `event_log` rows into live
    /// subscribers (`ADR-0012` §8, `B8`).
    #[must_use]
    pub fn with_event_notifier(mut self, notifier: EventCommitNotifierFn) -> Self {
        self.event_notifier = Some(notifier);
        self
    }

    fn notify_events(&self) {
        if let Some(ref cb) = self.event_notifier {
            cb();
        }
    }

    /// Claims and processes at most ONE envelope (`1:1` per submission, no v1 batching).
    #[allow(clippy::too_many_lines)]
    pub fn step_once(&self, now: i64) -> Result<StepOutcome, StoreError> {
        let claim_now = if self.has_custom_clock {
            self.clock.now_secs().max(now)
        } else {
            now
        };
        // First drain any prior failed claim rollback before claiming new deliveries (`M2`).
        self.drain_pending_reverts(claim_now)?;

        // Reconcile any laptop sleep/wake jump BEFORE `claim_next_delivery` can expire
        // deliveries; if reconciliation fails transiently, abort without expiring (`H4`)!
        if let Some(ref reconcile) = self.sleep_reconciler {
            reconcile()?;
        }
        let claim_now = if self.has_custom_clock {
            self.clock.now_secs().max(now)
        } else {
            now
        };

        let Some(claimed) = self.store.claim_next_delivery(
            &self.claim_owner,
            self.daemon_gen,
            claim_now,
            self.lane_filter,
        )?
        else {
            return Ok(StepOutcome::Idle);
        };

        if !self.hooks.after_claim(&claimed) {
            return Ok(StepOutcome::SimulatedCrashInClaimed {
                delivery_id: claimed.delivery_id,
            });
        }

        let dispatch = build_dispatch(&claimed);

        // Acquire dispatch barrier around dead-PID check, `commit_attempting`, AND hold it
        // continuously into native handoff initiation (`H11`, `M2b-04`). Peer/event deliveries
        // take the shared global-pause permit so `callyard pause` strictly fences out new peer
        // submissions, while Type-5 (`OperatorPriority`) bypasses `pause`!
        let permit = match claimed.lane {
            DeliveryLane::Peer => WorkerDispatchPermit::Peer(
                self.barrier
                    .acquire_peer_dispatch(&claimed.recipient_conv_id),
            ),
            DeliveryLane::OperatorPriority => {
                WorkerDispatchPermit::Priority(self.barrier.acquire(&claimed.recipient_conv_id))
            }
        };

        // Reconcile sleep again after waiting on the barrier; on any pre-attempt error,
        // ALWAYS revert `claimed -> stored` reliably so the recipient lane is never stranded (`H2`, `H4`, `M2`)!
        if let Some(ref reconcile) = self.sleep_reconciler
            && let Err(err) = reconcile()
        {
            self.revert_claim_reliably(&dispatch.delivery_id, claim_now);
            drop(permit);
            return Err(err);
        }

        // Compute fresh post-barrier timestamp for expiry, DND, and atomic stale-reminder
        // checks inside `commit_attempting` (`H1`, `H2`)!
        let commit_now = if self.has_custom_clock {
            self.clock.now_secs().max(claim_now)
        } else {
            claim_now
        };

        // Pre-attempting dead-PID check (`Medium 6`): if the registered root PID has already
        // exited (e.g., dead Codex session using CLI fallback), transition it offline and revert
        // `claimed -> stored` BEFORE spawning any subprocess or risking a permanent `unknown`!
        if claimed.root_pid > 0 && !self.probe.is_pid_alive(claimed.root_pid) {
            self.revert_claim_reliably(&dispatch.delivery_id, commit_now);
            let _ = self.store.detach_dead_attachment(
                &claimed.attachment_id,
                RestartCause::SessionReplaced,
                &format!(
                    "root PID {} exited (detected by delivery worker)",
                    claimed.root_pid
                ),
                commit_now,
            );
            drop(permit);
            return Ok(StepOutcome::FencedOutBeforeAttempting {
                delivery_id: dispatch.delivery_id,
            });
        }

        // `commit_attempting` performs expiry, atomic stale-owed-reminder guard (`H2`), live
        // pause/DND revalidation (`H1`), and attachment-gen fencing inside ONE `BEGIN IMMEDIATE` tx!
        let commit_res = self.store.commit_attempting(
            &dispatch.delivery_id,
            &self.claim_owner,
            self.daemon_gen,
            dispatch.expected_attachment_gen,
            &dispatch.attempt_id,
            &dispatch.rendered_envelope_sha256,
            commit_now,
        );
        let committed = match commit_res {
            Ok(c) => c,
            Err(err) => {
                // Reliably revert `claimed -> stored` (with retry queue fallback) so a transient
                // commit failure never strands the recipient's lane until daemon restart (`M2`, `H2`).
                self.revert_claim_reliably(&dispatch.delivery_id, commit_now);
                drop(permit);
                return Err(err);
            }
        };

        if !committed {
            drop(permit);
            return Ok(StepOutcome::FencedOutBeforeAttempting {
                delivery_id: dispatch.delivery_id,
            });
        }
        self.notify_events();

        if !self.hooks.after_attempting_commit(&dispatch) {
            drop(permit);
            return Ok(StepOutcome::SimulatedCrashAfterAttempting {
                delivery_id: dispatch.delivery_id,
                attempt_id: dispatch.attempt_id,
            });
        }

        // Hold `permit` right into `deliver_with_handoff`; the deliverer invokes the callback
        // immediately once native handoff initiation completes (before waiting for `/ack`).
        let outcome = self
            .deliverer
            .deliver_with_handoff(&dispatch, Box::new(move || drop(permit)));
        self.hooks.after_native_write(&dispatch, &outcome);

        // Compute post-handoff timestamp so retry backoff is NEVER already expired on return (`H3`).
        let finish_now = self.clock.now_secs().max(now);

        let persist_res: Result<DeliveryStatus, StoreError> = match outcome {
            DeliveryAttemptOutcome::Accepted {
                native_corr_id,
                guidance_delivered,
            } => {
                let status = self.store.record_attempt_accepted(
                    &dispatch.delivery_id,
                    &dispatch.attempt_id,
                    native_corr_id.as_deref(),
                    finish_now,
                );
                if status.is_ok() && dispatch.restore_guidance && guidance_delivered {
                    let _ = self
                        .store
                        .ack_guidance(&dispatch.conversation_id, dispatch.compaction_epoch);
                }
                status
            }
            DeliveryAttemptOutcome::RetryableError {
                reason,
                retry_after_secs,
            } => {
                let shift = u32::try_from(claimed.attempt_count.clamp(0, 5)).unwrap_or(0);
                let backoff = retry_after_secs
                    .max(1)
                    .saturating_mul(1i64 << shift)
                    .min(60);
                let status = self.store.record_attempt_retryable(
                    &dispatch.delivery_id,
                    &dispatch.attempt_id,
                    &reason,
                    finish_now.saturating_add(backoff),
                    finish_now,
                );
                // If the registered root PID exited during handoff, transition offline (`H3`).
                if claimed.root_pid > 0 && !self.probe.is_pid_alive(claimed.root_pid) {
                    let _permit = self.barrier.acquire(&claimed.recipient_conv_id);
                    let _ = self.store.detach_dead_attachment(
                        &claimed.attachment_id,
                        RestartCause::SessionReplaced,
                        &format!(
                            "root PID {} exited (detected by delivery worker)",
                            claimed.root_pid
                        ),
                        finish_now,
                    );
                }
                status
            }
            DeliveryAttemptOutcome::Uncertain { reason } => self.store.record_attempt_unknown(
                &dispatch.delivery_id,
                &dispatch.attempt_id,
                &reason,
                finish_now,
            ),
        };

        // Fallback safety (`Medium 7`): if persisting the primary attempt outcome failed
        // unexpectedly, try settling the row to `unknown` so the lane never stays stuck in `attempting`.
        let final_status = match persist_res {
            Ok(status) => {
                self.notify_events();
                status
            }
            Err(err) => {
                let _ = self.store.record_attempt_unknown(
                    &dispatch.delivery_id,
                    &dispatch.attempt_id,
                    &format!("failed to persist primary attempt outcome: {err}"),
                    finish_now,
                );
                self.notify_events();
                return Err(err);
            }
        };

        Ok(StepOutcome::Dispatched {
            delivery_id: dispatch.delivery_id,
            attempt_id: dispatch.attempt_id,
            final_status,
        })
    }
}

/// Renders a single Callyard delivery envelope with anti-header-forgery framing and
/// post-compaction guidance metadata (`ADR-0004`, `ADR-0009`).
pub fn build_dispatch(claimed: &ClaimedDelivery) -> DeliveryDispatch {
    let rendered_text = if claimed.msg_type == MessageType::Operator {
        if claimed.sender_conv_id.is_some() {
            format_agent_brb_notice(&claimed.sender_name, &claimed.short_id, &claimed.body)
        } else {
            format_operator_notice(&claimed.short_id, &claimed.body)
        }
    } else if claimed.msg_type == MessageType::Event {
        format_join_event(&claimed.sender_name, &claimed.short_id, &claimed.body)
    } else if claimed.sender_conv_id.is_none() {
        // Operator-origin ordinary mail (Info / Request / Reply) preserves canonical
        // `callyard operator #id type N:` framing so Claude envelope extraction & SHA-256
        // correlation stay 100% intact (`ADR-0012` §6, `I4`).
        format_operator_incoming_message(
            &claimed.short_id,
            claimed.msg_type,
            claimed.reply_to_short_id.as_deref(),
            &claimed.other_recipients,
            &claimed.body,
            DEFAULT_INLINE_BODY_LIMIT,
        )
    } else {
        format_incoming_message(
            &claimed.sender_name,
            &claimed.short_id,
            claimed.msg_type,
            claimed.reply_to_short_id.as_deref(),
            &claimed.other_recipients,
            &claimed.body,
            DEFAULT_INLINE_BODY_LIMIT,
        )
    };
    let rendered_envelope_sha256 = sha256_hex(rendered_text.as_bytes());
    let restore_guidance = claimed.guidance_delivered_epoch < claimed.compaction_epoch;
    let guidance_text = restore_guidance.then(|| STANDING_GUIDANCE.to_string());

    DeliveryDispatch {
        delivery_id: claimed.delivery_id.clone(),
        attempt_id: format!("atm-{}", Uuid::now_v7().simple()),
        msg_id: claimed.msg_id.clone(),
        short_id: claimed.short_id.clone(),
        msg_type: claimed.msg_type,
        harness: claimed.harness.clone(),
        conversation_id: claimed.recipient_conv_id.clone(),
        native_session_id: claimed.native_session_id.clone(),
        attachment_id: claimed.attachment_id.clone(),
        expected_attachment_gen: claimed.expected_attachment_gen,
        recipient_epoch: claimed.recipient_epoch,
        recipient_name: claimed.recipient_name.clone(),
        rendered_text,
        rendered_envelope_sha256,
        restore_guidance,
        compaction_epoch: claimed.compaction_epoch,
        guidance_text,
        endpoint_meta: claimed.endpoint_meta.clone(),
    }
}
