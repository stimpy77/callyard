//! Restart cause analyzer, sleep-aware clock delta tracker, terminal host lifecycle probe,
//! and post-boot 10-minute `brb` welcome-back / operator summary monitor (`M3-02`, `M3-03`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use callyard_hosts::{
    CommandRunner, HostLifecycleEvent, HostSurfaceLocation, OsCommandRunner, OsWindowMeta,
    TerminalHostKind, host_for_kind_with_runner,
};
use callyard_notify::{AlertSoundPolicy, AlertUrgency, BasicAlert};
use callyard_protocol::RestartCause;
use callyard_store::{
    DEFAULT_POST_BOOT_MONITOR_SECS, HostAttachmentRecord, PostBootOperatorSummary,
};
use uuid::Uuid;

use crate::broker::Broker;

/// Minimum wall-vs-awake divergence (in seconds) treated as a real system sleep/wake jump
/// rather than NTP drift (`M3-02`).
pub const SLEEP_DETECT_THRESHOLD_SECS: i64 = 15;

/// Minimum awake interval between periodic host CLI `probe_lifecycle` polls when all tracked
/// session PIDs on a host remain alive (`L5`).
const HOST_CLI_PROBE_INTERVAL_AWAKE_SECS: i64 = 5;

#[derive(Debug, Clone, Copy)]
struct ClockSample {
    wall: i64,
    awake: i64,
    host_cli_probe_awake: Option<i64>,
    last_heartbeat_wall: Option<i64>,
}

fn is_valid_boot_id(boot_id: &str) -> bool {
    let t = boot_id.trim();
    !t.is_empty() && !t.starts_with("unknown-")
}

/// Summary returned by a startup or periodic restart probe pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestartProbeSummary {
    pub boot_id: String,
    pub restart_cause: Option<RestartCause>,
    pub sleep_gap_secs: i64,
    pub host_quits_detected: usize,
    pub dead_pids_detached: usize,
    pub operator_summaries_sent: usize,
}

/// Reconstructs a [`HostSurfaceLocation`] from a stored [`HostAttachmentRecord`].
pub fn host_surface_from_attachment(att: &HostAttachmentRecord) -> HostSurfaceLocation {
    let host_kind = TerminalHostKind::from_str(&att.host_kind).unwrap_or(TerminalHostKind::Plain);
    let os_window =
        serde_json::from_value::<OsWindowMeta>(att.os_window_meta.clone()).unwrap_or_default();
    HostSurfaceLocation {
        host_kind,
        host_instance: att.host_instance.clone().unwrap_or_default(),
        surface_id: att.host_surface.clone().unwrap_or_default(),
        socket_path: att
            .endpoint_meta
            .get("host_socket_path")
            .and_then(|v| v.as_str())
            .map(ToString::to_string),
        workspace_id: att
            .endpoint_meta
            .get("host_workspace_id")
            .and_then(|v| v.as_str())
            .map(ToString::to_string),
        pane_id: att
            .endpoint_meta
            .get("host_pane_id")
            .and_then(|v| v.as_str())
            .map(ToString::to_string),
        tab_id: att
            .endpoint_meta
            .get("host_tab_id")
            .and_then(|v| v.as_str())
            .map(ToString::to_string),
        tty: att
            .endpoint_meta
            .get("host_tty")
            .and_then(|v| v.as_str())
            .map(ToString::to_string),
        cwd: Some(att.cwd.clone()),
        resume_cmd: att.resume_cmd.clone(),
        os_window,
    }
}

/// Owns sleep-aware clock sampling, host-instance probing, and post-boot monitoring for a daemon.
pub struct RestartEngine {
    sample: Mutex<ClockSample>,
    host_runner: Arc<dyn CommandRunner>,
    post_boot_window_secs: i64,
    boot_transition_recorded: AtomicBool,
}

impl RestartEngine {
    pub fn new(initial_wall: i64, initial_awake: i64) -> Self {
        Self {
            sample: Mutex::new(ClockSample {
                wall: initial_wall,
                awake: initial_awake,
                host_cli_probe_awake: None,
                last_heartbeat_wall: None,
            }),
            host_runner: Arc::new(OsCommandRunner),
            post_boot_window_secs: DEFAULT_POST_BOOT_MONITOR_SECS,
            boot_transition_recorded: AtomicBool::new(false),
        }
    }

    #[must_use]
    pub fn with_host_runner(mut self, runner: Arc<dyn CommandRunner>) -> Self {
        self.host_runner = runner;
        self
    }

    #[must_use]
    pub fn with_post_boot_window_secs(mut self, secs: i64) -> Self {
        self.post_boot_window_secs = secs.max(1);
        self
    }

    /// Runs once on daemon cold start (`M3-02`, deduplicated over [`Self::on_daemon_start_fast`], `L6`).
    pub fn on_daemon_start(&self, broker: &Broker) -> RestartProbeSummary {
        let mut summary = self.on_daemon_start_fast(broker);
        if summary.restart_cause == Some(RestartCause::ServiceRestart) {
            let now = broker.clock().now_secs();
            let awake = broker.clock().awake_secs();
            {
                let mut s = self
                    .sample
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                s.host_cli_probe_awake = Some(awake);
            }
            let (hq, dead, _uncertain_dead) = self.inspect_live_hosts_and_pids(broker, now, true);
            summary.host_quits_detected = hq;
            summary.dead_pids_detached = dead;
        }
        summary
    }

    fn try_record_boot_transition(
        &self,
        broker: &Broker,
        boot_id: &str,
        boot_epoch: i64,
        awake: i64,
        now: i64,
    ) -> Option<bool> {
        if !is_valid_boot_id(boot_id) {
            self.boot_transition_recorded.store(true, Ordering::SeqCst);
            return None;
        }
        match broker
            .store()
            .record_boot_transition(boot_id, boot_epoch, awake, now)
        {
            Ok((rebooted, affected)) => {
                self.boot_transition_recorded.store(true, Ordering::SeqCst);
                if rebooted {
                    broker.emit_event(
                        "system_reboot_detected",
                        serde_json::json!({
                            "boot_id": boot_id,
                            "boot_epoch_secs": boot_epoch,
                            "awake_since_boot_secs": awake,
                            "affected_conversations": affected,
                        }),
                        now,
                    );
                }
                Some(rebooted)
            }
            Err(err) => {
                eprintln!(
                    "callyard-daemon: record_boot_transition failed (will retry on next tick): {err}"
                );
                None
            }
        }
    }

    /// Pure-SQLite boot-ID & stale-`--then` startup transition (zero host CLI subprocesses so
    /// sockets can bind immediately without waiting on potentially wedged hosts, `M12`).
    pub fn on_daemon_start_fast(&self, broker: &Broker) -> RestartProbeSummary {
        let now = broker.clock().now_secs();
        let awake = broker.clock().awake_secs();
        let boot_id = broker.clock().boot_id();
        let boot_epoch = broker.clock().boot_epoch_secs();

        {
            let mut s = self
                .sample
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            s.wall = now;
            s.awake = awake;
        }

        let daemon_uuid = Uuid::now_v7().to_string();
        let _ = broker.store().set_meta("last_daemon_uuid", &daemon_uuid);
        let _ = broker.store().mark_stale_launching_then_uncertain(now);

        let mut summary = RestartProbeSummary {
            boot_id: boot_id.clone(),
            ..RestartProbeSummary::default()
        };

        if let Some(rebooted) =
            self.try_record_boot_transition(broker, &boot_id, boot_epoch, awake, now)
        {
            summary.restart_cause = Some(if rebooted {
                RestartCause::MachineReboot
            } else {
                RestartCause::ServiceRestart
            });
        }

        summary.operator_summaries_sent = self.check_post_boot_monitors(broker, 0, now);
        summary
    }

    /// Periodic watchdog tick (`~1s` in `DaemonServer` or driven directly in tests):
    /// 1. Detects macOS sleep/wake jumps via `wall_delta - awake_delta >= 15s` -> adjusts expiry
    ///    and countdown clocks with **ZERO** restart notices and skips host-quit probes on the
    ///    wake tick (`H3`).
    /// 2. Expires timed-out active `brb` countdowns (`M4`) and marks dead-PID `launching_then`
    ///    runs as `then_uncertain` (`M6`).
    /// 3. Probes active terminal host instances (`cmux2`/`rex`/`tmux`) on a throttled cadence
    ///    (or immediately when tracked session PIDs exit, `L5`) and checks dead/reused PIDs.
    /// 4. Advances awake time on `post_boot_monitoring` `brb` runs and dispatches at-most-once
    ///    operator summary alerts asynchronously via `M2b`'s minimal notifier (`M11`).
    pub fn tick(&self, broker: &Broker) -> RestartProbeSummary {
        self.tick_with_options(broker, false)
    }

    /// Explicit restart probe (forces host CLI check immediately, used by `ProbeRestarts` RPC).
    pub fn probe_now(&self, broker: &Broker) -> RestartProbeSummary {
        self.tick_with_options(broker, true)
    }

    #[allow(clippy::too_many_lines)]
    fn tick_with_options(&self, broker: &Broker, force_host_cli: bool) -> RestartProbeSummary {
        let now = broker.clock().now_secs();
        let awake = broker.clock().awake_secs();
        let boot_id = broker.clock().boot_id();
        let boot_epoch = broker.clock().boot_epoch_secs();

        let mut summary = RestartProbeSummary {
            boot_id: boot_id.clone(),
            ..RestartProbeSummary::default()
        };

        // Retry boot transition FIRST (before writing any new heartbeat!) if startup hit a
        // transient SQLite lock error so a reboot is never silently lost (`R9-#1`).
        if !self.boot_transition_recorded.load(Ordering::SeqCst) {
            if let Some(true) =
                self.try_record_boot_transition(broker, &boot_id, boot_epoch, awake, now)
            {
                summary.restart_cause = Some(RestartCause::MachineReboot);
                summary.operator_summaries_sent = self.check_post_boot_monitors(broker, 0, now);
                return summary;
            }
            if !self.boot_transition_recorded.load(Ordering::SeqCst) {
                return summary;
            }
        }

        let (wall_delta, awake_delta, cli_interval_due, heartbeat_due) = {
            let mut s = self
                .sample
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let wd = now.saturating_sub(s.wall);
            let ad = awake.saturating_sub(s.awake).max(0);
            let due = s.host_cli_probe_awake.is_none_or(|prev| {
                awake.saturating_sub(prev) >= HOST_CLI_PROBE_INTERVAL_AWAKE_SECS
            });
            // Persist `last_daemon_alive_at` every 30s (well within the 120s shutdown window
            // without forcing excessive idle FULLFSYNC writes, `R9-#4`).
            let hb_due = s
                .last_heartbeat_wall
                .is_none_or(|prev| now.saturating_sub(prev) >= 30);
            if hb_due {
                s.last_heartbeat_wall = Some(now);
            }
            s.wall = now;
            s.awake = awake;
            (wd, ad, due, hb_due)
        };
        if heartbeat_due {
            let _ = broker.store().record_daemon_heartbeat(now);
        }

        let mut woke_from_sleep = false;
        if wall_delta > awake_delta.saturating_add(SLEEP_DETECT_THRESHOLD_SECS) {
            let sleep_gap = wall_delta.saturating_sub(awake_delta);
            if broker.store().apply_sleep_offset(sleep_gap, now).is_ok() {
                woke_from_sleep = true;
                summary.sleep_gap_secs = sleep_gap;
                broker.emit_event(
                    "system_wake_detected",
                    serde_json::json!({
                        "sleep_gap_secs": sleep_gap,
                        "wall_delta_secs": wall_delta,
                        "awake_delta_secs": awake_delta,
                    }),
                    now,
                );
            }
        }

        // Expire timed-out `active` `brb` countdowns so stale runs don't stay `active` (`M4`).
        let _ = broker.store().expire_timed_out_brb_runs(now);

        // Transition any `launching_then` run whose claiming terminal PID exited OR was reused (`M6`, `L4`).
        if let Ok(launching) = broker.store().list_launching_then_runs() {
            for (run_id, pid_opt, claimed_at) in launching {
                let vanished = match pid_opt {
                    Some(pid) if pid > 0 => {
                        !broker.probe().is_pid_alive(pid)
                            || broker
                                .probe()
                                .pid_start_time(pid)
                                .is_some_and(|start| start > claimed_at.saturating_add(2))
                    }
                    _ => now.saturating_sub(claimed_at) > 600,
                };
                if vanished {
                    let _ = broker.store().mark_launching_then_run_uncertain(
                        &run_id,
                        "invoking operator terminal exited mid-launch; never rerun",
                        now,
                    );
                }
            }
        }

        // Skip host-CLI quit classification on the wake tick so slow post-wake CLIs never cause
        // false `HostQuit` detaches (`H3`).
        let allow_host_cli = !woke_from_sleep && (force_host_cli || cli_interval_due);
        if allow_host_cli {
            let mut s = self
                .sample
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            s.host_cli_probe_awake = Some(awake);
        }

        let (hq, dead, uncertain_dead) =
            self.inspect_live_hosts_and_pids(broker, now, allow_host_cli);
        summary.host_quits_detected = hq;
        summary.dead_pids_detached = dead;
        if hq > 0 {
            summary.restart_cause = Some(RestartCause::HostQuit);
        } else if dead > 0 {
            summary.restart_cause = if uncertain_dead > 0 && uncertain_dead == dead {
                Some(RestartCause::Uncertain)
            } else {
                Some(RestartCause::SessionReplaced)
            };
        }

        summary.operator_summaries_sent = self.check_post_boot_monitors(broker, awake_delta, now);
        summary
    }

    /// Runs immediately when a joined session registers or reconnects (in either startup order:
    /// service-first OR session-first!), delivering at-most-once welcome-back or unplanned
    /// restart notices and immediately finishing post-boot monitors if all members are back!
    pub fn on_session_reconnected(
        &self,
        broker: &Broker,
        conversation_id: &str,
    ) -> (usize, usize, usize) {
        let now = broker.clock().now_secs();
        let boot_id = broker.clock().boot_id();
        let outcome = match broker
            .store()
            .deliver_reconnect_notices(conversation_id, &boot_id, now)
        {
            Ok(outcome) => outcome,
            Err(err) => {
                eprintln!(
                    "callyard-daemon: deliver_reconnect_notices failed for `{conversation_id}`: {err}"
                );
                return (0, 0, 0);
            }
        };

        if outcome.welcome_back_sent > 0 || outcome.unplanned_notice_sent > 0 {
            broker.emit_event(
                "restart_notice_enqueued",
                serde_json::json!({
                    "conversation_id": conversation_id,
                    "cause": outcome.cause.map(RestartCause::as_str),
                    "welcome_back_sent": outcome.welcome_back_sent,
                    "unplanned_notice_sent": outcome.unplanned_notice_sent,
                }),
                now,
            );
        }

        let summaries = self.check_post_boot_monitors(broker, 0, now);
        (
            outcome.welcome_back_sent,
            outcome.unplanned_notice_sent,
            summaries,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn inspect_live_hosts_and_pids(
        &self,
        broker: &Broker,
        now: i64,
        allow_periodic_host_cli: bool,
    ) -> (usize, usize, usize) {
        let Ok(attachments) = broker.store().list_active_host_attachments() else {
            return (0, 0, 0);
        };
        let worker_detached = broker
            .store()
            .list_recent_worker_detached_host_attachments(now.saturating_sub(10))
            .unwrap_or_default();
        if attachments.is_empty() && worker_detached.is_empty() {
            return (0, 0, 0);
        }

        // 1. Group active AND recently worker-detached attachments by `(host_kind, host_instance)`
        //    so a delivery worker detaching a dead PID before `RestartEngine` never masks a
        //    `HostQuit` or `Uncertain` host classification (`R7-#4`).
        let mut grouped: BTreeMap<(String, String), Vec<&HostAttachmentRecord>> = BTreeMap::new();
        for att in attachments.iter().chain(worker_detached.iter()) {
            if matches!(att.host_kind.as_str(), "cmux2" | "rex" | "tmux")
                && let Some(ref inst) = att.host_instance
                && !inst.trim().is_empty()
            {
                grouped
                    .entry((att.host_kind.clone(), inst.clone()))
                    .or_default()
                    .push(att);
            }
        }

        let mut quit_hosts: BTreeSet<(String, String)> = BTreeSet::new();
        let mut alive_hosts: BTreeSet<(String, String)> = BTreeSet::new();
        let mut host_status_unknown: BTreeSet<(String, String)> = BTreeSet::new();
        let mut host_quits_detected = 0usize;
        for ((kind_str, inst), group_atts) in grouped {
            let Ok(kind) = TerminalHostKind::from_str(&kind_str) else {
                continue;
            };
            // Cheap zero-subprocess root-PID liveness check first (`H3`, `L5`):
            // - If ALL tracked attachments on this host instance have dead root PIDs, probe
            //   immediately even between 5s intervals!
            // - If ANY tracked attachment still has a live non-reused root PID, refuse to record
            //   `HostQuit` unless the host CLI confirms a genuine server/app restart (`H3`)!
            let all_roots_dead = !group_atts.is_empty()
                && group_atts
                    .iter()
                    .all(|a| a.root_pid > 0 && !broker.probe().is_pid_alive(a.root_pid));
            if !all_roots_dead && !allow_periodic_host_cli {
                continue;
            }
            let surfaces: Vec<HostSurfaceLocation> = group_atts
                .iter()
                .map(|a| host_surface_from_attachment(a))
                .collect();
            let host = host_for_kind_with_runner(kind, Arc::clone(&self.host_runner));
            match host.probe_lifecycle(&inst, &surfaces) {
                Ok(events) => {
                    let mut saw_known_state = false;
                    for ev in events {
                        match ev {
                            HostLifecycleEvent::HostQuit { reason, .. } => {
                                saw_known_state = true;
                                let confirmed_restart = reason.contains("restarted");
                                if !all_roots_dead && !confirmed_restart {
                                    // Live session root PIDs still exist on this host instance — do NOT
                                    // falsely classify a transient CLI failure as `HostQuit` (`H3`)!
                                    break;
                                }
                                if let Ok(affected) = broker
                                    .store()
                                    .record_host_quit(&kind_str, &inst, &reason, now)
                                    && affected > 0
                                {
                                    host_quits_detected += 1;
                                    quit_hosts.insert((kind_str.clone(), inst.clone()));
                                    broker.emit_event(
                                        "host_quit_detected",
                                        serde_json::json!({
                                            "host_kind": kind_str,
                                            "host_instance": inst,
                                            "reason": reason,
                                            "affected_conversations": affected,
                                        }),
                                        now,
                                    );
                                }
                                break;
                            }
                            HostLifecycleEvent::HostAlive { .. } => {
                                saw_known_state = true;
                                alive_hosts.insert((kind_str.clone(), inst.clone()));
                            }
                            HostLifecycleEvent::SurfaceClosed { .. } => {}
                        }
                    }
                    if !saw_known_state {
                        host_status_unknown.insert((kind_str.clone(), inst.clone()));
                    }
                }
                Err(_) => {
                    // Host CLI timed out or failed to spawn: host status is genuinely uncertain (`R6-#6`).
                    host_status_unknown.insert((kind_str.clone(), inst.clone()));
                }
            }
        }

        // Finalize any recently worker-detached attachments whose host was confirmed alive or
        // uncertain (hosts that quit were already upgraded to `host_quit` by `record_host_quit`, `R7-#4`).
        for att in &worker_detached {
            if let Some(ref inst) = att.host_instance {
                let key = (att.host_kind.clone(), inst.clone());
                if quit_hosts.contains(&key) {
                    continue;
                }
                if host_status_unknown.contains(&key) {
                    let detail = format!(
                        "root PID {} exited while terminal host `{}` status could not be confirmed",
                        att.root_pid, att.host_kind
                    );
                    let _ = broker.store().finalize_worker_detached_cause(
                        &att.conversation_id,
                        RestartCause::Uncertain,
                        &detail,
                        now,
                    );
                } else if alive_hosts.contains(&key) {
                    let detail = format!("root PID {} exited", att.root_pid);
                    let _ = broker.store().finalize_worker_detached_cause(
                        &att.conversation_id,
                        RestartCause::SessionReplaced,
                        &detail,
                        now,
                    );
                }
            }
        }

        // 2. Check individual attachments whose host is still alive (or uncertain!) for dead or reused root PIDs.
        let mut dead_pids_detached = 0usize;
        let mut uncertain_dead_pids = 0usize;
        for att in &attachments {
            if let Some(ref inst) = att.host_instance
                && quit_hosts.contains(&(att.host_kind.clone(), inst.clone()))
            {
                continue;
            }
            if att.root_pid == 0 {
                continue;
            }
            let alive = broker.probe().is_pid_alive(att.root_pid);
            let reused = if alive
                && let Some(recorded_start) = att.root_pid_start_time
                && let Some(actual_start) = broker.probe().pid_start_time(att.root_pid)
            {
                (actual_start - recorded_start).abs() > 2
            } else {
                false
            };

            if !alive || reused {
                let is_host_uncertain = att.host_instance.as_ref().is_some_and(|inst| {
                    host_status_unknown.contains(&(att.host_kind.clone(), inst.clone()))
                });
                let cause = if is_host_uncertain {
                    RestartCause::Uncertain
                } else {
                    RestartCause::SessionReplaced
                };
                let detail = if is_host_uncertain {
                    format!(
                        "root PID {} exited while terminal host `{}` status could not be confirmed",
                        att.root_pid, att.host_kind
                    )
                } else if reused {
                    format!("root PID {} start time changed (PID reused)", att.root_pid)
                } else {
                    format!("root PID {} exited", att.root_pid)
                };
                if let Ok(Some(_)) =
                    broker
                        .store()
                        .detach_dead_attachment(&att.attachment_id, cause, &detail, now)
                {
                    dead_pids_detached += 1;
                    if is_host_uncertain {
                        uncertain_dead_pids += 1;
                    }
                }
            }
        }

        (host_quits_detected, dead_pids_detached, uncertain_dead_pids)
    }

    fn check_post_boot_monitors(&self, broker: &Broker, awake_delta: i64, now: i64) -> usize {
        let Ok(summaries) =
            broker
                .store()
                .advance_post_boot_monitors(awake_delta, self.post_boot_window_secs, now)
        else {
            return 0;
        };

        let mut sent = 0usize;
        for summary in summaries {
            Self::dispatch_operator_summary(broker, &summary, now);
            sent += 1;
        }
        sent
    }

    fn dispatch_operator_summary(broker: &Broker, summary: &PostBootOperatorSummary, now: i64) {
        let title = if summary.all_returned {
            format!(
                "Callyard brb #{}: all members back online",
                summary.short_id
            )
        } else {
            format!(
                "Callyard brb #{}: {} member(s) still offline",
                summary.short_id,
                summary.missing_members.len()
            )
        };
        let mut body = if summary.restored_members.is_empty() {
            "Restored: none.".to_string()
        } else {
            format!(
                "Restored: {}.",
                summary
                    .restored_members
                    .iter()
                    .map(|n| format!("@{n}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        if !summary.missing_members.is_empty() {
            body.push_str("\nStill offline (resume commands):");
            for (name, cmd) in &summary.missing_members {
                let _ = write!(body, "\n  @{name}: {cmd}");
            }
        }

        let alert = BasicAlert {
            alert_id: format!("brb-summary-{}", summary.short_id),
            title,
            body,
            urgency: AlertUrgency::Normal,
            sound: AlertSoundPolicy::SystemDefault,
        };

        broker.emit_event(
            "brb_post_boot_summary",
            serde_json::json!({
                "run_id": summary.run_id,
                "short_id": summary.short_id,
                "all_returned": summary.all_returned,
                "restored_members": summary.restored_members,
                "missing_members": summary.missing_members,
            }),
            now,
        );

        // Dispatch the desktop alert on a background thread so `RegisterSession` NEVER blocks
        // waiting up to 10s on `CallyardNotifier` (`M11`), and record the alert outcome in
        // `event_log` (`L2`).
        let notifier = Arc::clone(broker.notifier());
        let store = Arc::clone(broker.store());
        let event_hub = Arc::clone(broker.event_hub());
        let clock = Arc::clone(broker.clock());
        let run_id = summary.run_id.clone();
        let short_id = summary.short_id.clone();
        std::thread::spawn(move || {
            let outcome = notifier.send_alert(&alert);
            let done_now = clock.now_secs();
            let (alert_ok, alert_error) = match outcome {
                Ok(()) => (true, None),
                Err(err) => (false, Some(err.to_string())),
            };
            let _ = event_hub.append_and_publish(
                &store,
                "brb_post_boot_summary_alert_outcome",
                serde_json::json!({
                    "run_id": run_id,
                    "short_id": short_id,
                    "alert_ok": alert_ok,
                    "alert_error": alert_error,
                }),
                done_now,
            );
        });
    }
}
