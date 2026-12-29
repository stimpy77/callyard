//! Per-user Callyard broker daemon (`M2a` core, extended in `M2b`/`M3`/`M4`/`M6`).
//!
//! Owns the Unix domain socket servers (`broker.sock` JSON-RPC, `hook.sock` outside-sandbox
//! hook channel, and `plugin.sock` HTTP-over-UDS), speaking-session authentication, hybrid
//! operator authority gate + bounded `yolo`, crash-safe commit-before-I/O 1:1 delivery workers,
//! dispatch barrier, and retention sweep.

pub mod auth;
pub mod broker;
pub mod companion_auth;
pub mod event_runner;
pub mod launchd;
pub mod plugin_http;
pub mod restarts;
pub mod selfcheck;
pub mod server;
pub mod sys;
pub mod worker;

use callyard_protocol::PROTOCOL_VERSION;

pub use auth::{
    ActionClass, AuthDecision, GuardrailState, OperatorSurface, Principal, authorize_control_action,
};
pub use broker::{Broker, BrokerConfig, Clock, SocketChannel, SystemClock};
pub use companion_auth::{
    CompanionSigningPolicy, EXPECTED_COMPANION_BUNDLE_NAME, EXPECTED_COMPANION_EXE_NAME,
    EXPECTED_COMPANION_SIGNING_ID, EnrolledCompanionTrust, StaticCompanionInfo,
    VerifiedCompanionPeer, default_companion_bundle_path, inspect_static_companion_bundle,
    is_forbidden_temp_path, validate_bundle_filesystem_hygiene, verify_dynamic_companion_peer,
};
pub use event_runner::{
    DEFAULT_EVENT_STREAM_CAPACITY, EVENT_RUNNER_DEPTH_ENV, EventCommandRunner, EventStreamHub,
    EventStreamSubscriber, MAX_CONCURRENT_EVENT_CMDS, MAX_EVENT_CMD_QUEUE, MAX_EVENT_CMD_RETRIES,
    validate_event_command_spec,
};
pub use launchd::{
    DEFAULT_LAUNCHD_LABEL, LaunchAgentConfig, LaunchAgentStatus, bootout_launch_agent_only,
    extract_plist_env_var, install_launch_agent, launch_agent_status, plist_path_for,
    render_launch_agent_plist, restart_launch_agent, start_launch_agent, stop_launch_agent,
    uninstall_launch_agent, validate_launchd_label,
};
pub use plugin_http::{DEFAULT_PLUGIN_ACK_TIMEOUT, PluginHub, parse_plugin_agent_argv};
pub use restarts::{RestartEngine, RestartProbeSummary, SLEEP_DETECT_THRESHOLD_SECS};
pub use selfcheck::{
    META_SELFCHECK_LAST_GEN, META_SELFCHECK_LAST_REPORT, META_SELFCHECK_VERSIONS, SelfCheckPaths,
    resolve_harness_version_cached, run_non_disruptive_self_check,
    run_non_disruptive_self_check_readonly, should_auto_trigger_self_check,
};
pub use server::{
    BROKER_SOCK_NAME, DB_FILE_NAME, DaemonServer, HOOK_SOCK_NAME, LOCK_FILE_NAME, PLUGIN_SOCK_NAME,
    ServerConfig,
};
pub use sys::{
    DirIdentity, MAX_SOCKET_PATH_BYTES, OperatorProbe, OperatorTerminalVerdict, OsOperatorProbe,
    PeerAgentIdentity, PeerCreds, acquire_daemon_lock, classify_agent_process_path_and_args,
    current_euid, current_ppid, default_runtime_dir, default_state_dir, ensure_socket_dir,
    env_key_is_agent_marker, find_harness_ancestor_pid, inspect_pid_agent_identity, is_pid_alive,
    is_pid_ancestor_of, is_pid_self_callyard_binary, now_epoch_secs, os_awake_uptime_secs,
    os_boot_epoch_secs, os_boot_id, peer_credentials, prepare_socket_path, process_cmdline,
    process_executable_path, process_executable_path_result, process_parent_pid,
    process_start_time_secs, restrict_socket_permissions, verify_client_endpoint,
    verify_dir_identity, verify_harness_executable_path, verify_pid_harness_executable,
};
pub use worker::{
    BarrierPermit, DeliveryWorker, DispatchBarrier, GlobalPausePermit, NoopWorkerHooks,
    PeerDispatchPermit, StepOutcome, WorkerStepHooks, build_dispatch,
};

/// Returns the wire protocol version served by this daemon build.
pub const fn served_protocol_version() -> u16 {
    PROTOCOL_VERSION
}
