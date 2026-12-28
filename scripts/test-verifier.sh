#!/usr/bin/env bash
# Regression test suite for scripts/verify-milestone.sh (macOS /bin/bash 3.2 compatible).
#
# 1. Verifies uncompleted future gates fail closed:
#    - isolated `check_m1a` and `check_m1b` fail on an empty repo fixture;
#    - isolated `check_m2a`..`check_m7d` AND cumulative `./scripts/verify-milestone.sh m2a`
#      fail on the current repo.
# 2. Builds one complete realistic M1a + M1b passing fixture in a disposable temp dir using
#    the REAL `probes/m1b/*.py`, `probes/m1b/_common.py`, and `probes/m1b/test_common.py`
#    (zero padded empty stubs!) plus realistic raw Markdown telemetry and complete typed
#    observations for all 33 M1b cases, and asserts PASS.
# 3. Mutates that passing fixture across every adversarial bypass reproduced during the
#    M0.2, M1a, M1b Round 1, and M1b Round 2 cross-vendor reviews (including an exhaustive
#    per-key sweep removing every single typed observation and replacing version/sandbox/
#    permission on all 33 cases) and asserts EVERY mutation turns the verifier RED.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TMP_WORK="$(mktemp -d /tmp/callyard-verifier-test.XXXXXX)"
trap 'rm -rf "$TMP_WORK"' EXIT

pass_msg() { echo "PASS: $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

run_verifier_fn() {
  local workdir="$1"
  local expr="$2"
  local func_file="$TMP_WORK/verifier-funcs.sh"
  # Use a real temp file rather than process substitution `source <(...)`,
  # which silently loads nothing on macOS built-in /bin/bash 3.2.
  sed '/^echo "==> Callyard verification/,$d' "$workdir/scripts/verify-milestone.sh" > "$func_file"
  (
    cd "$workdir"
    "${BASH:-/bin/bash}" -c "set -euo pipefail; source \"$func_file\"; $expr"
  )
}

echo "==> [1/8] Empty/uncompleted future gates must fail closed (isolated + cumulative)"
EMPTY_FIX="$TMP_WORK/empty"
mkdir -p "$EMPTY_FIX/scripts"
cp scripts/verify-milestone.sh "$EMPTY_FIX/scripts/verify-milestone.sh"
for fn in check_m1a check_m1b check_m2a check_m2b check_m3 check_m4 check_m45a check_m45b check_m5 check_m55 check_m6; do
  if out="$(run_verifier_fn "$EMPTY_FIX" "$fn" 2>&1)"; then
    die "unexpected isolated pass on empty repo for $fn"
  fi
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | tail -n 1 || true)"
  [[ -n "$fail_line" ]] || die "isolated failure for $fn on empty repo produced no FAIL: diagnostic (output was: $out)"
  pass_msg "isolated fail [$fn on empty repo]: $fail_line"
done

for fn in check_m7a check_m7b check_m7c check_m7d; do
  if out="$(run_verifier_fn "$ROOT_DIR" "$fn" 2>&1)"; then
    die "unexpected isolated pass on untouched repo for $fn"
  fi
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | tail -n 1 || true)"
  [[ -n "$fail_line" ]] || die "isolated failure for $fn produced no FAIL: diagnostic (output was: $out)"
  pass_msg "isolated fail [$fn]: $fail_line"
done

if out="$("${BASH:-/bin/bash}" ./scripts/verify-milestone.sh m7a 2>&1)"; then
  die "unexpected cumulative pass for ./scripts/verify-milestone.sh m7a on pre-M7a repo"
fi
fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | tail -n 1 || true)"
[[ -n "$fail_line" ]] || die "cumulative failure for m7a produced no FAIL: diagnostic (output was: $out)"
pass_msg "cumulative fail [verify-milestone.sh m7a]: $fail_line"

echo "==> [2/6] Building realistic non-stub M1a + M1b passing fixture in disposable temp dir"
FIX="$TMP_WORK/fixture"
mkdir -p "$FIX/docs/adr" "$FIX/docs/evidence/M1a" "$FIX/docs/evidence/M1b" "$FIX/docs/evidence/M2a" \
         "$FIX/probes/m1a" "$FIX/probes/m1b" "$FIX/scripts" "$FIX/crates/callyard-harnesses/src"
cp scripts/verify-milestone.sh "$FIX/scripts/verify-milestone.sh"
cp Cargo.toml "$FIX/Cargo.toml"

# Copy REAL probe scripts, shared library, and unit test suite (zero padded stubs — L3 fix!)
cp probes/m1a/*.py "$FIX/probes/m1a/"
cp probes/m1b/_common.py probes/m1b/test_common.py \
   probes/m1b/01-subagents-hooks-guidance.py \
   probes/m1b/02-clear-lineage.py \
   probes/m1b/03-focus-alerts.py \
   probes/m1b/04-ts-harness-smoke.py \
   "$FIX/probes/m1b/"
chmod +x "$FIX/probes/m1a/"*.py "$FIX/probes/m1b/"0*.py

for n in 0005 0006 0007 0008; do
  cat > "$FIX/docs/adr/${n}-fixture.md" <<EOF
# ADR-${n}: Fixture ADR
- **Status:** \`ACCEPTED\`
EOF
done

for n in 0009 0010; do
  cat > "$FIX/docs/adr/${n}-fixture.md" <<EOF
# ADR-${n}: Fixture ADR
- **Status:** \`ACCEPTED\`
- Qualified versions: \`claude 2.1.353\`, \`codex 0.179.0\`, \`agy 1.6.1\`, \`pi 1.10.0\`, \`omp 19.8.6\`, \`opencode 2.6.3\`.
EOF
done

cat > "$FIX/docs/adr/0011-fixture.md" <<EOF
# ADR-0011: Fixture ADR
- **Status:** \`ACCEPTED\`
- Host OS: \`macOS 27.3 (26C62)\`.
EOF

for f in 01-sandbox-transports 02-delivery-routes 03-operator-auth 04-session-auth; do
  echo "# Redacted evidence for $f" > "$FIX/docs/evidence/M1a/${f}.md"
done

python3 -B - "$FIX" <<'PY'
import hashlib, importlib.util, json, os, sys
sys.dont_write_bytecode = True
fix = sys.argv[1]

def write_json(rel, data):
    with open(os.path.join(fix, rel), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        h.update(fh.read())
    return h.hexdigest()

def load_probe(name):
    p = os.path.join(fix, "probes", "m1b", f"{name}.py")
    pdir = os.path.dirname(p)
    if pdir not in sys.path:
        sys.path.insert(0, pdir)
    sys.modules.pop("_common", None)
    spec = importlib.util.spec_from_file_location(f"fix_{name.replace('-', '_')}", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

common_sha = sha256_file(os.path.join(fix, "probes", "m1b", "_common.py"))
m1b_groups = [
    "01-subagents-hooks-guidance",
    "02-clear-lineage",
    "03-focus-alerts",
    "04-ts-harness-smoke",
]
probe_shas = {
    g: sha256_file(os.path.join(fix, "probes", "m1b", f"{g}.py"))
    for g in m1b_groups
}
mods = {g: load_probe(g) for g in m1b_groups}

vers = {
    "claude": "2.1.353",
    "codex": "0.179.0",
    "agy": "1.6.1",
    "pi": "1.10.0",
    "omp": "19.8.6",
    "opencode": "2.6.3",
    "macos-focus": "macOS 27.3 (26C62)",
}

def rec(cid, grp, h, route, scen, sm="default", pm="default", status="pass", fb=None, signoff=None, notes="verified", m="M1a", obs=None, ver=None):
    obj = {
        "case_id": cid, "group": grp, "harness": h, "route": route, "scenario": scen,
        "version": ver or vers.get(h, "1.0.0"), "sandbox_mode": sm, "permission_mode": pm, "status": status,
        "fallback_tested": fb, "signoff_note": signoff,
        "evidence_file": f"docs/evidence/{m}/{grp}.md", "notes": notes,
    }
    if obs is not None:
        obj["observations"] = obs
    return obj

# --- M1a fixture ---
write_json("docs/evidence/M1a/01-sandbox-transports.result.json", [
    rec("m1a-01-claude-def", "01-sandbox-transports", "claude", "uds", "default-unsandboxed", sm="default", pm="allowedTools-Bash"),
    rec("m1a-01-claude", "01-sandbox-transports", "claude", "uds", "default-sandbox", sm="sandbox-enabled", pm="allowedTools-Bash"),
    rec("m1a-01-codex-def", "01-sandbox-transports", "codex", "pretool-hook-uds", "default-sandbox", sm="default", pm="never", status="fallback_verified", fb="outside-helper"),
    rec("m1a-01-codex-ww", "01-sandbox-transports", "codex", "pretool-hook-uds", "workspace-write", sm="workspace-write", pm="never", status="fallback_verified", fb="outside-helper"),
    rec("m1a-01-codex-dfa", "01-sandbox-transports", "codex", "pretool-hook-uds", "danger-full-access", sm="danger-full-access", pm="never"),
    rec("m1a-01-agy-def", "01-sandbox-transports", "agy", "uds", "default-unsandboxed", sm="default", pm="dangerously-skip-permissions"),
    rec("m1a-01-agy", "01-sandbox-transports", "agy", "uds", "default-sandbox", sm="sandbox", pm="default"),
    rec("m1a-01-agy-skip", "01-sandbox-transports", "agy", "uds", "sandbox-skip-permissions", sm="sandbox", pm="dangerously-skip-permissions"),
    rec("m1a-01-hygiene", "01-sandbox-transports", "os", "uds", "socket-dir-hygiene"),
])
write_json("docs/evidence/M1a/02-delivery-routes.result.json", [
    rec("m1a-02-claude-raw-cand", "02-delivery-routes", "claude", "raw-inbox-socket", "idle-delivery-no-human-input", status="candidate_failed"),
    rec("m1a-02-claude-plugin", "02-delivery-routes", "claude", "in-session-plugin", "idle-delivery-no-human-input", status="pass"),
    rec("m1a-02-codex", "02-delivery-routes", "codex", "app-server-queue", "idle-delivery-no-human-input", status="pass"),
    rec("m1a-02-codex-cli", "02-delivery-routes", "codex", "codex-queue-cli", "idle-delivery-no-human-input", status="candidate_failed"),
    rec("m1a-02-agy-agentapi", "02-delivery-routes", "agy", "agentapi-send-message", "idle-delivery-no-human-input", sm="sandbox", pm="default", status="pass"),
    rec("m1a-02-agy-preinv", "02-delivery-routes", "agy", "preinvocation-inject-steps", "command-intercept-and-fallback", sm="sandbox", pm="default", status="pass"),
])
write_json("docs/evidence/M1a/03-operator-auth.result.json", [
    rec("m1a-03-iso-claude-def", "03-operator-auth", "claude", "sandbox", "isolation-audit", sm="default", pm="allowedTools-Bash"),
    rec("m1a-03-iso-claude", "03-operator-auth", "claude", "sandbox", "isolation-audit", sm="sandbox-enabled", pm="allowedTools-Bash"),
    rec("m1a-03-iso-codex-def", "03-operator-auth", "codex", "sandbox", "isolation-audit", sm="default", pm="never"),
    rec("m1a-03-iso-codex-ww", "03-operator-auth", "codex", "sandbox", "isolation-audit", sm="workspace-write", pm="never"),
    rec("m1a-03-iso-codex-dfa", "03-operator-auth", "codex", "sandbox", "isolation-audit", sm="danger-full-access", pm="never"),
    rec("m1a-03-iso-agy-def", "03-operator-auth", "agy", "sandbox", "isolation-audit", sm="default", pm="dangerously-skip-permissions"),
    rec("m1a-03-iso-agy", "03-operator-auth", "agy", "sandbox", "isolation-audit", sm="sandbox", pm="default"),
    rec("m1a-03-iso-agy-skip", "03-operator-auth", "agy", "sandbox", "isolation-audit", sm="sandbox", pm="dangerously-skip-permissions"),
    rec("m1a-03-env-stripped", "03-operator-auth", "os", "uds", "env-stripped-agent-shell"),
    rec("m1a-03-human-claude", "03-operator-auth", "claude", "shell", "human-input-signal", sm="sandbox-enabled", pm="allowedTools-Bash"),
    rec("m1a-03-human-codex", "03-operator-auth", "codex", "shell", "human-input-signal", sm="workspace-write", pm="never"),
    rec("m1a-03-ppid1", "03-operator-auth", "os", "uds", "ppid-1-detached"),
    rec("m1a-03-launchctl", "03-operator-auth", "os", "uds", "launchctl", status="known_limitation_signed_off", signoff="Operator accepted ADR-0007"),
    rec("m1a-03-tmux", "03-operator-auth", "tmux", "tty", "tmux-send-keys", status="known_limitation_signed_off", signoff="Operator accepted ADR-0007"),
    rec("m1a-03-cmux", "03-operator-auth", "cmux2", "tty", "cmux-terminal-send", status="known_limitation_signed_off", signoff="Operator accepted ADR-0007"),
    rec("m1a-03-bang", "03-operator-auth", "claude", "shell", "bang-escape-distinguishability", status="fallback_verified", fb="use /callyard brb"),
    rec("m1a-03-brb-block", "03-operator-auth", "claude", "shell", "brb-foreground-blocking"),
])
write_json("docs/evidence/M1a/04-session-auth.result.json", [
    rec("m1a-04-claude", "04-session-auth", "claude", "uds", "joint-transport-sibling-auth", sm="sandbox-enabled", pm="allowedTools-Bash"),
    rec("m1a-04-codex-ww", "04-session-auth", "codex", "pretool-hook-uds", "joint-transport-sibling-auth", sm="workspace-write", pm="never"),
    rec("m1a-04-codex-dfa", "04-session-auth", "codex", "pretool-hook-uds", "joint-transport-sibling-auth", sm="danger-full-access", pm="never"),
])

# --- M1b full 33-case realistic raw telemetry -> derived via REAL probe build_verdicts() ---
all_six = ["claude", "codex", "agy", "pi", "omp", "opencode"]
sm_sub = {"claude": "strict-mcp-local-settings", "codex": "danger-full-access", "agy": "unsandboxed-no-server", "pi": "isolated-agent-dir", "omp": "isolated-agent-dir", "opencode": "isolated-home-ephemeral-db"}
pm_sub = {"claude": "allowed-tools-scoped", "codex": "approval-never", "agy": "dangerously-skip-permissions", "pi": "no-approve", "omp": "default", "opencode": "default"}
sm_def = {"claude": "strict-mcp-local-settings", "codex": "workspace-write", "agy": "unsandboxed-no-server", "pi": "isolated-agent-dir", "omp": "isolated-agent-dir", "opencode": "isolated-home-ephemeral-db"}
pm_def = {"claude": "default", "codex": "approval-never", "agy": "default", "pi": "default", "omp": "default", "opencode": "default"}
wd_ok = {"operator_profiles_unchanged": True, "checked_files_count": 9, "changed_files": [], "preexisting_agy_convs_untouched": True, "missing_preexisting_agy_count": 0}

# Group 01 raw telemetry
g1_sub_raw, g1_ovh_raw, g1_guid_raw = {}, {}, {}
for h in all_six:
    raw_s = {
        "harness": h, "version": vers[h], "sandbox_mode": sm_sub[h], "permission_mode": pm_sub[h],
        "root_send_correlated": True, "root_reply_correlated": True, "incoming_mail_correlated": True,
        "native_incoming_route_verified": True, "incoming_lookalike_rejected": True,
        "broker_direct_cli_negative_controls": {
            "unreg_send_403": True, "unreg_join_403": True,
            "same_sid_noticket_send_403": True, "same_sid_noticket_join_403": True,
            "all_passed": True,
        },
        "broker_direct_cli_negative_controls_passed": True,
        "unrelated_cmd_ignored": True, "child_join_rejected_by_guard": True, "child_send_rejected_by_guard": True,
        "child_rejected_by_guard": True, "broker_child_writes": 0, "broker_child_registrations": 0,
    }
    if h == "claude":
        raw_s.update({
            "rc": 0, "incoming_turn_rc": 0, "custom_root_rc": 0,
            "claude_purge_rc": 0, "claude_purge_ok": True,
            "sub_shares_root_session_id": True, "sub_agent_id_nonempty": True,
            "custom_agent_root_hook_observed": True, "narrow_bash_matcher_only": True,
            "sanitized_event_trace_count": 2,
            "sanitized_event_trace": [
                {"has_agent_id": False, "has_tool_use_id": True, "blocked": False},
                {"has_agent_id": True, "has_tool_use_id": True, "blocked": True},
            ],
            "claude_config_guard": {
                "orig_existed": True, "restored_mode": "external_replacement_preserved",
                "exact_snapshot_restored": False, "external_edit_detected": False,
                "claude_json_verified_clean": True, "settings_json_unchanged": True,
            },
            "claude_json_verified_clean": True, "claude_settings_sha_unchanged": True,
        })
    elif h == "codex":
        raw_s.update({
            "rc": 0, "incoming_turn_rc": 0,
            "hook_trust_override": "dangerously-bypass-hook-trust",
            "turn_id_linked": True, "sub_shares_root_session_id": True, "sub_agent_id_nonempty": True,
            "rollout_parent_matches_root": True, "narrow_bash_matcher_only": True,
            "sanitized_event_trace_count": 2,
            "sanitized_event_trace": [
                {"has_agent_id": False, "has_tool_use_id": True, "blocked": False},
                {"has_agent_id": True, "has_tool_use_id": True, "blocked": True},
            ],
        })
    elif h == "agy":
        raw_s.update({
            "rc": 0, "incoming_turn_rc": 0,
            "conv_id_differs_root_matches": True, "sub_source_metadata_shows_child": True,
            "narrow_run_command_matcher_only": True, "cleanup_rcs": [], "cleanup_all_zero": True,
            "agy_settings_guard_clean": True,
            "sanitized_event_trace_count": 2,
            "sanitized_event_trace": [
                {"is_root": True, "has_tc_id": True, "blocked": False},
                {"is_root": False, "has_tc_id": True, "blocked": True},
            ],
        })
    elif h == "pi":
        raw_s.update({"root_spawned_child_rejected": True, "tool_inventory_checked_dynamically": True, "tool_inventory": {"inventory_resolved": True, "has_native_subagent_tool": False, "builtin_tool_modules": ["bash", "read"]}})
    elif h == "omp":
        raw_s["in_process_task_subagent_detected"] = True
    elif h == "opencode":
        raw_s.update({
            "fail_closed_parent_lookup_enforced": True,
            "fail_closed_parent_lookup_controls": {"passed": True, "empty": True, "mismatch": True, "unavailable": True, "rejected": True},
            "subagent_parent_vs_fork_distinguished": True, "call_id_session_msg_tool_matched": True,
            "unauth_rejected_401": True, "listener_closed_on_cleanup": True,
        })
    g1_sub_raw[h] = raw_s

    kind = {"pi": "extension_slash_command", "omp": "extension_slash_command", "opencode": "plugin_command_api", "codex": "skill_catalog", "claude": "plugin_slash_command", "agy": "preinvocation_hook_intercept"}[h]
    raw_o = {"harness": h, "version": vers[h], "sandbox_mode": sm_def[h], "permission_mode": pm_def[h], "command_surface_kind": kind, "command_surface_installed": True, "command_surface_loaded": True, "api_prompt_digest_observable": h in ("codex", "pi", "omp", "opencode"), "mcp_tools_added": 0, "idle_ready_observed": True, "zero_startup_model_turns": True}
    if h in ("pi", "omp", "opencode"):
        raw_o.update({"system_chars_baseline": 2000, "system_chars_installed": 2000, "system_chars_delta": 0, "system_prompt_sha256_equal": True, "tools_sha256_equal": True, "system_sha256_baseline": "a" * 64, "system_sha256_installed": "a" * 64, "startup_api_calls": 0})
        if h == "opencode":
            raw_o.update({"unauth_rejected_401": True, "listener_closed_on_cleanup": True})
    elif h == "codex":
        raw_o.update({"legacy_prompts_rejection_observed": True, "legacy_prompts_rejection_sample": "Unrecognized command '/prompts:callyard'", "legacy_prompts_dir_supported": False, "system_chars_baseline": 19581, "system_chars_installed": 19729, "system_chars_delta": 148, "same_thread_turn2_verified": True, "installed_prefix_stable_across_turns": True, "system_prompt_sha256_equal": False, "tools_sha256_equal": True, "system_sha256_baseline": "a" * 64, "system_sha256_installed": "b" * 64, "system_sha256_installed_turn2": "b" * 64, "startup_api_calls": 0})
    elif h == "claude":
        raw_o.update({"stream_json_init_verified": True, "slash_commands_baseline_count": 52, "slash_commands_installed_count": 53, "tools_sha256_equal": True, "tools_delta": 0, "transcript_path_observed": True, "startup_assistant_turns": 0, "claude_purge_rc": 0, "claude_purge_ok": True, "claude_json_verified_clean": True, "claude_settings_unchanged": True})
    else:
        raw_o.update({"preinv_intercept_rc": 3, "intercept_planner_turns": 0, "startup_planner_turns": 0, "hook_within_150ms": True, "hook_e2e_roundtrip_ms": 34.2, "hook_e2e_max_ms": 41.5, "cleanup_all_zero": True, "agy_settings_guard_clean": True})
    g1_ovh_raw[h] = raw_o

    pm_g = "dangerously-skip-permissions" if h == "agy" else pm_def[h]
    raw_g = {
        "harness": h, "version": vers[h], "sandbox_mode": sm_def[h], "permission_mode": pm_g,
        "real_compaction_triggered": True, "compaction_completed": True, "true_service_restart": True,
        "recovered_from_persisted_db": True, "zero_post_compact_human_stdin": True,
        "idle_mail_1_acked": True, "mail_1_answer_not_in_prompt": True, "mail_1_reply_verified": True,
        "guidance_delivered_with_or_before_mail_1": True, "mail_2_delivered": True,
        "mail_2_reply_verified": True, "guidance_inject_count": 1,
        "first_post_reply_preview": f"{h.upper()}_POST_SUM_42 GUIDANCE_OK",
        "second_post_reply_preview": f"{h.upper()}_DEB_SUM_15",
    }
    if h == "claude":
        raw_g.update({"claude_purge_rc": 0, "claude_purge_ok": True, "claude_json_verified_clean": True, "claude_settings_unchanged": True})
    elif h == "codex":
        raw_g.update({"rollout_has_compacted": True, "notif_has_compacted": True, "idle_poll_timed_out": False})
    elif h == "agy":
        raw_g.update({"checkpoint_count_before": 0, "checkpoint_count_after": 1, "inv_is_explicit_int": True, "guidance_ack_committed_after_stop": True, "monotonic_clock_source": "broker_monotonic_ns", "monotonic_ordering_deltas_ms": {"ack_after_inject_ms": 120.5, "mail2_preinv_after_ack_ms": 450.2, "mail2_stop_after_preinv_ms": 18.4}, "ordering_timestamps_valid": True, "stop_count_after_init": 1, "stop_count_after_mail_1": 2, "stop_count_after_mail_2": 3, "send_message_1_rc": 0, "send_message_2_rc": 0, "cleanup_rcs": [], "cleanup_rc": 0, "agy_settings_guard_clean": True})
    elif h in ("pi", "omp"):
        raw_g.update({"compaction_on_complete": True, "jsonl_compaction_entry_present": True, "compaction_err": None, "guidance_ack_after_context_splice": True})
    elif h == "opencode":
        raw_g.update({"compaction_status_completed": True, "compaction_idle_observed": True, "mail_1_id_matched": True, "mail_2_id_matched": True, "guidance_marked_post_submit": True, "first_response_bound_to_mail_1": True, "system_sha256_before": "d" * 64, "system_sha256_after": "d" * 64, "system_sha256_unchanged": True, "unauth_rejected_401": True, "listener_closed_on_cleanup": True})
    g1_guid_raw[h] = raw_g

g1 = mods["01-subagents-hooks-guidance"].build_verdicts(g1_sub_raw, g1_ovh_raw, g1_guid_raw, wd_ok)
assert all(r["status"] == "pass" for r in g1), f"g1 fixture build_verdicts failed: {[r['case_id'] for r in g1 if r['status']!='pass']}"
write_json("docs/evidence/M1b/01-subagents-hooks-guidance.result.json", g1)

# Group 02 raw telemetry
g2_raw = {
    "claude": {
        "harness": "claude", "version": vers["claude"], "sandbox_mode": "strict-mcp-local-settings", "permission_mode": "default",
        "startup_sid": "sid-old-1", "start_clear_sid": "sid-new-2", "proc1_pid": 1001,
        "end_clear_count": 1, "start_clear_count": 1,
        "event_order_valid": True, "same_process_paired": True, "derived_from_valid": True,
        "paired_old_sid_matches": True, "pid_still_alive_after_clear": True,
        "live_second_window_attached": True, "reclaim_refused_while_live_second_window_attached": True,
        "win2_session_end_observed": True, "reclaim_allowed_after_second_window_closed_with_live_pid": True,
        "plugin_poll_count_pre": 3, "plugin_control_delivery_verified": True, "plugin_ctrl_post_acked": True,
        "reset_while_queued_no_bleed": True, "plugin_acked_queued_mail_on_new_sid": False,
        "claude_purge_rc": 0, "claude_purge_ok": True,
        "claude_config_guard": {
            "orig_existed": True, "restored_mode": "external_replacement_preserved",
            "exact_snapshot_restored": False, "external_edit_detected": False,
            "claude_json_verified_clean": True, "settings_json_unchanged": True,
        },
        "claude_json_verified_clean": True, "claude_settings_sha_unchanged": True,
        "new_sid_assistant_reply_preview": "CC_POST_CLEAR_SUM_42",
        "events_recorded": [
            {"event": "SessionStart", "session_id": "sid-old-1", "source": "startup", "reason": None, "ppid": 1001, "claude_pid": 1001},
            {"event": "SessionStart", "session_id": "sid-old-1", "source": "resume", "reason": None, "ppid": 1002, "claude_pid": 1002},
            {"event": "SessionEnd", "session_id": "sid-old-1", "source": None, "reason": "clear", "ppid": 1001, "claude_pid": 1001},
            {"event": "SessionStart", "session_id": "sid-new-2", "source": "clear", "reason": None, "ppid": 1001, "claude_pid": 1001},
            {"event": "SessionEnd", "session_id": "sid-old-1", "source": None, "reason": "prompt_input_exit", "ppid": 1002, "claude_pid": 1002},
        ],
        "derived_from_record": {"type": "derived-from", "v": 1, "sessionId": "sid-new-2", "sessions": [{"id": "sid-old-1", "via": "clear"}]},
    },
    "codex": {
        "harness": "codex", "version": vers["codex"], "sandbox_mode": "workspace-write", "permission_mode": "approval-never",
        "hook_trust_override": "dangerously-bypass-hook-trust",
        "sid_1": "cdx-sid-1", "sid_2_after_clear": "cdx-sid-2", "sid_3_after_new": "cdx-sid-3",
        "clear_created_new_sid_with_source_clear": True,
        "session_start_count": 3, "session_end_count": 0, "all_three_sids_distinct": True,
        "same_ppid_across_clear_and_new": True, "session_start_sources": ["startup", "clear", "startup"],
        "clear_or_new_has_previous_id_field": False,
        "fork_contrast": {"rollout_forked_from_id": "cdx-sid-1"},
        "reset_while_queued": {
            "thread_a_id": "thr-a-1", "thread_b_id": "thr-b-2",
            "distinct_threads": True, "thread_a_busy_observed": True, "queue_add_ok": True,
            "queue_list_a_ok": True, "queue_list_b_ok": True, "queued_before_reset_count": 1,
            "queued_envelope_id_matched": True, "thread_b_queue_count": 0, "turn_b_started": True,
            "thread_b_clean_token_observed": True, "thread_a_queued_token_bled_into_thread_b": False,
            "thread_b_assistant_reply_preview": "CDX_CLEAN_SUM_31",
        },
    },
    "agy": {
        "harness": "agy", "version": vers["agy"], "sandbox_mode": "unsandboxed-no-server", "permission_mode": "default",
        "cid_1": "agy-c1", "cid_2": "agy-c2",
        "distinct_conversation_ids": True, "cid_2_equals_root": True, "has_predecessor_lineage": False,
        "session_end_hook_configured": True, "session_end_events_observed": 0, "session_end_hook_supported": False,
        "cleanup_cids_count": 2, "cleanup_rcs": [], "cleanup_all_zero": True, "agy_settings_guard_clean": True,
    },
    "pi": {
        "harness": "pi", "version": vers["pi"], "sandbox_mode": "isolated-agent-dir", "permission_mode": "default",
        "startup_sid": "pi-s1", "new_sid": "pi-s2", "resume_sid": "pi-s1", "startup_file": "/tmp/pi1.jsonl", "new_prev_file": "/tmp/pi1.jsonl",
        "distinct_sids": True, "new_reason": "new", "prev_file_matches_startup_file": True,
        "new_has_parent_session_in_header": False, "fork_header_parent_session_matches": True, "fork_distinct_from_new": True,
        "resume_keeps_same_sid_and_not_new": True, "switch_back_distinct_from_new": True, "switch_reason": "resume",
    },
    "omp": {
        "harness": "omp", "version": vers["omp"], "sandbox_mode": "isolated-agent-dir", "permission_mode": "default",
        "startup_sid": "omp-s1", "switch_sid": "omp-s2", "resume_sid": "omp-s1", "startup_file": "/tmp/omp1.jsonl", "switch_prev_file": "/tmp/omp1.jsonl",
        "distinct_sids": True, "switch_event_name": "session_switch", "switch_reason": "new",
        "prev_file_matches_startup_file": True, "switch_header_fork_trigger": None,
        "resume_keeps_same_sid_no_switch_new": True,
    },
    "opencode": {
        "harness": "opencode", "version": vers["opencode"], "sandbox_mode": "isolated-home-ephemeral-db", "permission_mode": "default",
        "orig_sid": "oc-1", "new_sid": "oc-2", "fork_source_session_id": "oc-1", "unauth_http_status": 401,
        "new_parent_id": None, "new_fork": None, "fork_parent_id": None,
        "new_has_predecessor_lineage": False,
        "fork_matches_orig_and_not_subagent": True, "unauth_rejected_401": True, "listener_closed_on_cleanup": True,
    },
}
g2 = mods["02-clear-lineage"].build_verdicts(g2_raw, wd_ok)
assert all(r["status"] == "pass" for r in g2), f"g2 fixture build_verdicts failed: {[r['case_id'] for r in g2 if r['status']!='pass']}"
write_json("docs/evidence/M1b/02-clear-lineage.result.json", g2)

# Group 03 raw telemetry (complete post integrity, request-bound daemon logs, chronological UTC!)
sha3 = probe_shas["03-focus-alerts"]
bin_sha3 = "c" * 64
bid3 = "dev.callyard.notifier.probe"
f_bind = {"run_id": "m1b03-fix-1", "probe_script_sha256": sha3, "common_lib_sha256": common_sha, "macos_build": "26C62", "bundle_id": bid3, "binary_sha256": bin_sha3}
def _ph(req_id, ts_utc, supp, reason, mode_uuid, *, is_muted=None, sound_suppressed=False, fallback=False):
    lines = [
        f"Reducing interruption level from .timeSensitive to .active for {bid3} - missing authorization",
        f"Resolved DNDClientEventBehavior: identifier: '{req_id}', bundleIdentifier: {bid3}, activeModeUUID: {mode_uuid}, interruptionSuppression: {supp}, resolutionReason: {reason}",
        f'Delivering <NotificationRecord app:"{bid3}" req:"{req_id}" effectiveStyle: banner hasSound: true shouldPresent: true>',
    ]
    if is_muted is True:
        lines.append(f'Not playing sound for <NotificationRecord app:"{bid3}" req:"{req_id}"> isMuted: true')
    ph = {
        **f_bind,
        "captured_utc": ts_utc,
        "request_id": req_id,
        "open_rc": 0,
        "post_result": {
            "mode": "post", "bundleIdentifier": bid3, "requestedId": req_id,
            "requestedLevel": "timeSensitive", "requestedSound": "Sosumi.aiff", "addError": "none",
            "authorizationStatus": "authorized", "alertSetting": "enabled", "soundSetting": "enabled",
            "alertStyle": "banner", "timeSensitiveSetting": "notSupported",
            "deliveredCount": 1, "matchedDeliveredCount": 1, "matchedDeliveredLevels": ["active"],
        },
        "daemon_logs": {
            "request_id_matched": True, "reduced_from_time_sensitive": True,
            "should_present": True, "effective_style": "banner", "has_sound": True,
            "active_mode_uuid": mode_uuid, "interruption_suppression": supp,
            "resolution_reason": reason, "is_muted": is_muted,
            "sound_suppressed_observed": sound_suppressed,
            "matched_log_lines": lines,
        },
    }
    if fallback:
        ph["paired_fallback_nssound"] = {
            "open_rc": 0, "nsSoundLoaded": True, "pathExists": True, "playRequested": True,
            "nsSoundPlayStarted": True, "nsSoundDidFinishPlaying": True, "nsSoundFinishFlag": True,
        }
    return ph

g3_raw = {
    "static": {
        "run_id": "m1b03-fix-1", "captured_utc": "2026-12-21T10:00:00Z",
        "probe_script_sha256": sha3, "common_lib_sha256": common_sha,
        "macos_build": "26C62", "macos_version": vers["macos-focus"],
        "codesigning_identities": {"security_rc": 0, "valid_identities_count": 0, "has_developer_id_application": False, "has_apple_development": False},
        "main_app": {
            "bundle_id": bid3, "binary_sha256": bin_sha3,
            "info_plist": {"CFBundleIdentifier": bid3, "LSUIElement": True, "NSUserNotificationAlertStyle": "alert"},
            "with_restricted_ts_entitlement": False, "embedded_entitlements_bytes": 0,
            "codesign_rc": 0, "codesign_verify_rc": 0,
            "codesign_details": [f"Identifier={bid3}", "Signature=adhoc"],
            "adhoc_signature": True, "has_time_sensitive_entitlement": False,
        },
        "restricted_entitlement_adhoc_test": {
            "codesign_rc": 0, "codesign_verify_rc": 0, "has_time_sensitive_entitlement": True,
            "exit_signal_sigkill": True, "direct_launch_rc": -9, "amfi_diagnostic_observed": True,
            "amfi_diagnostic_sample": ["Unsatisfied Entitlements:", "load code signature error 4"],
        },
        "same_bundle_location_ab": {
            "tmp_dir_class": "/tmp", "tmp_binary_sha256": "e" * 64, "nontmp_binary_sha256": "e" * 64,
            "binary_sha256_identical": True, "tmp_request_granted": False, "nontmp_request_granted": True,
        },
        "sosumi_audio": {"exists": True, "afplay_rc": 0, "ns_sound_play_check": {"pathExists": True, "nsSoundLoaded": True, "playRequested": True, "nsSoundPlayStarted": True, "nsSoundDidFinishPlaying": True, "nsSoundFinishFlag": True}},
        "cmux_notify_has_sound_or_urgency": False,
    },
    "focus_off": _ph("req-off-1", "2026-12-21T10:01:00Z", "none", "disabled", "(null)"),
    "focus_denied": _ph("req-deny-1", "2026-12-21T10:02:00Z", "delay delivery", "mode configuration type", "MODE-UUID-1", is_muted=True, sound_suppressed=True, fallback=True),
    "focus_allowed": _ph("req-allow-1", "2026-12-21T10:03:00Z", "none", "mode configuration for application", "MODE-UUID-1", is_muted=None, sound_suppressed=False),
    "operator_audible_confirmation": {"confirmed": True, "run_id": "m1b03-fix-1", "request_id": "req-allow-1", "confirmed_utc": "2026-12-21T10:03:15Z"},
}
g3 = mods["03-focus-alerts"].build_verdicts(g3_raw)
assert all((r["status"] == "known_limitation_signed_off" if r["case_id"] == "m1b-03-macos-focus-denied" else r["status"] == "pass") for r in g3), f"g3 fixture build_verdicts failed: {[(r['case_id'], r['status']) for r in g3]}"
write_json("docs/evidence/M1b/03-focus-alerts.result.json", g3)

# Group 04 raw telemetry
g4_raw = {
    "pi": {
        "harness": "pi", "version": vers["pi"], "sandbox_mode": "isolated-agent-dir", "permission_mode": "default",
        "hello": {"isIdle": True, "hasUI": True, "mode": "tui", "sentinelRegistered": True},
        "stdin_bytes_written": 0, "stdin_before_push": 0,
        "submission_ack_1": {"ok": True, "preIdle": True}, "submission_ack_2": {"ok": True, "preIdle": True},
        "lifecycle_distinct_from_submission_ack": True,
        "lifecycle_before_agent_start_1": {"messageType": "custom", "hasPrompt": False},
        "lifecycle_custom_message_start_1": {"role": "custom", "customType": "callyard-mail", "display": True},
        "bound_session_file_exists": True, "jsonl_custom_message_display_true": True,
        "assistant_transcript_has_42": True, "inert_assistant_has_27": True,
        "active_viewport_visible_attribution_and_reply": True,
        "sentinel_registered": True, "sentinel_positive_control_fired": True,
        "sentinel_command_invoked": False, "tool_calls_mail_2_count": 0, "inert_pwn_created": False,
        "pi_coding_agent_dir_isolated": True,
    },
    "omp": {
        "harness": "omp", "version": vers["omp"], "sandbox_mode": "isolated-agent-dir", "permission_mode": "default",
        "hello": {"isIdle": True, "hasUI": True, "mode": "tui", "sentinelRegistered": True},
        "stdin_bytes_written": 0, "stdin_before_push": 0,
        "submission_ack_1": {"ok": True, "preIdle": True}, "submission_ack_2": {"ok": True, "preIdle": True},
        "lifecycle_distinct_from_submission_ack": True,
        "lifecycle_custom_message_start_1": {"role": "custom", "customType": "callyard-mail", "display": True},
        "bound_session_file_exists": True, "jsonl_custom_message_display_true": True,
        "assistant_transcript_has_53": True, "inert_assistant_has_39": True,
        "active_viewport_visible_attribution_and_reply": True,
        "sentinel_registered": True, "sentinel_positive_control_fired": True,
        "sentinel_command_invoked": False, "tool_calls_mail_2_count": 0, "inert_pwn_created": False,
        "omp_agent_dir_isolated": True,
    },
    "opencode": {
        "harness": "opencode", "version": vers["opencode"], "sandbox_mode": "isolated-home-ephemeral-db", "permission_mode": "default",
        "hello": {"sentinelRegistered": True},
        "stdin_bytes_written": 0, "stdin_before_push": 0, "pre_push_message_count": 0, "unauth_http_status": 401,
        "submission_ack_1": {"ok": True, "idempotentReplaySameId": True}, "submission_ack_2": {"ok": True},
        "synthetic_rows_after_duplicate_msg1": 1, "db_synthetic_rows_after_duplicate_msg1": 1, "assistant_turns_after_duplicate_msg1": 1,
        "db_dedup_check": {"db_exists": True, "matching_rows_by_table": {"session_message": 1}},
        "idempotent_replay_same_id": True, "native_id_dedup_verified": True,
        "assistant_model": {"providerID": "openscale"},
        "active_viewport_visible_attribution_and_reply": True,
        "assistant_message_has_61": True, "inert_assistant_has_33": True,
        "sentinel_registered": True, "sentinel_positive_control_fired": True,
        "sentinel_command_invoked": False, "tool_calls_mail_2_count": 0, "inert_pwn_created": False,
        "unauth_rejected_401": True, "listener_closed_on_cleanup": True,
        "mini_tui_observed": True, "mini_tui_reply_visible": True, "mini_tui_synthetic_badge_visible": False, "mini_tui_stdin_bytes": 0,
    },
}
g4 = mods["04-ts-harness-smoke"].build_verdicts(g4_raw["pi"], g4_raw["omp"], g4_raw["opencode"], wd_ok)
assert all(r["status"] == "pass" for r in g4), f"g4 fixture build_verdicts failed: {[r['case_id'] for r in g4 if r['status']!='pass']}"
write_json("docs/evidence/M1b/04-ts-harness-smoke.result.json", g4)

def write_md(grp, recs, sections, version_line):
    lines = [
        f"# Fixture Evidence for {grp}",
        "",
        "- **Generated (UTC):** `2026-12-21T10:04:00Z`",
        f"- **Probe Script SHA-256:** `{probe_shas[grp]}`",
        f"- **Common Lib SHA-256:** `{common_sha}`",
        version_line,
        "",
        "## Verdict Summary",
        "",
        *[f"| `{r['case_id']}` | `{r['harness']}` | `{r['version']}` | `{r['status']}` |" for r in recs],
        "",
        "## Redacted Raw Probe Telemetry",
        "",
    ]
    for title, obj in sections:
        if title:
            lines.append(f"### {title}")
        lines.extend(["```json", json.dumps(obj, indent=2), "```", ""])
    with open(os.path.join(fix, "docs", "evidence", "M1b", f"{grp}.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))

v6_line = "- **Versions:** " + ", ".join(f"`{h}` `{vers[h]}`" for h in all_six)
v3_line = "- **Versions:** " + ", ".join(f"`{h}` `{vers[h]}`" for h in ("pi", "omp", "opencode"))
write_md("01-subagents-hooks-guidance", g1, [
    ("0. Operator Profile Watchdog", wd_ok),
    ("Part A: Subagent Guard & Callyard Hook Correlation", g1_sub_raw),
    ("Part B: 6-Harness Unjoined Static Slash-Command Cost", g1_ovh_raw),
    ("Part C: Real Compaction + SQLite Service Restart + Guidance Ordering", g1_guid_raw),
], v6_line)
write_md("02-clear-lineage", g2, [("0. Operator Profile Watchdog", wd_ok), *[(f"`{h}`", g2_raw[h]) for h in all_six]], v6_line)
write_md("03-focus-alerts", g3, [(None, g3_raw)], f"- **Host OS / Toolchain:** `{vers['macos-focus']}`")
write_md("04-ts-harness-smoke", g4, [("0. Operator Profile Watchdog", wd_ok), ("1. `pi`", g4_raw["pi"]), ("2. `omp`", g4_raw["omp"]), ("3. `opencode`", g4_raw["opencode"])], v3_line)
PY

run_verifier_fn "$FIX" "check_m1a && check_m1b" >/dev/null || die "complete realistic M1a+M1b fixture should have PASSED!"
pass_msg "complete realistic M1a+M1b fixture PASSED (real probes + test_common + full raw recomputation)"

echo "==> [3/6] Targeted adversarial shell mutations (every mutation MUST turn verifier RED)"

assert_mutation_fails() {
  local name="$1"
  local check_expr="$2"
  local mut_cmd="$3"
  local copy="$TMP_WORK/mut-$name"
  rm -rf "$copy"
  cp -R "$FIX" "$copy"
  (cd "$copy" && eval "$mut_cmd")
  if out="$(run_verifier_fn "$copy" "$check_expr" 2>&1)"; then
    die "MUTATION '$name' UNEXPECTEDLY PASSED!"
  fi
  local fail_line
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1 || true)"
  [[ -n "$fail_line" ]] || die "MUTATION '$name' failed without FAIL: diagnostic (output was: $out)"
  pass_msg "mutation rejected [$name]: $fail_line"
}

# --- M1a + M0/M2a mutations ---
assert_mutation_fails "missing-harness-agy" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=[r for r in json.load(open(p)) if r[\"harness\"]!=\"agy\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "claude-idle-stop-rule" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=json.load(open(p)); [r.update(status=\"fallback_verified\",fallback_tested=\"inbox\") for r in d if r[\"case_id\"]==\"m1a-02-claude-plugin\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "duplicate-case-id" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); d[1][\"case_id\"]=d[0][\"case_id\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "swapped-group" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); d[0][\"group\"]=\"01-sandbox-transports\"; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "empty-version" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); d[0][\"version\"]=\"\"; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "null-fallback-tested" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/01-sandbox-transports.result.json\"; d=json.load(open(p)); [r.update(fallback_tested=None) for r in d if r[\"status\"]==\"fallback_verified\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "unrelated-evidence-cargo-toml" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); d[0][\"evidence_file\"]=\"Cargo.toml\"; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "orphan-result-json" "check_m1a" \
  "echo '{\"status\":\"fail\"}' > docs/evidence/M1a/extra.result.json"
assert_mutation_fails "proposed-adr-placeholder" "check_m1a" \
  "echo 'proposed' > docs/adr/0005-fixture.md"
assert_mutation_fails "non-executable-probe" "check_m1a" \
  "chmod -x probes/m1a/01-sandbox-transports.py"
assert_mutation_fails "unredacted-home-path" "check_m1a" \
  "echo 'Ran in /Users/alice/secret/repo' >> docs/evidence/M1a/01-sandbox-transports.md"
assert_mutation_fails "placeholder-txt-adapter" "require_rust_module crates/callyard-harnesses/src/claude claude" \
  "echo stub > crates/callyard-harnesses/src/claude.txt"
assert_mutation_fails "live-test-failed-json" "validate_live_results_json docs/evidence/M2a/live-results.json docs/evidence/M2a 1" \
  "echo 'LIVE TEST FAILED' > docs/evidence/M2a/run.log && echo '[{\"case_id\":\"live-1\",\"version\":\"1.0\",\"status\":\"fail\",\"evidence_file\":\"docs/evidence/M2a/run.log\"}]' > docs/evidence/M2a/live-results.json"
assert_mutation_fails "self-referential-live-json" "validate_live_results_json docs/evidence/M2a/live-results.json docs/evidence/M2a 1" \
  "echo '[{\"case_id\":\"live-1\",\"version\":\"1.0\",\"status\":\"pass\",\"evidence_file\":\"docs/evidence/M2a/live-results.json\"}]' > docs/evidence/M2a/live-results.json"
assert_mutation_fails "mismatched-session-auth-route" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); d[0][\"route\"]=\"different-transport\"; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "mismatched-session-auth-version-sandbox" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); d[1][\"sandbox_mode\"]=\"danger-full-access\"; d[1][\"version\"]=\"9.9.9\"; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "claude-inbox-only-idle-bypass" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=json.load(open(p)); [r.update(status=\"candidate_failed\") for r in d if r[\"harness\"]==\"claude\"]; d.append({\"case_id\":\"m1a-02-claude-inbox\",\"group\":\"02-delivery-routes\",\"harness\":\"claude\",\"route\":\"inbox-only\",\"scenario\":\"idle-delivery-no-human-input\",\"version\":\"2.1.353\",\"sandbox_mode\":\"default\",\"permission_mode\":\"default\",\"status\":\"pass\",\"fallback_tested\":None,\"signoff_note\":None,\"evidence_file\":\"docs/evidence/M1a/02-delivery-routes.md\",\"notes\":\"inbox only\"}); json.dump(d,open(p,\"w\"))'"

mkdir -p "$TMP_WORK/fake-bin"
cat > "$TMP_WORK/fake-bin/cargo" <<'EOF'
#!/usr/bin/env bash
echo "test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;"
EOF
chmod +x "$TMP_WORK/fake-bin/cargo"
if out="$(run_verifier_fn "$FIX" "PATH=\"$TMP_WORK/fake-bin:\$PATH\" require_executed_tests callyard-core \"\" 1 \"fake-ignored\"" 2>&1)"; then
  die "MUTATION 'ignored-test-rejected' UNEXPECTEDLY PASSED!"
fi
fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | grep -i 'ignored' | head -n 1 || true)"
[[ -n "$fail_line" ]] || die "MUTATION 'ignored-test-rejected' failed without FAIL: mentioning ignored (output was: $out)"
pass_msg "mutation rejected [ignored-test-rejected]: $fail_line"

assert_mutation_fails "missing-one-m1a-probe-script" "check_m1a" "rm probes/m1a/04-session-auth.py"
assert_mutation_fails "redirect-evidence-to-verify-log" "check_m1a" \
  "echo 'synthetic log' > docs/evidence/M1a/verify-m1a.log && python3 -c 'import json; p=\"docs/evidence/M1a/01-sandbox-transports.result.json\"; d=json.load(open(p)); d[0][\"evidence_file\"]=\"docs/evidence/M1a/verify-m1a.log\"; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "agy-inbox-only-delivery" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=json.load(open(p)); [r.update(route=\"inbox-only\") for r in d if r[\"route\"]==\"agentapi-send-message\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "missing-env-stripped-shell" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/03-operator-auth.result.json\"; d=[r for r in json.load(open(p)) if r[\"scenario\"]!=\"env-stripped-agent-shell\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "missing-codex-human-input-signal" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/03-operator-auth.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"codex\" and r[\"scenario\"]==\"human-input-signal\")]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "partial-codex-04-route-mismatch" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); [r.update(route=\"unqualified-route\") for r in d if r[\"harness\"]==\"codex\" and r[\"sandbox_mode\"]==\"workspace-write\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "partial-codex-04-isolation-missing" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/03-operator-auth.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"codex\" and r[\"scenario\"]==\"isolation-audit\" and r[\"sandbox_mode\"]==\"workspace-write\")]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "permission-mode-mismatch-03-vs-04" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/03-operator-auth.result.json\"; d=json.load(open(p)); [r.update(permission_mode=\"bypassPermissions\") for r in d if r[\"harness\"]==\"claude\" and r[\"scenario\"]==\"isolation-audit\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "missing-codex-ww-session-auth" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"codex\" and r[\"sandbox_mode\"]==\"workspace-write\")]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "missing-agy-sandbox-transport" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/01-sandbox-transports.result.json\"; d=json.load(open(p)); d=[r for r in d if not (r[\"harness\"]==\"agy\" and r[\"permission_mode\"]==\"dangerously-skip-permissions\")]; [r.update(sandbox_mode=\"default\") for r in d if r[\"harness\"]==\"agy\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "missing-agy-skip-perms-isolation" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/03-operator-auth.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"agy\" and r[\"sandbox_mode\"]==\"sandbox\" and r[\"permission_mode\"]==\"dangerously-skip-permissions\")]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "missing-claude-raw-candidate" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"claude\" and r[\"route\"]==\"raw-inbox-socket\")]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "missing-codex-cli-route" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"codex\" and r[\"route\"]==\"codex-queue-cli\")]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "symlinked-group-evidence" "check_m1a" \
  "echo 'synthetic log' > docs/evidence/M1a/verify-m1a.log && rm -f docs/evidence/M1a/01-sandbox-transports.md && ln -s verify-m1a.log docs/evidence/M1a/01-sandbox-transports.md"
assert_mutation_fails "symlinked-verdict-json" "check_m1a" \
  "cp docs/evidence/M1a/04-session-auth.result.json '$TMP_WORK/valid-04.result.json' && rm -f docs/evidence/M1a/04-session-auth.result.json && ln -s '$TMP_WORK/valid-04.result.json' docs/evidence/M1a/04-session-auth.result.json"
assert_mutation_fails "missing-claude-default-transport" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/01-sandbox-transports.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"claude\" and r[\"sandbox_mode\"]==\"default\")]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "missing-agy-default-isolation" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/03-operator-auth.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"agy\" and r[\"scenario\"]==\"isolation-audit\" and r[\"sandbox_mode\"]==\"default\")]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "claude-raw-wrong-scenario" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=json.load(open(p)); [r.update(scenario=\"unrelated-scenario\") for r in d if r[\"case_id\"]==\"m1a-02-claude-raw-cand\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "codex-cli-wrong-scenario" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=json.load(open(p)); [r.update(scenario=\"unrelated-scenario\") for r in d if r[\"case_id\"]==\"m1a-02-codex-cli\"]; json.dump(d,open(p,\"w\"))'"

# --- M1b Round 1 + Round 2 structural, raw-telemetry, dependency, & M8 leak mutations ---
assert_mutation_fails "m1b-missing-probe-script" "check_m1b" "rm probes/m1b/03-focus-alerts.py"
assert_mutation_fails "m1b-missing-common-lib" "check_m1b" "rm probes/m1b/_common.py"
assert_mutation_fails "m1b-tampered-common-lib" "check_m1b" "echo '# tamper' >> probes/m1b/_common.py"
assert_mutation_fails "m1b-stub-probe-shebang-pass" "check_m1b" \
  "printf '#!/usr/bin/env python3\npass\n' > probes/m1b/01-subagents-hooks-guidance.py && chmod +x probes/m1b/01-subagents-hooks-guidance.py"
assert_mutation_fails "m1b-symlinked-probe" "check_m1b" \
  "rm -f probes/m1b/02-clear-lineage.py && ln -s 01-subagents-hooks-guidance.py probes/m1b/02-clear-lineage.py"
assert_mutation_fails "m1b-empty-raw-telemetry-01" "check_m1b" \
  "python3 -c 'import re; p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read(); idx=s.index(\"## Redacted Raw Probe Telemetry\"); open(p,\"w\").write(s[:idx]+\"## Redacted Raw Probe Telemetry\n\n\`\`\`json\n{}\n\`\`\`\n\")'"
assert_mutation_fails "m1b-empty-raw-telemetry-03" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read(); idx=s.index(\"## Redacted Raw Probe Telemetry\"); open(p,\"w\").write(s[:idx]+\"## Redacted Raw Probe Telemetry\n\n\`\`\`json\n{}\n\`\`\`\n\")'"
assert_mutation_fails "m1b-bool-false-for-int-stdin" "check_m1b" \
  "python3 -c 'import json; p=\"docs/evidence/M1b/04-ts-harness-smoke.result.json\"; d=json.load(open(p)); d[0][\"observations\"][\"stdin_bytes_written\"]=False; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "m1b-raw-claude-custom-root-rc-1" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"\\\"custom_root_rc\\\": 0\", \"\\\"custom_root_rc\\\": 1\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "m1b-raw-omp-compaction-err" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"\\\"compaction_err\\\": null\", \"\\\"compaction_err\\\": \\\"boom\\\"\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "m1b-raw-codex-compaction-flags-false" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"\\\"rollout_has_compacted\\\": true\", \"\\\"rollout_has_compacted\\\": false\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "m1b-raw-empty-reply-preview" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"CLAUDE_POST_SUM_42 GUIDANCE_OK\", \"\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "m1b-raw-agy-hook-5000ms" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"34.2\", \"5000.0\"); open(p,\"w\").write(s)'"
assert_mutation_fails "m1b-raw-claude-lineage-events-missing" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/02-clear-lineage.md\"; s=open(p).read().replace(\"\\\"reason\\\": \\\"clear\\\"\", \"\\\"reason\\\": \\\"other\\\"\"); open(p,\"w\").write(s)'"
assert_mutation_fails "m1b-raw-focus-zero-binary-sha" "check_m1b" \
  "python3 -c 'z=\"0\"*64; c=\"c\"*64
for p in (\"docs/evidence/M1b/03-focus-alerts.md\",\"docs/evidence/M1b/03-focus-alerts.result.json\"):
 s=open(p).read().replace(c,z); open(p,\"w\").write(s)'"
assert_mutation_fails "m1b-raw-focus-audible-false" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"\\\"confirmed\\\": true\", \"\\\"confirmed\\\": false\"); open(p,\"w\").write(s)'"
assert_mutation_fails "m1b-raw-focus-post-delivered-zero" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"\\\"deliveredCount\\\": 1\", \"\\\"deliveredCount\\\": 0\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "m1b-raw-opencode-dup-rows-2" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/04-ts-harness-smoke.md\"; s=open(p).read().replace(\"\\\"session_message\\\": 1\", \"\\\"session_message\\\": 2\"); open(p,\"w\").write(s)'"
assert_mutation_fails "m1b-raw-ts-sentinel-removed" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/04-ts-harness-smoke.md\"; s=open(p).read().replace(\"\\\"sentinel_positive_control_fired\\\": true,\", \"\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "m1b-focus-allowed-muted" "check_m1b" \
  "python3 -c 'import json; p=\"docs/evidence/M1b/03-focus-alerts.result.json\"; d=json.load(open(p)); [r[\"observations\"].update(focus_allowed_is_muted=True) for r in d if r[\"case_id\"]==\"m1b-03-macos-focus-allowed\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "m1b-focus-mode-mismatch" "check_m1b" \
  "python3 -c 'import json; p=\"docs/evidence/M1b/03-focus-alerts.result.json\"; d=json.load(open(p)); [r[\"observations\"].update(focus_allowed_mode_uuid=\"OTHER-MODE\") for r in d if r[\"case_id\"]==\"m1b-03-macos-focus-allowed\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "m1b-hidden-dotfile-orphan" "check_m1b" \
  "echo '[{\"status\":\"fail\"}]' > docs/evidence/M1b/.extra.result.json"
assert_mutation_fails "m1b-symlinked-evidence" "check_m1b" \
  "echo log > docs/evidence/M1b/verify-m1b.log && rm -f docs/evidence/M1b/04-ts-harness-smoke.md && ln -s verify-m1b.log docs/evidence/M1b/04-ts-harness-smoke.md"

# --- M8 redaction & credential leak bypasses ---
assert_mutation_fails "m8-terminal-home-no-slash" "check_m1b" \
  "echo 'home dir is /Users/example' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "m8-json-escaped-home" "check_m1b" \
  "printf '{\"p\":\"\\\\/Users\\\\/example\\\\/proj\"}\n' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "m8-mixed-unicode-home" "check_m1b" \
  "printf '{\"p\":\"/\\\\u0055sers/example/secret\"}\n' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "m8-quoted-json-openscale-key" "check_m1b" \
  "printf '{\"OPENSCALE_API_KEY\": \"os_test_secret_1234567890\"}\n' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "m8-github-pat-token" "check_m1b" \
  "echo 'token github_pat_11ABCDEF0123456789_0123456789abcdef' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "m8-http-basic-auth" "check_m1b" \
  "echo 'Authorization: Basic dXNlcjpzZWNyZXRwYXNzd29yZA==' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "m8-secret-sk-token" "check_m1b" \
  "echo 'leaked key sk-proj-abcdefghijklmnopqrstuvwxyz12345' >> docs/evidence/M1b/04-ts-harness-smoke.md"

# --- Round 3 cross-vendor counterexamples (H5, H6, M1, M6) ---
assert_mutation_fails "r3-h5-agy-guidance-ack-false" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"\\\"guidance_ack_committed_after_stop\\\": true\", \"\\\"guidance_ack_committed_after_stop\\\": false\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r3-h5-codex-queue-bled-true" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/02-clear-lineage.md\"; s=open(p).read().replace(\"\\\"thread_a_queued_token_bled_into_thread_b\\\": false\", \"\\\"thread_a_queued_token_bled_into_thread_b\\\": true\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r3-h5-focus-tmp-granted-true" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"\\\"tmp_request_granted\\\": false\", \"\\\"tmp_request_granted\\\": true\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r3-h5-ts-viewport-false" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/04-ts-harness-smoke.md\"; s=open(p).read().replace(\"\\\"active_viewport_visible_attribution_and_reply\\\": true\", \"\\\"active_viewport_visible_attribution_and_reply\\\": false\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r3-h6-backdated-confirmed-utc" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"2026-12-21T10:03:15Z\", \"2020-01-01T00:00:00Z\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r3-h6-unrelated-bundle-id" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"\\\"bundleIdentifier\\\": \\\"dev.callyard.notifier.probe\\\"\", \"\\\"bundleIdentifier\\\": \\\"com.apple.TextEdit\\\"\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r3-h6-requested-level-passive" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"\\\"requestedLevel\\\": \\\"timeSensitive\\\"\", \"\\\"requestedLevel\\\": \\\"passive\\\"\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r3-h6-matched-delivered-400" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"\\\"matchedDeliveredCount\\\": 1\", \"\\\"matchedDeliveredCount\\\": 400\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r3-h6-unrelated-daemon-logs" "check_m1b" \
  "python3 -c 'import re; p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read(); s=re.sub(r\"\\\"matched_log_lines\\\": \\[[^\\]]+\\]\", \"\\\"matched_log_lines\\\": [\\\"unrelated1\\\", \\\"unrelated2\\\", \\\"unrelated3\\\"]\", s, count=1); open(p,\"w\").write(s)'"
assert_mutation_fails "r3-h6-corrupted-phase-common-sha" "check_m1b" \
  "python3 -c 'import json; f=chr(96)*3; p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read(); idx=s.index(f+\"json\")+7; end=s.index(f, idx); obj=json.loads(s[idx:end]); obj[\"focus_off\"][\"common_lib_sha256\"]=\"f\"*64; open(p,\"w\").write(s[:idx]+\"\\n\"+json.dumps(obj, indent=2)+\"\\n\"+s[end:])'"
assert_mutation_fails "r3-m1-opencode-version-999-single-group" "check_m1b" \
  "python3 -c 'for p in (\"docs/evidence/M1b/04-ts-harness-smoke.md\", \"docs/evidence/M1b/04-ts-harness-smoke.result.json\"): s=open(p).read(); open(p,\"w\").write(s.replace(\"2.6.3\", \"999.999.999\"))'"
assert_mutation_fails "r3-m1-opencode-version-999-all-groups" "check_m1b" \
  "python3 -c 'import glob
for p in glob.glob(\"docs/evidence/M1b/*\"):
 s=open(p).read(); open(p,\"w\").write(s.replace(\"2.6.3\", \"999.999.999\"))'"
assert_mutation_fails "r3-m1-codex-part-a-workspace-write" "check_m1b" \
  "python3 -c 'for p in (\"docs/evidence/M1b/01-subagents-hooks-guidance.md\", \"docs/evidence/M1b/01-subagents-hooks-guidance.result.json\"): s=open(p).read(); open(p,\"w\").write(s.replace(\"danger-full-access\", \"workspace-write\"))'"
assert_mutation_fails "r3-m1-focus-muted-int-zero" "check_m1b" \
  "python3 -c 'import json; p=\"docs/evidence/M1b/03-focus-alerts.result.json\"; d=json.load(open(p)); [r[\"observations\"].update(focus_allowed_is_muted=0) for r in d if r[\"case_id\"]==\"m1b-03-macos-focus-allowed\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "r3-m1-focus-muted-float-zero" "check_m1b" \
  "python3 -c 'import json; p=\"docs/evidence/M1b/03-focus-alerts.result.json\"; d=json.load(open(p)); [r[\"observations\"].update(focus_allowed_is_muted=0.0) for r in d if r[\"case_id\"]==\"m1b-03-macos-focus-allowed\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "r3-m1-focus-muted-false-mismatch-raw" "check_m1b" \
  "python3 -c 'import json; p=\"docs/evidence/M1b/03-focus-alerts.result.json\"; d=json.load(open(p)); [r[\"observations\"].update(focus_allowed_is_muted=False) for r in d if r[\"case_id\"]==\"m1b-03-macos-focus-allowed\"]; json.dump(d,open(p,\"w\"))'"
assert_mutation_fails "r3-m6-antigravity-csrf-token" "check_m1b" \
  "printf '{\"ANTIGRAVITY_CSRF_TOKEN\":\"synthetic_secret_123\"}\n' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "r3-m6-example-secret" "check_m1b" \
  "printf '{\"EXAMPLE_SECRET\":\"synthetic_secret_123\"}\n' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "r3-m6-short-basic-auth" "check_m1b" \
  "echo 'Authorization: Basic dTpwYXNz' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "r3-m6-lowercase-bearer" "check_m1b" \
  "echo 'authorization: bearer synthetic_lowercase_bearer_token_1234' >> docs/evidence/M1b/04-ts-harness-smoke.md"

# --- Round 4 cross-vendor counterexamples (N1, L5, L7) ---
assert_mutation_fails "r4-n1-claude-noticket-send-403-false" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"\\\"same_sid_noticket_send_403\\\": true\", \"\\\"same_sid_noticket_send_403\\\": false\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-opencode-fc-empty-false" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"\\\"empty\\\": true\", \"\\\"empty\\\": false\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-guard-aborted-race" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"external_replacement_preserved\", \"aborted_concurrent_race\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-guard-settings-unchanged-false" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"\\\"settings_json_unchanged\\\": true\", \"\\\"settings_json_unchanged\\\": false\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-watchdog-missing-agy-3" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"\\\"missing_preexisting_agy_count\\\": 0\", \"\\\"missing_preexisting_agy_count\\\": 3\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-watchdog-checked-zero" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"\\\"checked_files_count\\\": 9\", \"\\\"checked_files_count\\\": 0\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-parta-rc-7" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"\\\"rc\\\": 0\", \"\\\"rc\\\": 7\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-parta-incoming-turn-rc-1" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/01-subagents-hooks-guidance.md\"; s=open(p).read().replace(\"\\\"incoming_turn_rc\\\": 0\", \"\\\"incoming_turn_rc\\\": 1\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-focus-locab-sha-mismatch" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"\\\"tmp_binary_sha256\\\": \\\"\" + \"e\"*64, \"\\\"tmp_binary_sha256\\\": \\\"\" + \"f\"*64, 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-focus-amfi-sample-empty" "check_m1b" \
  "python3 -c 'import re; p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=re.sub(r\"\\\"amfi_diagnostic_sample\\\": \\[[^\\]]+\\]\", \"\\\"amfi_diagnostic_sample\\\": []\", open(p).read(), count=1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-focus-main-app-entitlement-512" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"\\\"embedded_entitlements_bytes\\\": 0\", \"\\\"embedded_entitlements_bytes\\\": 512\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-focus-plist-evil-bundle" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"\\\"CFBundleIdentifier\\\": \\\"dev.callyard.notifier.probe\\\"\", \"\\\"CFBundleIdentifier\\\": \\\"com.evil.other\\\"\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-focus-future-confirmed-2099" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"2026-12-21T10:03:15Z\", \"2099-01-01T00:00:00Z\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-l5-focus-duplicate-request-id-replay" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"req-off-1\", \"req-allow-1\"); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-probe04-pi-stdin-before-push-5" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/04-ts-harness-smoke.md\"; s=open(p).read().replace(\"\\\"stdin_before_push\\\": 0\", \"\\\"stdin_before_push\\\": 5\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-probe04-oc-db-dup-2" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/04-ts-harness-smoke.md\"; s=open(p).read().replace(\"\\\"db_synthetic_rows_after_duplicate_msg1\\\": 1\", \"\\\"db_synthetic_rows_after_duplicate_msg1\\\": 2\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-n1-probe02-claude-ppid-float" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/02-clear-lineage.md\"; s=open(p).read().replace(\"\\\"ppid\\\": 1001\", \"\\\"ppid\\\": 1001.0\"); open(p,\"w\").write(s)'"
assert_mutation_fails "r4-l7-hook-token-header" "check_m1b" \
  "echo 'X-Callyard-Hook-Token: synthetic_hook_secret_1234' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "r4-l7-short-basic-4chars" "check_m1b" \
  "echo 'Authorization: Basic dTpw' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "r4-l7-short-bearer-8chars" "check_m1b" \
  "echo 'Authorization: Bearer tok12345' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "r4-l7-google-aiza-key" "check_m1b" \
  "echo 'key AIzaSyD1234567890abcdef1234567890abcdef1' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "r4-l7-jwt-token" "check_m1b" \
  "echo 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "r4-l7-slack-xoxb-token" "check_m1b" \
  "echo 'xoxb-1234567890-abcdef123456' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "r4-l7-generic-csrf-token" "check_m1b" \
  "printf '{\"csrfToken\": \"csrf_secret_98765432\"}\n' >> docs/evidence/M1b/04-ts-harness-smoke.md"

# --- Round 5 cross-vendor counterexamples (L1, L2, L3, L5) ---
assert_mutation_fails "r5-l1-pi-resume-sid-mismatch" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/02-clear-lineage.md\"; s=open(p).read().replace(\"\\\"resume_sid\\\": \\\"pi-s1\\\"\", \"\\\"resume_sid\\\": \\\"pi-other\\\"\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r5-l1-opencode-new-has-parent" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/02-clear-lineage.md\"; s=open(p).read().replace(\"\\\"new_parent_id\\\": null\", \"\\\"new_parent_id\\\": \\\"oc-1\\\"\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r5-l1-agy-cleanup-cids-count-0" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/02-clear-lineage.md\"; s=open(p).read().replace(\"\\\"cleanup_cids_count\\\": 2\", \"\\\"cleanup_cids_count\\\": 0\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r5-l1-focus-allowed-auth-denied" "check_m1b" \
  "python3 -c 'import json; f=chr(96)*3; p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read(); idx=s.index(f+\"json\")+7; end=s.index(f, idx); obj=json.loads(s[idx:end]); obj[\"focus_allowed\"][\"post_result\"][\"authorizationStatus\"]=\"denied\"; open(p,\"w\").write(s[:idx]+\"\\n\"+json.dumps(obj, indent=2)+\"\\n\"+s[end:])'"
assert_mutation_fails "r5-l2-delete-turn-b-started" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/02-clear-lineage.md\"; s=open(p).read().replace(\"\\\"turn_b_started\\\": true,\", \"\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r5-l2-delete-has-apple-dev-and-fake-dev-id" "check_m1b" \
  "python3 -c 'import json; f=chr(96)*3; p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read(); idx=s.index(f+\"json\")+7; end=s.index(f, idx); obj=json.loads(s[idx:end]); obj[\"static\"][\"codesigning_identities\"].pop(\"has_apple_development\", None); open(p,\"w\").write(s[:idx]+\"\\n\"+json.dumps(obj, indent=2)+\"\\n\"+s[end:])'"
assert_mutation_fails "r5-l2-delete-codesign-details" "check_m1b" \
  "python3 -c 'import json; f=chr(96)*3; p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read(); idx=s.index(f+\"json\")+7; end=s.index(f, idx); obj=json.loads(s[idx:end]); obj[\"static\"][\"main_app\"].pop(\"codesign_details\", None); open(p,\"w\").write(s[:idx]+\"\\n\"+json.dumps(obj, indent=2)+\"\\n\"+s[end:])'"
assert_mutation_fails "r5-l2-delete-mini-tui-reply-visible" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/04-ts-harness-smoke.md\"; s=open(p).read().replace(\"\\\"mini_tui_reply_visible\\\": true,\", \"\", 1); open(p,\"w\").write(s)'"
assert_mutation_fails "r5-l3-json-quoted-hook-token" "check_m1b" \
  "printf '{\"X-Callyard-Hook-Token\": \"synthetic_quoted_hook_1234\"}\n' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "r5-l3-json-quoted-short-basic" "check_m1b" \
  "printf '{\"Authorization\": \"Basic YTpi\"}\n' >> docs/evidence/M1b/04-ts-harness-smoke.md"
assert_mutation_fails "r5-l5-focus-generated-and-confirmed-2099" "check_m1b" \
  "python3 -c 'p=\"docs/evidence/M1b/03-focus-alerts.md\"; s=open(p).read().replace(\"2026-12-21T10:04:00Z\", \"2099-01-01T00:05:00Z\").replace(\"2026-12-21T10:03:15Z\", \"2099-01-01T00:00:00Z\"); open(p,\"w\").write(s)'"

echo "==> [4/6] Exhaustive per-case & per-observation mutation sweep (0 unverified keys/modes!)"
cat > "$TMP_WORK/stage4.py" <<'PY'
import concurrent.futures, contextlib, copy, io, json, multiprocessing, os, re, shutil, sys, tempfile
sys.dont_write_bytecode = True

fix, tmp_work = sys.argv[1], sys.argv[2]
vsh = open(os.path.join(fix, "scripts", "verify-milestone.sh"), "r", encoding="utf-8").read()
m = re.search(r"validate_m1_verdicts\(\)\s*\{.*?<<'PY'[^\n]*\n(.*?)\nPY\n\}", vsh, re.S)
assert m, "Could not extract validate_m1_verdicts Python block"
py_code = m.group(1)
val_py = os.path.join(tmp_work, "extracted_m1b_validator.py")
open(val_py, "w", encoding="utf-8").write(py_code)

groups = [
    "01-subagents-hooks-guidance",
    "02-clear-lineage",
    "03-focus-alerts",
    "04-ts-harness-smoke",
]

def run_val_in_dir(work_dir, cobj):
    old_cwd = os.getcwd()
    old_argv = sys.argv
    buf = io.StringIO()
    os.chdir(work_dir)
    sys.argv = ["val.py", "m1b", "docs/evidence/M1b"]
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            exec(cobj, {"__name__": "__main__"})
        return True, ""
    except SystemExit as exc:
        return exc.code == 0, buf.getvalue()
    finally:
        sys.argv = old_argv
        os.chdir(old_cwd)

def eval_group_chunk(args):
    sys.dont_write_bytecode = True
    base_dir, val_src, chunk = args
    cobj = compile(val_src, "val.py", "exec")
    wdir = tempfile.mkdtemp(prefix="cy-s4-")
    fails = []
    try:
        shutil.copytree(base_dir, os.path.join(wdir, "f"))
        work = os.path.join(wdir, "f")
        cache = {}
        for g, idx, cid, kind, key in chunk:
            jpath = os.path.join(work, "docs", "evidence", "M1b", f"{g}.result.json")
            if g not in cache:
                cache[g] = json.load(open(jpath, "r", encoding="utf-8"))
            orig = cache[g]
            mut = copy.deepcopy(orig)
            if kind == "field":
                mut[idx][key] = "999"
            else:
                del mut[idx]["observations"][key]
            json.dump(mut, open(jpath, "w", encoding="utf-8"))
            try:
                ok, _ = run_val_in_dir(work, cobj)
                if ok:
                    if kind == "field":
                        fails.append(f"{cid}.{key}='999' unexpectedly PASSED")
                    else:
                        fails.append(f"{cid}.observations missing '{key}' unexpectedly PASSED")
            finally:
                json.dump(orig, open(jpath, "w", encoding="utf-8"))
    finally:
        shutil.rmtree(wdir, ignore_errors=True)
    return fails

if __name__ == "__main__":
    cobj0 = compile(py_code, "val.py", "exec")
    ok0, err0 = run_val_in_dir(fix, cobj0)
    if not ok0:
        print(f"ERROR: sweep baseline failed: {err0}", file=sys.stderr)
        sys.exit(1)

    tasks = []
    for g in groups:
        jpath = os.path.join(fix, "docs", "evidence", "M1b", f"{g}.result.json")
        orig = json.load(open(jpath, "r", encoding="utf-8"))
        for idx, rec in enumerate(orig):
            cid = rec["case_id"]
            for field in ("version", "permission_mode", "sandbox_mode"):
                tasks.append((g, idx, cid, "field", field))
            for obs_key in sorted(rec["observations"].keys()):
                tasks.append((g, idx, cid, "obs", obs_key))

    workers = min(8, os.cpu_count() or 4)
    chunks = [(fix, py_code, tasks[i::workers]) for i in range(workers) if tasks[i::workers]]
    failures = []
    ctx = multiprocessing.get_context("fork")
    with concurrent.futures.ProcessPoolExecutor(max_workers=len(chunks), mp_context=ctx) as pool:
        for res in pool.map(eval_group_chunk, chunks):
            failures.extend(res)

    tested = len(tasks)
    if failures:
        print(f"ERROR: {len(failures)}/{tested} exhaustive mutations PASSED:", file=sys.stderr)
        for f in failures[:15]:
            print("  -", f, file=sys.stderr)
        sys.exit(1)
    print(f"PASS: exhaustive M1b sweep rejected {tested}/{tested} mutations (99 version/mode + {tested - 99} observation-key removals)")
PY
python3 -B "$TMP_WORK/stage4.py" "$FIX" "$TMP_WORK"

echo "==> [5/6] Exhaustive REAL-evidence raw-telemetry sweep (R4-N1: ALL gating & raw-part booleans + N1/L5 edits, 0 bypasses!)"
cat > "$TMP_WORK/stage5.py" <<'PY'
import concurrent.futures, contextlib, copy, importlib.util, io, json, multiprocessing, os, re, shutil, sys, tempfile
sys.dont_write_bytecode = True

def parse_md_blocks(md_txt):
    marker = "## Redacted Raw Probe Telemetry"
    idx = md_txt.index(marker)
    tail = md_txt[idx + len(marker):]
    blocks = []
    cur = "__root__"
    pos = idx + len(marker)
    for m in re.finditer(r"(^### [^\n]+$)|```json\n(.*?)\n```", tail, re.M | re.S):
        if m.group(1):
            cur = m.group(1)[4:].strip()
        else:
            start = pos + m.start(2)
            end = pos + m.end(2)
            blocks.append((cur, start, end, json.loads(m.group(2))))
    return blocks

def iter_bool_paths(obj, prefix=()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from iter_bool_paths(v, prefix + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from iter_bool_paths(v, prefix + (i,))
    elif type(obj) is bool:
        yield prefix

def invert_at(obj, path):
    cur = obj
    for key in path[:-1]:
        cur = cur[key]
    cur[path[-1]] = not cur[path[-1]]

def is_explicitly_non_gating_bool(path):
    if "sanitized_event_trace" in path:
        return True
    if len(path) >= 2 and path[-2] == "claude_config_guard" and path[-1] == "external_edit_detected":
        return True
    return False

def run_validator_in_dir(work_dir, code_obj):
    old_cwd = os.getcwd()
    old_argv = sys.argv
    buf = io.StringIO()
    os.chdir(work_dir)
    sys.argv = ["val.py", "m1b", "docs/evidence/M1b"]
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            exec(code_obj, {"__name__": "__main__"})
        return True
    except SystemExit as exc:
        return exc.code == 0
    finally:
        sys.argv = old_argv
        os.chdir(old_cwd)

def load_probe(base_dir, name):
    p = os.path.join(base_dir, "probes", "m1b", f"{name}.py")
    pdir = os.path.dirname(p)
    if pdir not in sys.path:
        sys.path.insert(0, pdir)
    sys.modules.pop("_common", None)
    spec = importlib.util.spec_from_file_location(f"realsweep_{name.replace('-', '_')}", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def recompute_group(grp, mod, blocks):
    def find(sub):
        for h, _, _, o in blocks:
            if sub in h:
                return o
        raise KeyError(sub)
    if grp == "01-subagents-hooks-guidance":
        return mod.build_verdicts(find("Part A"), find("Part B"), find("Part C"), find("Watchdog"))
    if grp == "02-clear-lineage":
        return mod.build_verdicts({h: find(f"`{h}`") for h in ("claude", "codex", "agy", "pi", "omp", "opencode")}, find("Watchdog"))
    if grp == "03-focus-alerts":
        return mod.build_verdicts(blocks[0][3])
    return mod.build_verdicts(find("`pi`"), find("`omp`"), find("`opencode`"), find("Watchdog"))

def eval_chunk(args):
    sys.dont_write_bytecode = True
    real_base, val_src, chunk = args
    cobj = compile(val_src, "val.py", "exec")
    wdir = tempfile.mkdtemp(prefix="cy-realsweep-")
    accepted_local = []
    try:
        for sub in ("docs", "probes", "scripts"):
            shutil.copytree(os.path.join(real_base, sub), os.path.join(wdir, sub))
        cache_md = {}
        for grp, hdr, b_idx, start, end, path, is_contra in chunk:
            md_path = os.path.join(wdir, "docs", "evidence", "M1b", f"{grp}.md")
            if grp not in cache_md:
                cache_md[grp] = open(md_path, "r", encoding="utf-8").read()
            orig_md = cache_md[grp]
            obj = json.loads(orig_md[start:end])
            invert_at(obj, path)
            mut_md = orig_md[:start] + json.dumps(obj, indent=2) + orig_md[end:]
            open(md_path, "w", encoding="utf-8").write(mut_md)
            try:
                if run_validator_in_dir(wdir, cobj):
                    accepted_local.append(f"{grp} [{hdr}] {'.'.join(map(str, path))} (contradictory={is_contra})")
            finally:
                open(md_path, "w", encoding="utf-8").write(orig_md)
    finally:
        shutil.rmtree(wdir, ignore_errors=True)
    return accepted_local

if __name__ == "__main__":
    root_dir, tmp_work = sys.argv[1], sys.argv[2]
    val_py = os.path.join(tmp_work, "extracted_m1b_validator.py")
    val_src = open(val_py, "r", encoding="utf-8").read()

    real_base = os.path.join(tmp_work, "real_evidence_base")
    os.makedirs(real_base)
    for sub in ("docs", "probes", "scripts"):
        shutil.copytree(os.path.join(root_dir, sub), os.path.join(real_base, sub))

    code_obj = compile(val_src, "val.py", "exec")
    assert run_validator_in_dir(real_base, code_obj), "REAL M1b evidence baseline failed!"

    groups = [
        "01-subagents-hooks-guidance",
        "02-clear-lineage",
        "03-focus-alerts",
        "04-ts-harness-smoke",
    ]

    tasks = []
    total_bools = 0
    non_gating_bools = 0
    contradictory_bools = 0
    gating_bools = 0

    for grp in groups:
        mod = load_probe(real_base, grp)
        md_path = os.path.join(real_base, "docs", "evidence", "M1b", f"{grp}.md")
        orig_md = open(md_path, "r", encoding="utf-8").read()
        blocks = parse_md_blocks(orig_md)
        base_verdicts = recompute_group(grp, mod, blocks)
        for b_idx, (hdr, start, end, obj) in enumerate(blocks):
            for path in iter_bool_paths(obj):
                total_bools += 1
                mut_blocks = copy.deepcopy(blocks)
                invert_at(mut_blocks[b_idx][3], path)
                is_contra = (recompute_group(grp, mod, mut_blocks) != base_verdicts)
                is_non_gating = is_explicitly_non_gating_bool(path)
                if is_contra:
                    contradictory_bools += 1
                if is_non_gating and not is_contra:
                    non_gating_bools += 1
                    continue
                gating_bools += 1
                tasks.append((grp, hdr, b_idx, start, end, path, is_contra))

    workers = min(8, os.cpu_count() or 4)
    chunks = [(real_base, val_src, tasks[i::workers]) for i in range(workers) if tasks[i::workers]]
    accepted = []
    ctx = multiprocessing.get_context("fork")
    with concurrent.futures.ProcessPoolExecutor(max_workers=len(chunks), mp_context=ctx) as pool:
        for res in pool.map(eval_chunk, chunks):
            accepted.extend(res)

    def mut_block(md_txt, hdr_sub, mutator):
        blocks = parse_md_blocks(md_txt)
        for hdr, start, end, obj in blocks:
            if hdr_sub in hdr:
                mutator(obj)
                return md_txt[:start] + json.dumps(obj, indent=2) + md_txt[end:]
        raise KeyError(hdr_sub)

    def _set_codex_all4_false(obj):
        for k in ("unreg_send_403", "unreg_join_403", "same_sid_noticket_send_403", "same_sid_noticket_join_403"):
            obj["codex"]["broker_direct_cli_negative_controls"][k] = False

    def _set_oc_fc_all4_false(obj):
        for k in ("empty", "mismatch", "unavailable", "rejected"):
            obj["opencode"]["fail_closed_parent_lookup_controls"][k] = False

    def _set_agy_field(field, val):
        def _fn(obj):
            obj["agy"][field] = val
        return _fn

    real_n1_cases = [
        ("01-subagents-hooks-guidance", "codex-all-4-cli-controls-false", lambda s: mut_block(s, "Part A", _set_codex_all4_false)),
        ("01-subagents-hooks-guidance", "opencode-all-4-fc-controls-false", lambda s: mut_block(s, "Part A", _set_oc_fc_all4_false)),
        ("01-subagents-hooks-guidance", "guard-restored-mode-aborted-race", lambda s: s.replace('"external_replacement_preserved"', '"aborted_concurrent_race"', 1)),
        ("01-subagents-hooks-guidance", "watchdog-missing-agy-3", lambda s: s.replace('"missing_preexisting_agy_count": 0', '"missing_preexisting_agy_count": 3', 1)),
        ("01-subagents-hooks-guidance", "watchdog-checked-files-0", lambda s: s.replace('"checked_files_count": 9', '"checked_files_count": 0', 1)),
        ("01-subagents-hooks-guidance", "agy-incoming-turn-rc-1", lambda s: mut_block(s, "Part A", _set_agy_field("incoming_turn_rc", 1))),
        ("01-subagents-hooks-guidance", "agy-rc-7", lambda s: mut_block(s, "Part A", _set_agy_field("rc", 7))),
        ("02-clear-lineage", "claude-ppid-float", lambda s: re.sub(r'"ppid":\s*(\d+)', r'"ppid": \1.0', s)),
        ("03-focus-alerts", "locab-sha-mismatch", lambda s: re.sub(r'"tmp_binary_sha256":\s*"[0-9a-f]{64}"', '"tmp_binary_sha256": "' + ('f' * 64) + '"', s, count=1)),
        ("03-focus-alerts", "amfi-sample-empty", lambda s: re.sub(r'"amfi_diagnostic_sample":\s*\[[^\]]+\]', '"amfi_diagnostic_sample": []', s, count=1)),
        ("03-focus-alerts", "main-app-entitlement-512", lambda s: s.replace('"embedded_entitlements_bytes": 0', '"embedded_entitlements_bytes": 512', 1)),
        ("03-focus-alerts", "info-plist-evil-bundle", lambda s: s.replace('"CFBundleIdentifier": "dev.callyard.notifier.probe"', '"CFBundleIdentifier": "com.evil.other"', 1)),
        ("03-focus-alerts", "confirmed-utc-2099", lambda s: re.sub(r'"confirmed_utc":\s*"[^"]+"', '"confirmed_utc": "2099-01-01T00:00:00Z"', s, count=1)),
        ("03-focus-alerts", "generated-and-confirmed-utc-2099", lambda s: re.sub(r'\*\*Generated \(UTC\):\*\* `[^`]+`', '**Generated (UTC):** `2099-01-01T00:05:00Z`', re.sub(r'"confirmed_utc":\s*"[^"]+"', '"confirmed_utc": "2099-01-01T00:00:00Z"', s, count=1), count=1)),
        ("03-focus-alerts", "focus-relabel-replay-same-request-id", lambda s: s.replace(re.search(r'"request_id":\s*"(cy-m1b03-focus-off-[^"]+)"', s).group(1), re.search(r'"request_id":\s*"(cy-m1b03-focus-allowed-[^"]+)"', s).group(1))),
        ("04-ts-harness-smoke", "pi-stdin-before-push-5", lambda s: s.replace('"stdin_before_push": 0', '"stdin_before_push": 5', 1)),
        ("04-ts-harness-smoke", "opencode-db-dup-2", lambda s: s.replace('"db_synthetic_rows_after_duplicate_msg1": 1', '"db_synthetic_rows_after_duplicate_msg1": 2', 1)),
    ]
    n1_accepted = []
    for grp, name, fn in real_n1_cases:
        md_path = os.path.join(real_base, "docs", "evidence", "M1b", f"{grp}.md")
        orig_md = open(md_path, "r", encoding="utf-8").read()
        mut_md = fn(orig_md)
        assert mut_md != orig_md, f"REAL N1 mutation '{name}' was a no-op!"
        open(md_path, "w", encoding="utf-8").write(mut_md)
        try:
            if run_validator_in_dir(real_base, code_obj):
                n1_accepted.append(f"{grp}:{name}")
        finally:
            open(md_path, "w", encoding="utf-8").write(orig_md)

    if accepted or n1_accepted:
        if accepted:
            print(f"ERROR: {len(accepted)}/{gating_bools} REAL-evidence gating/raw-part boolean inversions PASSED:", file=sys.stderr)
            for a in accepted[:20]:
                print("  -", a, file=sys.stderr)
        if n1_accepted:
            print(f"ERROR: {len(n1_accepted)}/{len(real_n1_cases)} REAL-evidence N1/L5 edits PASSED:", file=sys.stderr)
            for a in n1_accepted:
                print("  -", a, file=sys.stderr)
        sys.exit(1)

    print(
        f"PASS: REAL-evidence raw-telemetry sweep rejected {gating_bools}/{gating_bools} gating/raw-part boolean inversions "
        f"({contradictory_bools} verdict-contradictory + {gating_bools - contradictory_bools} raw-part/summary invariants; "
        f"{non_gating_bools}/{total_bools} explicitly non-gating diagnostic trace/flag booleans excluded) "
        f"AND {len(real_n1_cases)}/{len(real_n1_cases)} REAL-evidence N1/L5 targeted edits (0 bypasses)"
    )
PY
python3 -B "$TMP_WORK/stage5.py" "$ROOT_DIR" "$TMP_WORK"

echo "==> [6/6] M2b typed live-results.json adversarial mutations (R4-M7)"
M2B_FIX="$TMP_WORK/m2b-fix"
mkdir -p "$M2B_FIX/docs/evidence/M2b" "$M2B_FIX/scripts"
cp "$ROOT_DIR/scripts/verify-milestone.sh" "$M2B_FIX/scripts/verify-milestone.sh"
echo "# synthetic M2b live evidence" > "$M2B_FIX/docs/evidence/M2b/live-three-roots.md"
cat > "$M2B_FIX/docs/evidence/M2b/live-results.json" <<'JSON'
[
  {
    "case_id": "m2b-live-join-event-onboarding-and-subagent-denial",
    "version": "callyard=0.1.0-dev",
    "status": "pass",
    "evidence_file": "docs/evidence/M2b/live-three-roots.md",
    "observations": {
      "three_roots_registered_and_joined": true,
      "join_event_short_id": "k7q",
      "join_event_delivered_to_coordinator": true,
      "coordinator_onboarding_reply_accepted_by_newcomer": true,
      "live_subagent_denied": true,
      "subagent_messages_in_db": 0
    }
  },
  {
    "case_id": "m2b-live-swift-notifier-and-three-roots-fanout-all",
    "version": "callyard=0.1.0-dev",
    "status": "pass",
    "evidence_file": "docs/evidence/M2b/live-three-roots.md",
    "observations": {
      "swift_notifier_built_codesigned_and_tmp_refused": true,
      "one_to_one_accepted": true,
      "one_to_many_both_accepted": true,
      "also_to_rendered_on_wire": true,
      "all_broadcast_excludes_sender_and_delivers": true,
      "all_offline_recipient_catches_up_on_reconnect": true
    }
  },
  {
    "case_id": "m2b-live-acl-three-roots-and-name-transfer",
    "version": "callyard=0.1.0-dev",
    "status": "pass",
    "evidence_file": "docs/evidence/M2b/live-three-roots.md",
    "observations": {
      "peer_c_show_denied": true,
      "peer_c_reply_denied": true,
      "peer_c_events_denied": true,
      "live_b_reconnect_stale_attachment_fenced": true,
      "stale_b_show_reply_events_denied": true,
      "name_transfer_new_owner_show_denied": true,
      "name_transfer_new_owner_reply_denied": true,
      "name_transfer_new_owner_events_denied": true,
      "name_transfer_new_owner_still_denied": true
    }
  },
  {
    "case_id": "m2b-live-approval-integrity-peer-text-and-bounded-yolo",
    "version": "callyard=0.1.0-dev",
    "status": "pass",
    "evidence_file": "docs/evidence/M2b/live-three-roots.md",
    "observations": {
      "confirmation_replay_rejected": true,
      "mutated_target_confirmation_invalidated": true,
      "peer_text_command_inert": true,
      "yolo_badge_visible": true,
      "yolo_agent_self_join_and_subscribe_allowed": true,
      "yolo_agent_pause_and_resume_allowed": true,
      "yolo_agent_event_cmd_add_and_purge_denied": true
    }
  },
  {
    "case_id": "m2b-live-safe-execve-operator-stream-stalled-hook-and-kill9",
    "version": "callyard=0.1.0-dev",
    "status": "pass",
    "evidence_file": "docs/evidence/M2b/live-three-roots.md",
    "observations": {
      "tmp_event_cmd_rejected": true,
      "execve_literal_json_captured": true,
      "shell_punctuation_marker_absent": true,
      "live_slow_event_cmd_skipped_on_stream": true,
      "live_stalled_subscriber_observed_gap": true,
      "operator_event_stream_monotonic": true,
      "operator_event_stream_count": 42,
      "stalled_daemon_hook_internal_ms": 115.5,
      "stalled_daemon_hook_wall_ms": 124.2,
      "stalled_daemon_hook_fail_closed": true,
      "real_pre_submit_kill9_recovered": true,
      "real_mid_delivery_kill9_unknown_zero_dup": true
    }
  }
]
JSON

run_verifier_fn "$M2B_FIX" "validate_m2b_live_results_json docs/evidence/M2b/live-results.json docs/evidence/M2b" >/dev/null \
  || die "complete M2b live-results fixture should have PASSED!"
pass_msg "complete M2b live-results fixture PASSED"

assert_m2b_mutation_fails() {
  local name="$1"
  local mut_py="$2"
  local copy="$TMP_WORK/m2b-mut-$name"
  rm -rf "$copy"
  cp -R "$M2B_FIX" "$copy"
  (cd "$copy" && python3 -c "$mut_py")
  if out="$(run_verifier_fn "$copy" "validate_m2b_live_results_json docs/evidence/M2b/live-results.json docs/evidence/M2b" 2>&1)"; then
    die "M2b MUTATION '$name' UNEXPECTEDLY PASSED!"
  fi
  local fail_line
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1 || true)"
  [[ -n "$fail_line" ]] || die "M2b MUTATION '$name' failed without FAIL: diagnostic (output was: $out)"
  pass_msg "M2b mutation rejected [$name]: $fail_line"
}

assert_m2b_mutation_fails "all-observations-removed" \
  'import json; p="docs/evidence/M2b/live-results.json"; d=json.load(open(p)); [r.pop("observations",None) for r in d]; json.dump(d,open(p,"w"))'
assert_m2b_mutation_fails "hook-wall-175ms" \
  'import json; p="docs/evidence/M2b/live-results.json"; d=json.load(open(p)); d[4]["observations"]["stalled_daemon_hook_wall_ms"]=175.0; json.dump(d,open(p,"w"))'
assert_m2b_mutation_fails "hook-internal-155ms" \
  'import json; p="docs/evidence/M2b/live-results.json"; d=json.load(open(p)); d[4]["observations"]["stalled_daemon_hook_internal_ms"]=155.0; json.dump(d,open(p,"w"))'
assert_m2b_mutation_fails "stalled-subscriber-gap-false" \
  'import json; p="docs/evidence/M2b/live-results.json"; d=json.load(open(p)); d[4]["observations"]["live_stalled_subscriber_observed_gap"]=False; json.dump(d,open(p,"w"))'
assert_m2b_mutation_fails "name-transfer-reply-denied-false" \
  'import json; p="docs/evidence/M2b/live-results.json"; d=json.load(open(p)); d[2]["observations"]["name_transfer_new_owner_reply_denied"]=False; json.dump(d,open(p,"w"))'
assert_m2b_mutation_fails "subagent-msgs-nonzero" \
  'import json; p="docs/evidence/M2b/live-results.json"; d=json.load(open(p)); d[0]["observations"]["subagent_messages_in_db"]=1; json.dump(d,open(p,"w"))'
assert_m2b_mutation_fails "subagent-msgs-bool-false" \
  'import json; p="docs/evidence/M2b/live-results.json"; d=json.load(open(p)); d[0]["observations"]["subagent_messages_in_db"]=False; json.dump(d,open(p,"w"))'
assert_m2b_mutation_fails "event-stream-count-too-low" \
  'import json; p="docs/evidence/M2b/live-results.json"; d=json.load(open(p)); d[4]["observations"]["operator_event_stream_count"]=3; json.dump(d,open(p,"w"))'
assert_m2b_mutation_fails "missing-case-id" \
  'import json; p="docs/evidence/M2b/live-results.json"; d=json.load(open(p))[:-1]; json.dump(d,open(p,"w"))'

# Automated R4-H3 refusal checks for `adapters/swift-notifier/scripts/bundle-app.sh`
BUNDLE_TEST_DIR="$ROOT_DIR/target/verifier-bundle-r4h3-$$"
rm -rf "$BUNDLE_TEST_DIR"
mkdir -p "$BUNDLE_TEST_DIR/Unrelated.app/Contents"
cat > "$BUNDLE_TEST_DIR/Unrelated.app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.unrelated</string></dict></plist>
PLIST
echo "KEEP_ME" > "$BUNDLE_TEST_DIR/Unrelated.app/sentinel.txt"
ln -s "$BUNDLE_TEST_DIR/Unrelated.app" "$BUNDLE_TEST_DIR/LinkNotifier.app"
if "$ROOT_DIR/adapters/swift-notifier/scripts/bundle-app.sh" "$BUNDLE_TEST_DIR/Unrelated.app" >/dev/null 2>&1; then
  rm -rf "$BUNDLE_TEST_DIR"
  die "bundle-app.sh unexpectedly accepted unrelated CFBundleIdentifier!"
fi
if "$ROOT_DIR/adapters/swift-notifier/scripts/bundle-app.sh" "$BUNDLE_TEST_DIR/LinkNotifier.app" >/dev/null 2>&1; then
  rm -rf "$BUNDLE_TEST_DIR"
  die "bundle-app.sh unexpectedly accepted symlink destination!"
fi
if "$ROOT_DIR/adapters/swift-notifier/scripts/bundle-app.sh" "$BUNDLE_TEST_DIR/../traversal/CallyardNotifier.app" >/dev/null 2>&1; then
  rm -rf "$BUNDLE_TEST_DIR"
  die "bundle-app.sh unexpectedly accepted .. traversal destination!"
fi
[[ "$(cat "$BUNDLE_TEST_DIR/Unrelated.app/sentinel.txt")" == "KEEP_ME" ]] || {
  rm -rf "$BUNDLE_TEST_DIR"
  die "bundle-app.sh modified unrelated app bundle!"
}
rm -rf "$BUNDLE_TEST_DIR"
pass_msg "bundle-app.sh rejected unrelated bundle, symlink, and .. traversal without mutating target"

echo "==> [7/7] M3 typed live-results.json adversarial mutations"
M3_FIX="$TMP_WORK/m3-fix"
mkdir -p "$M3_FIX/docs/evidence/M3" "$M3_FIX/scripts"
cp "$ROOT_DIR/scripts/verify-milestone.sh" "$M3_FIX/scripts/verify-milestone.sh"
echo "# synthetic M3 live evidence" > "$M3_FIX/docs/evidence/M3/live-hosts-and-restarts.md"
cat > "$M3_FIX/docs/evidence/M3/live-results.json" <<'JSON'
[
  {
    "case_id": "m3-live-four-hosts-locate-validate-focus-notify",
    "version": "callyard=0.1.0-dev",
    "status": "pass",
    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
    "observations": {
      "cmux2_locate_validate_focus_passed": true,
      "cmux2_normal_notify_delivered": true,
      "rex_locate_validate_focus_passed": true,
      "rex_notify_fallback_required": true,
      "tmux_locate_validate_focus_passed": true,
      "tmux_notify_fallback_required": true,
      "plain_locate_validate_hint_passed": true,
      "os_window_metadata_captured": true,
      "callyard_bin_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  },
  {
    "case_id": "m3-live-host-quit-service-restart-kill9-and-brb",
    "version": "callyard=0.1.0-dev",
    "status": "pass",
    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
    "observations": {
      "tmux_host_quit_notified_only_tmux_session": true,
      "rex_host_quit_notified_only_rex_session": true,
      "service_only_restart_zero_false_notices": true,
      "service_restart_post_reregister_zero_notices": true,
      "service_restart_false_notices": 0,
      "daemon_kill9_pre_submit_recovered": true,
      "daemon_kill9_mid_delivery_unknown_zero_dup": true,
      "brb_live_countdown_self_reply_accepted": true,
      "brb_claude_live_self_reply_accepted": true,
      "brb_codex_live_self_reply_accepted": true,
      "brb_cross_member_reply_denied": true,
      "brb_cancel_notified_members": true,
      "brb_then_at_most_once_executed": true,
      "brb_then_launch_count": 1,
      "isolated_launchd_bootstrap_status_bootout_clean": true,
      "launchd_non_operator_refused": true,
      "callyard_bin_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  },
  {
    "case_id": "m3-live-real-reboot-with-brb",
    "version": "callyard=0.1.0-dev",
    "status": "pass",
    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
    "observations": {
      "operator_triggered_real_reboot": true,
      "boot_id_changed": true,
      "pre_reboot_boot_id": "BOOT-UUID-A",
      "post_reboot_boot_id": "BOOT-UUID-B",
      "launchd_autostart_verified": true,
      "ready_welcome_back_with_separated_resume_note": true,
      "whatever_zero_welcome_back_notice": true,
      "operator_summary_notified": true,
      "launchd_cleanly_removed": true
    }
  },
  {
    "case_id": "m3-live-real-reboot-without-brb",
    "version": "callyard=0.1.0-dev",
    "status": "pass",
    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
    "observations": {
      "operator_triggered_real_reboot": true,
      "boot_id_changed": true,
      "pre_reboot_boot_id": "BOOT-UUID-B",
      "post_reboot_boot_id": "BOOT-UUID-C",
      "launchd_autostart_verified": true,
      "unplanned_machine_reboot_notices_delivered": true,
      "service_only_restart_zero_false_notices": true,
      "launchd_cleanly_removed": true
    }
  }
]
JSON

# Historical post-M3 mode (`enforce_bin_sha=0` when validating M3 evidence during M4+ gates, `R3-M4`)
run_verifier_fn "$M3_FIX" "validate_m3_live_results_json docs/evidence/M3/live-results.json docs/evidence/M3 0 m4" >/dev/null \
  || die "complete M3 live-results fixture (post-M3 mode) should have PASSED!"
pass_msg "complete M3 live-results fixture PASSED (post-M3 historical mode)"

# Real M3 mode (`enforce_bin_sha=1`) MUST reject a stale/mismatched binary SHA-256 (`R2-M8`) AND
# MUST reject any `CALLYARD_SKIP_BIN_SHA_MATCH=1` silent bypass attempt (`R3-M4`)!
mkdir -p "$M3_FIX/target/debug"
printf 'fake-callyard-binary-bytes\n' > "$M3_FIX/target/debug/callyard"
if out="$(run_verifier_fn "$M3_FIX" "validate_m3_live_results_json docs/evidence/M3/live-results.json docs/evidence/M3 1 m3" 2>&1)"; then
  die "M3 stale binary SHA-256 mismatch UNEXPECTEDLY PASSED!"
fi
pass_msg "M3 binary SHA-256 mismatch rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

if out="$(CALLYARD_SKIP_BIN_SHA_MATCH=1 run_verifier_fn "$M3_FIX" "validate_m3_live_results_json docs/evidence/M3/live-results.json docs/evidence/M3 1 m3" 2>&1)"; then
  die "M3 CALLYARD_SKIP_BIN_SHA_MATCH env bypass UNEXPECTEDLY PASSED!"
fi
pass_msg "M3 env bypass rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

# Matching binary SHA-256 MUST pass AND print visible `M3 live binary SHA-256 verified:` line (`R3-M4`)!
MATCH_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M3_FIX/target/debug/callyard")"
M3_MATCH_FIX="$TMP_WORK/m3-match-fix"
rm -rf "$M3_MATCH_FIX"
cp -R "$M3_FIX" "$M3_MATCH_FIX"
(cd "$M3_MATCH_FIX" && python3 -c "import json; p='docs/evidence/M3/live-results.json'; d=json.load(open(p)); d[0]['observations']['callyard_bin_sha256']='$MATCH_SHA'; d[1]['observations']['callyard_bin_sha256']='$MATCH_SHA'; json.dump(d,open(p,'w'))")
out="$(run_verifier_fn "$M3_MATCH_FIX" "validate_m3_live_results_json docs/evidence/M3/live-results.json docs/evidence/M3 1 m3" 2>&1)" \
  || die "M3 matching binary SHA-256 fixture should have PASSED! Output: $out"
echo "$out" | grep -Fq "M3 live binary SHA-256 verified: $MATCH_SHA" \
  || die "M3 matching binary SHA-256 failed to print verified SHA line! Output: $out"
pass_msg "M3 matching binary SHA-256 PASSED with visible verified SHA output"

assert_m3_mutation_fails() {
  local name="$1"
  local mut_py="$2"
  local copy="$TMP_WORK/m3-mut-$name"
  rm -rf "$copy"
  cp -R "$M3_FIX" "$copy"
  (cd "$copy" && python3 -c "$mut_py")
  if out="$(run_verifier_fn "$copy" "validate_m3_live_results_json docs/evidence/M3/live-results.json docs/evidence/M3 0 m4" 2>&1)"; then
    die "M3 MUTATION '$name' UNEXPECTEDLY PASSED!"
  fi
  local fail_line
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1 || true)"
  [[ -n "$fail_line" ]] || die "M3 MUTATION '$name' failed without FAIL: diagnostic (output was: $out)"
  pass_msg "M3 mutation rejected [$name]: $fail_line"
}

assert_m3_mutation_fails "rex-focus-false" \
  'import json; p="docs/evidence/M3/live-results.json"; d=json.load(open(p)); d[0]["observations"]["rex_locate_validate_focus_passed"]=False; json.dump(d,open(p,"w"))'
assert_m3_mutation_fails "then-launch-count-2" \
  'import json; p="docs/evidence/M3/live-results.json"; d=json.load(open(p)); d[1]["observations"]["brb_then_launch_count"]=2; json.dump(d,open(p,"w"))'
assert_m3_mutation_fails "service-restart-false-notice-1" \
  'import json; p="docs/evidence/M3/live-results.json"; d=json.load(open(p)); d[1]["observations"]["service_restart_false_notices"]=1; json.dump(d,open(p,"w"))'
assert_m3_mutation_fails "same-boot-id-faked-reboot" \
  'import json; p="docs/evidence/M3/live-results.json"; d=json.load(open(p)); d[2]["observations"]["post_reboot_boot_id"]="BOOT-UUID-A"; json.dump(d,open(p,"w"))'
assert_m3_mutation_fails "missing-launchd-autostart" \
  'import json; p="docs/evidence/M3/live-results.json"; d=json.load(open(p)); d[2]["observations"]["launchd_autostart_verified"]=False; json.dump(d,open(p,"w"))'
assert_m3_mutation_fails "missing-unplanned-reboot-case" \
  'import json; p="docs/evidence/M3/live-results.json"; d=json.load(open(p))[:-1]; json.dump(d,open(p,"w"))'
assert_m3_mutation_fails "missing-bin-sha256" \
  'import json; p="docs/evidence/M3/live-results.json"; d=json.load(open(p)); d[0]["observations"]["callyard_bin_sha256"]="not-a-sha"; json.dump(d,open(p,"w"))'
assert_m3_mutation_fails "codex-brb-reply-false" \
  'import json; p="docs/evidence/M3/live-results.json"; d=json.load(open(p)); d[1]["observations"]["brb_codex_live_self_reply_accepted"]=False; json.dump(d,open(p,"w"))'

echo "==> [8/9] M4 typed live-results.json & phase-provenance adversarial mutations"
M4_FIX="$TMP_WORK/m4-fix"
mkdir -p "$M4_FIX/docs/evidence/M4" "$M4_FIX/scripts" "$M4_FIX/probes/m4" "$M4_FIX/target/debug" \
         "$M4_FIX/fake-notifier/CallyardNotifier.app/Contents/MacOS" \
         "$M4_FIX/adapters/swift-notifier/.build/release"
cp "$ROOT_DIR/scripts/verify-milestone.sh" "$M4_FIX/scripts/verify-milestone.sh"
printf 'synthetic-callyard-m4-bin\n' > "$M4_FIX/target/debug/callyard"
# Realistic distinct pre-signing raw release executable vs ad-hoc signed installed executable (`H8`)!
printf 'synthetic-raw-release-notifier-bin\n' > "$M4_FIX/adapters/swift-notifier/.build/release/CallyardNotifier"
printf 'synthetic-signed-installed-notifier-bin-with-adhoc-sig\n' > "$M4_FIX/fake-notifier/CallyardNotifier.app/Contents/MacOS/CallyardNotifier"
printf '#!/usr/bin/env python3\n# synthetic probe\n' > "$M4_FIX/probes/m4/live-alerts-watch-dnd-owed.py"

M4_BIN_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M4_FIX/target/debug/callyard")"
M4_RAW_NOTIF_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M4_FIX/adapters/swift-notifier/.build/release/CallyardNotifier")"
M4_NOTIF_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M4_FIX/fake-notifier/CallyardNotifier.app/Contents/MacOS/CallyardNotifier")"
M4_PROBE_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M4_FIX/probes/m4/live-alerts-watch-dnd-owed.py")"

cat > "$M4_FIX/fake-notifier/CallyardNotifier.app.manifest.json" <<JSON
{
  "version": "0.2.0",
  "bundle_identifier": "dev.callyard.notifier",
  "entitlements_bytes": 0,
  "raw_release_bin_sha256": "$M4_RAW_NOTIF_SHA",
  "signed_installed_bin_sha256": "$M4_NOTIF_SHA",
  "built_at_utc": "2026-12-22T00:00:00Z"
}
JSON

python3 - "$M4_FIX" "$M4_BIN_SHA" "$M4_NOTIF_SHA" "$M4_PROBE_SHA" <<'PY'
import json, sys
from pathlib import Path

fix_dir, bin_sha, notif_sha, probe_sha = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
ev = fix_dir / "docs" / "evidence" / "M4"
prov = {
    "callyard_bin_sha256": bin_sha,
    "notifier_bin_sha256": notif_sha,
    "probe_script_sha256": probe_sha,
    "recorded_at": "2026-12-22T00:00:00Z",
}
cases_234 = [
    {
        "case_id": "m4-live-alerts-routing-controls-and-stale-click-safety",
        "version": "callyard=0.1.0-dev",
        "status": "pass",
        "evidence_file": "docs/evidence/M4/live-alerts-watch-dnd-owed.md",
        "observations": {
            "configurable_sound_set_non_sosumi": True,
            "cmux2_normal_alert_bypassed_pause_and_dnd": True,
            "urgent_acl_oob_confirmed_in_standard": True,
            "per_conversation_10s_coalescing_verified": True,
            "mute_suppressed_and_restored": True,
            "quiet_hours_silenced_urgent": True,
            "live_click_to_focus_verified": True,
            "offline_click_refused_with_resume_cmd": True,
            "reused_same_surface_click_refused_zero_wrong_focus": True,
            "notifier_callback_exec_verified": True,
            "notifier_bin_sha256": notif_sha,
            "callyard_bin_sha256": bin_sha,
            "probe_script_sha256": probe_sha,
        },
    },
    {
        "case_id": "m4-live-dnd-four-way-and-owed-single-reminder",
        "version": "callyard=0.1.0-dev",
        "status": "pass",
        "evidence_file": "docs/evidence/M4/live-alerts-watch-dnd-owed.md",
        "observations": {
            "resume_preserved_dnd_held_mail": True,
            "paused_only_released_while_dnd_remained_held": True,
            "dnd_off_released_held_mail": True,
            "resume_drop_held_and_include_dnd_verified": True,
            "drop_held_dropped_count": 1,
            "drop_held_dnd_preserved_count": 1,
            "drop_include_dnd_dropped_count": 3,
            "drop_include_dnd_dnd_preserved_count": 0,
            "owed_single_reminder_fired_once_for_accepted_only": True,
            "owed_reminder_delivered_to_recipient": True,
            "owed_reminder_rows_count": 1,
            "notifier_bin_sha256": notif_sha,
            "callyard_bin_sha256": bin_sha,
            "probe_script_sha256": probe_sha,
        },
    },
    {
        "case_id": "m4-live-watch-cmux2-dock-plain-tty-and-peer-acl",
        "version": "callyard=0.1.0-dev",
        "status": "pass",
        "evidence_file": "docs/evidence/M4/live-alerts-watch-dnd-owed.md",
        "observations": {
            "cmux2_narrow_dock_watch_rendered_yolo_and_state": True,
            "cmux2_dock_cols": 44,
            "narrow_stacked_layout_rendered": True,
            "live_event_updated_watch_frame": True,
            "plain_wide_terminal_watch_rendered": True,
            "joined_peer_watch_denied": True,
            "notifier_bin_sha256": notif_sha,
            "callyard_bin_sha256": bin_sha,
            "probe_script_sha256": probe_sha,
        },
    },
]
case1 = {
    "case_id": "m4-live-swift-notifier-and-focus-policy",
    "version": "callyard=0.1.0-dev",
    "status": "pass",
    "evidence_file": "docs/evidence/M4/live-alerts-watch-dnd-owed.md",
    "observations": {
        "adhoc_codesign_verified": True,
        "entitlement_zero_restricted_bytes": True,
        "separated_qualification_fields": True,
        "configurable_sound_non_sosumi_verified": True,
        "focus_off_delivered": True,
        "focus_on_allowed_delivered": True,
        "focus_on_denied_banner_suppressed": True,
        "focus_on_denied_paired_audio_verified": True,
        "focus_on_denied_policy_verified": True,
        "notifier_bin_sha256": notif_sha,
        "callyard_bin_sha256": bin_sha,
        "probe_script_sha256": probe_sha,
    },
}
trace = {
    "watch_dock_cols": 44,
    "watch_dock_pty_measured_cols": 44,
    "watch_dock_cmux_reported_cols": 44,
    "watch_dock_screen": "[GUARDRAILS: YOLO]\nCALLYARD [PAUSED] [MUTED] m:3 owed:1 seq:45\nOwed(1) / Alerts(1)\n@carol [DND] #k7q",
    "watch_dock_screen_after_mute_off": "[GUARDRAILS: YOLO]\nCALLYARD [PAUSED] m:3 owed:1 seq:48\nOwed(1) / Alerts(1)\n@carol [DND] #k7q",
    "claude_config_guard": {
        "claude_json_verified_clean": True,
        "settings_json_unchanged": True,
        "restored_mode": "exact_snapshot_restored",
    },
}
case1_automated = {
    "all_passed": True,
    "signing_ok": True,
    "codesign_adhoc_present": True,
    "codesign_entitlements_rc": 0,
    "entitlement_zero_restricted_bytes": True,
    "separated_qualification_fields": True,
    "configurable_sound_non_sosumi_verified": True,
    "notifier_bin_sha256": notif_sha,
}
focus_manual = {
    "focus_off_delivered": True,
    "focus_on_allowed_delivered": True,
    "focus_on_denied_banner_suppressed": True,
    "focus_on_denied_paired_audio_verified": True,
    "focus_on_denied_policy_verified": True,
    "focus_off_raw": {"mode": "notify", "addError": "none"},
    "focus_on_allowed_raw": {"mode": "notify", "addError": "none"},
    "focus_on_denied_raw": {
        "mode": "notify",
        "addError": "none",
        "audio": {"pairedFallbackStarted": True, "pairedFallbackClean": True},
    },
}
(ev / "automated-phase.json").write_text(
    json.dumps({"provenance": prov, "case1_automated": case1_automated, "cases_2_3_4": cases_234, "trace": trace}, indent=2) + "\n",
    encoding="utf-8",
)
(ev / "focus-phase.json").write_text(
    json.dumps({"provenance": prov, "focus_manual": focus_manual}, indent=2) + "\n",
    encoding="utf-8",
)
(ev / "live-results.json").write_text(
    json.dumps([case1] + cases_234, indent=2) + "\n",
    encoding="utf-8",
)
md_details = {
    "provenance": prov,
    "operator_configs_untouched": True,
    "claude_config_guard_restored": True,
    "automated_trace": trace,
    "focus_manual": focus_manual,
}
(ev / "live-alerts-watch-dnd-owed.md").write_text(
    "# synthetic M4 live evidence\n\n## Redacted Live Telemetry (`automated_trace` + `focus_manual`)\n\n```json\n"
    + json.dumps(md_details, indent=2, sort_keys=True)
    + "\n```\n",
    encoding="utf-8",
)
PY

M4_FAKE_NOTIF="fake-notifier/CallyardNotifier.app/Contents/MacOS/CallyardNotifier"
run_verifier_fn "$M4_FIX" "validate_m4_live_results_json docs/evidence/M4/live-results.json docs/evidence/M4 0 m5 $M4_FAKE_NOTIF" >/dev/null \
  || die "complete M4 live-results fixture (post-M4 historical mode) should have PASSED!"
pass_msg "complete M4 live-results fixture PASSED (post-M4 historical mode)"

out="$(run_verifier_fn "$M4_FIX" "validate_m4_live_results_json docs/evidence/M4/live-results.json docs/evidence/M4 1 m4 $M4_FAKE_NOTIF" 2>&1)" \
  || die "M4 matching triple-provenance + signed-manifest fixture should have PASSED! Output: $out"
echo "$out" | grep -Fq "M4 live triple provenance verified:" \
  || die "M4 matching triple-provenance failed to print verified line! Output: $out"
pass_msg "M4 matching triple provenance + distinct raw/signed manifest PASSED with visible verified SHA output"

if out="$(CALLYARD_SKIP_BIN_SHA_MATCH=1 run_verifier_fn "$M4_FIX" "validate_m4_live_results_json docs/evidence/M4/live-results.json docs/evidence/M4 1 m4 $M4_FAKE_NOTIF" 2>&1)"; then
  die "M4 CALLYARD_SKIP_BIN_SHA_MATCH env bypass UNEXPECTEDLY PASSED!"
fi
pass_msg "M4 env bypass rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

assert_m4_mutation_fails() {
  local name="$1"
  local enforce_flag="$2"
  local mut_py="$3"
  local copy="$TMP_WORK/m4-mut-$name"
  rm -rf "$copy"
  cp -R "$M4_FIX" "$copy"
  (cd "$copy" && python3 -c "$mut_py")
  if out="$(run_verifier_fn "$copy" "validate_m4_live_results_json docs/evidence/M4/live-results.json docs/evidence/M4 $enforce_flag m4 $M4_FAKE_NOTIF" 2>&1)"; then
    die "M4 MUTATION '$name' UNEXPECTEDLY PASSED!"
  fi
  local fail_line
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1 || true)"
  [[ -n "$fail_line" ]] || die "M4 MUTATION '$name' failed without FAIL: diagnostic (output was: $out)"
  pass_msg "M4 mutation rejected [$name]: $fail_line"
}

assert_m4_mutation_fails "stale-callyard-bin-sha" 1 \
  'open("target/debug/callyard","wb").write(b"rebuilt-callyard\n")'
assert_m4_mutation_fails "mismatched-notifier-bin-sha" 1 \
  'open("fake-notifier/CallyardNotifier.app/Contents/MacOS/CallyardNotifier","wb").write(b"rebuilt-notifier\n")'
assert_m4_mutation_fails "stale-raw-release-notifier-sha" 1 \
  'open("adapters/swift-notifier/.build/release/CallyardNotifier","wb").write(b"rebuilt-raw-without-rebundle\n")'
assert_m4_mutation_fails "missing-notifier-manifest" 1 \
  'import os; os.remove("fake-notifier/CallyardNotifier.app.manifest.json")'
assert_m4_mutation_fails "mismatched-probe-script-sha" 1 \
  'open("probes/m4/live-alerts-watch-dnd-owed.py","a").write("# modified\n")'
assert_m4_mutation_fails "missing-probe-script" 1 \
  'import os; os.remove("probes/m4/live-alerts-watch-dnd-owed.py")'
assert_m4_mutation_fails "mixed-build-focus-phase" 0 \
  'import json; p="docs/evidence/M4/focus-phase.json"; d=json.load(open(p)); d["provenance"]["callyard_bin_sha256"]="a"*64; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "automated-phase-case-mismatch" 0 \
  'import json; p="docs/evidence/M4/automated-phase.json"; d=json.load(open(p)); d["cases_2_3_4"][0]["observations"]["mute_suppressed_and_restored"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "focus-phase-bool-mismatch" 0 \
  'import json; p="docs/evidence/M4/focus-phase.json"; d=json.load(open(p)); d["focus_manual"]["focus_off_delivered"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "missing-automated-phase-file" 0 \
  'import os; os.remove("docs/evidence/M4/automated-phase.json")'
assert_m4_mutation_fails "failed-automated-case1" 0 \
  'import json; p="docs/evidence/M4/automated-phase.json"; d=json.load(open(p)); d["case1_automated"]["all_passed"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "absent-automated-trace" 0 \
  'import json; p="docs/evidence/M4/automated-phase.json"; d=json.load(open(p)); d["trace"]={}; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "missing-trace-in-md" 0 \
  'open("docs/evidence/M4/live-alerts-watch-dnd-owed.md","w").write("# stripped report\n")'
assert_m4_mutation_fails "md-string-only-spoof" 0 \
  'open("docs/evidence/M4/live-alerts-watch-dnd-owed.md","w").write("# automated_trace and focus_manual in prose only\n")'
assert_m4_mutation_fails "focus-on-allowed-false" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[0]["observations"]["focus_on_allowed_delivered"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "focus-denied-paired-audio-false" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[0]["observations"]["focus_on_denied_paired_audio_verified"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "configurable-sound-false" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[0]["observations"]["configurable_sound_non_sosumi_verified"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "reused-surface-focus-false" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[1]["observations"]["reused_same_surface_click_refused_zero_wrong_focus"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "notifier-callback-exec-false" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[1]["observations"]["notifier_callback_exec_verified"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "owed-reminder-not-delivered" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[2]["observations"]["owed_reminder_delivered_to_recipient"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "drop-held-vacuous-zero" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[2]["observations"]["drop_held_dropped_count"]=0; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "owed-reminder-rows-2" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[2]["observations"]["owed_reminder_rows_count"]=2; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "owed-reminder-rows-bool-true" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[2]["observations"]["owed_reminder_rows_count"]=True; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "wide-124-col-dock-capture" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[3]["observations"]["cmux2_dock_cols"]=124; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "wide-layout-screen-in-dock-trace" 0 \
  'import json; p="docs/evidence/M4/automated-phase.json"; d=json.load(open(p)); d["trace"]["watch_dock_screen"]="CALLYARD WATCH\nOwed Requests (1)\nAlerts (1)"; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "missing-watch-after-frame" 0 \
  'import json; p="docs/evidence/M4/automated-phase.json"; d=json.load(open(p)); d["trace"]["watch_dock_screen_after_mute_off"]=d["trace"]["watch_dock_screen"]; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "missing-pty-measured-cols" 0 \
  'import json; p="docs/evidence/M4/automated-phase.json"; d=json.load(open(p)); d["trace"].pop("watch_dock_pty_measured_cols"); json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "contradictory-signing-record" 0 \
  'import json; p="docs/evidence/M4/automated-phase.json"; d=json.load(open(p)); d["case1_automated"]["signing_ok"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "contradictory-focus-raw" 0 \
  'import json; p="docs/evidence/M4/focus-phase.json"; d=json.load(open(p)); d["focus_manual"]["focus_on_denied_raw"]["audio"]["pairedFallbackClean"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "failed-claude-config-guard" 0 \
  'import json; p="docs/evidence/M4/automated-phase.json"; d=json.load(open(p)); d["trace"]["claude_config_guard"]["claude_json_verified_clean"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "md-config-guard-false" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4/live-alerts-watch-dnd-owed.md"); p.write_text(p.read_text().replace("\"operator_configs_untouched\": true", "\"operator_configs_untouched\": false"))'
assert_m4_mutation_fails "narrow-stacked-layout-false" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[3]["observations"]["narrow_stacked_layout_rendered"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "live-event-watch-update-false" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[3]["observations"]["live_event_updated_watch_frame"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "peer-watch-denied-false" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p)); d[3]["observations"]["joined_peer_watch_denied"]=False; json.dump(d,open(p,"w"))'
assert_m4_mutation_fails "missing-watch-case" 0 \
  'import json; p="docs/evidence/M4/live-results.json"; d=json.load(open(p))[:-1]; json.dump(d,open(p,"w"))'

# Representative M4 redaction leak fixture (`L2`)!
M4_LEAK="$TMP_WORK/m4-redaction-leak"
rm -rf "$M4_LEAK"
cp -R "$M4_FIX" "$M4_LEAK"
printf '\nleaked path: /Users/alice/private/settings.json\n' >> "$M4_LEAK/docs/evidence/M4/live-alerts-watch-dnd-owed.md"
if out="$(run_verifier_fn "$M4_LEAK" "check_evidence_redacted" 2>&1)"; then
  die "M4 unredacted personal path leak UNEXPECTEDLY PASSED!"
fi
pass_msg "M4 redaction leak rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

echo "==> [9/10] M4.5a typed live-results.json, Cargo JSON feature isolation & Companion provenance adversarial mutations"
M45A_FIX="$TMP_WORK/m45a-fix"
mkdir -p "$M45A_FIX/docs/evidence/M4.5a" "$M45A_FIX/scripts" "$M45A_FIX/probes/m45a" \
         "$M45A_FIX/target/debug" \
         "$M45A_FIX/crates/callyard-protocol/src" \
         "$M45A_FIX/apps/callyard-companion/target/release" \
         "$M45A_FIX/apps/callyard-companion/target/debug" \
         "$M45A_FIX/apps/callyard-companion/src" \
         "$M45A_FIX/apps/callyard-companion/Resources" \
         "$M45A_FIX/apps/callyard-companion/scripts" \
         "$M45A_FIX/fake-companion/CallyardCompanion.app/Contents/MacOS"
cp "$ROOT_DIR/scripts/verify-milestone.sh" "$M45A_FIX/scripts/verify-milestone.sh"
printf 'synthetic-callyard-m45a-bin\n' > "$M45A_FIX/target/debug/callyard"
printf 'synthetic-raw-companion-release-bin\n' > "$M45A_FIX/apps/callyard-companion/target/release/callyard-companion"
printf 'synthetic-debug-driver-companion-bin\n' > "$M45A_FIX/apps/callyard-companion/target/debug/callyard-companion"
printf 'synthetic-signed-companion-bin\n' > "$M45A_FIX/fake-companion/CallyardCompanion.app/Contents/MacOS/callyard-companion"
printf '#!/usr/bin/env python3\n# synthetic m45a probe\n' > "$M45A_FIX/probes/m45a/live-companion-phase-a.py"
printf '[package]\nname = "callyard-protocol"\n' > "$M45A_FIX/crates/callyard-protocol/Cargo.toml"
printf 'pub const PROTO: u8 = 1;\n' > "$M45A_FIX/crates/callyard-protocol/src/lib.rs"
printf '[package]\nname = "callyard-companion"\n' > "$M45A_FIX/apps/callyard-companion/Cargo.toml"
printf '# lock\n' > "$M45A_FIX/apps/callyard-companion/Cargo.lock"
printf '0.1.0\n' > "$M45A_FIX/apps/callyard-companion/VERSION"
printf 'fn main() {}\n' > "$M45A_FIX/apps/callyard-companion/src/main.rs"
printf '<plist/>\n' > "$M45A_FIX/apps/callyard-companion/Resources/Info.plist.template"
printf '#!/usr/bin/env bash\n' > "$M45A_FIX/apps/callyard-companion/scripts/bundle-app.sh"
printf '#!/usr/bin/env bash\n' > "$M45A_FIX/apps/callyard-companion/scripts/build-driver.sh"

M45A_BIN_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M45A_FIX/target/debug/callyard")"
M45A_RAW_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M45A_FIX/apps/callyard-companion/target/release/callyard-companion")"
M45A_DRIVER_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M45A_FIX/apps/callyard-companion/target/debug/callyard-companion")"
M45A_SIGNED_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M45A_FIX/fake-companion/CallyardCompanion.app/Contents/MacOS/callyard-companion")"
M45A_PROBE_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M45A_FIX/probes/m45a/live-companion-phase-a.py")"
M45A_SOURCES_SHA="$(python3 - "$M45A_FIX/apps/callyard-companion" <<'PY'
import hashlib, sys
from pathlib import Path
comp_dir = Path(sys.argv[1]).resolve()
repo_root = comp_dir.parent.parent
h = hashlib.sha256()
entries = []
for rel in ("Cargo.toml", "Cargo.lock", "VERSION", "scripts/bundle-app.sh", "scripts/build-driver.sh"):
    p = comp_dir / rel
    if p.is_file():
        entries.append((f"companion/{rel}", p))
for sub in ("src", "Resources"):
    d = comp_dir / sub
    if d.is_dir():
        for p in sorted(d.rglob("*")):
            if p.is_file() and not p.name.startswith("."):
                entries.append((f"companion/{p.relative_to(comp_dir).as_posix()}", p))
proto_dir = repo_root / "crates" / "callyard-protocol"
if (proto_dir / "Cargo.toml").is_file():
    entries.append(("callyard-protocol/Cargo.toml", proto_dir / "Cargo.toml"))
if (proto_dir / "src").is_dir():
    for p in sorted((proto_dir / "src").rglob("*")):
        if p.is_file() and not p.name.startswith("."):
            entries.append((f"callyard-protocol/{p.relative_to(proto_dir).as_posix()}", p))
entries = sorted(set(entries), key=lambda kv: kv[0])
for rel, p in entries:
    h.update(rel.encode("utf-8"))
    h.update(b"\x00")
    h.update(p.read_bytes())
    h.update(b"\x00")
print(h.hexdigest())
PY
)"

cat > "$M45A_FIX/apps/callyard-companion/target/debug/callyard-companion.driver-manifest.json" <<JSON
{
  "built_by": "build-driver.sh",
  "companion_sources_sha256": "$M45A_SOURCES_SHA",
  "driver_bin_sha256": "$M45A_DRIVER_SHA"
}
JSON

cat > "$M45A_FIX/fake-companion/CallyardCompanion.app.manifest.json" <<JSON
{
  "bundle_identifier": "dev.callyard.companion",
  "version": "0.1.0",
  "entitlement_bytes": 0,
  "hardened_runtime": true,
  "companion_sources_sha256": "$M45A_SOURCES_SHA",
  "raw_release_bin_sha256": "$M45A_RAW_SHA",
  "signed_installed_bin_sha256": "$M45A_SIGNED_SHA",
  "signing_policy": "adhoc",
  "cdhash": "aabbccddeeff0011223344556677889900aabbcc",
  "release_artifact_features": {
    "callyard-companion": ["default"],
    "gpui-kit": ["assets", "component", "gpui-pre"],
    "gpui": ["default"]
  }
}
JSON

python3 - "$M45A_FIX" "$M45A_BIN_SHA" "$M45A_RAW_SHA" "$M45A_SIGNED_SHA" "$M45A_DRIVER_SHA" "$M45A_SOURCES_SHA" "$M45A_PROBE_SHA" <<'PY'
import hashlib, json, sys
from pathlib import Path

fix_dir = Path(sys.argv[1])
bin_sha, raw_sha, signed_sha, driver_sha, sources_sha, probe_sha = sys.argv[2:8]
ev = fix_dir / "docs" / "evidence" / "M4.5a"
png_stub = b"\x89PNG\r\n\x1a\n" + (b"\x00" * 12000)
png_sha = hashlib.sha256(png_stub).hexdigest()
for shot in (
    "shot-narrow-obsidian.png",
    "shot-wide-vellum.png",
    "shot-compact-amber.png",
    "shot-untrusted-live.png",
):
    (ev / shot).write_bytes(png_stub)

prov = {
    "callyard_bin_sha256": bin_sha,
    "companion_raw_release_sha256": raw_sha,
    "companion_signed_installed_sha256": signed_sha,
    "companion_driver_bin_sha256": driver_sha,
    "companion_sources_sha256": sources_sha,
    "probe_script_sha256": probe_sha,
}
results = [
    {
        "case_id": "m45a-live-release-bundle-isolation-and-signing",
        "version": "callyard=0.1.0-dev",
        "status": "pass",
        "evidence_file": "docs/evidence/M4.5a/live-companion-phase-a.md",
        "observations": {
            "headless_workspace_zero_gui_deps": True,
            "codesign_strict_verified": True,
            "distinct_bundle_identifier_verified": True,
            "lsuielement_accessory_verified": True,
            "zero_url_schemes_verified": True,
            "entitlement_zero_restricted_bytes": True,
            "hardened_runtime_verified": True,
            "manifest_provenance_verified": True,
            "cargo_json_zero_driver_or_test_support": True,
            **prov,
        },
    },
    {
        "case_id": "m45a-live-finder-launch-enrollment-auth-revocation-and-negatives",
        "version": "callyard=0.1.0-dev",
        "status": "pass",
        "evidence_file": "docs/evidence/M4.5a/live-companion-phase-a.md",
        "observations": {
            "initial_unenrolled_verified": True,
            "initial_unenrolled_rejected_by_daemon": True,
            "launchservices_ppid1_notty_clean_env": True,
            "enrollment_oob_required_in_standard": True,
            "enrollment_binding_ceremony_verified": True,
            "enrollment_committed_matching_cdhash": True,
            "group_cli_create_and_list_verified": True,
            "group_move_root_and_delete_verified": True,
            "send_preview_verified": True,
            "live_release_companion_stream_revoked_immediately": True,
            "post_revoke_denial_verified": True,
            "disconnected_streams_on_revoke": 1,
            "copied_tmp_bundle_refused": True,
            "daemon_restart_trust_persisted": True,
            "release_live_accessory_policy_verified": True,
            "release_sliver_panel_configured_verified": True,
            "release_native_should_close_verified": True,
            "release_close_reopen_tray_preserved_verified": True,
            **prov,
        },
    },
    {
        "case_id": "m45a-live-driver-accesskit-and-rendered-screenshots",
        "version": "callyard=0.1.0-dev",
        "status": "pass",
        "evidence_file": "docs/evidence/M4.5a/live-companion-phase-a.md",
        "observations": {
            "driver_narrow_obsidian_screenshot_verified": True,
            "driver_wide_vellum_screenshot_verified": True,
            "driver_compact_amber_screenshot_verified": True,
            "driver_live_untrusted_recovery_verified": True,
            "untrusted_no_false_all_clear_verified": True,
            "composer_in_viewport_verified": True,
            "review_armed_in_screenshot_verified": True,
            "disarm_transition_before_and_after_verified": True,
            "modal_approve_deny_disarm_verified": True,
            "ui_font_picker_verified": True,
            "accesskit_narrow_button_count": 53,
            "accesskit_wide_button_count": 60,
            "accesskit_compact_button_count": 51,
            **prov,
        },
    },
]
(ev / "live-results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
report = {
    "versions": "callyard=0.1.0-dev",
    "provenance": prov,
    "case1_trace": {
        "gui_hits_in_root_workspace": [],
        "signing_id": "dev.callyard.companion",
        "cdhash": "aabbccddeeff0011223344556677889900aabbcc",
        "release_artifact_features": {
            "callyard-companion": ["default"],
            "gpui-kit": ["assets", "component", "gpui-pre"],
            "gpui": ["default"],
        },
    },
    "case2_trace": {
        "launchservices_ppid": 1,
        "launchservices_tty": "??",
        "leaked_agent_vars": [],
        "disconnected_streams_on_revoke": 1,
        "unenrolled_reject_count": 1,
        "post_revoke_reject_count": 1,
        "sidebar_open_count": 2,
        "sidebar_close_count": 1,
        "app_reopen_count": 1,
        "sliver_panel_configured": "class=GPUIPanel nonactivating=true level=3",
        "accessory_policy_observed": "accessory",
        "tray_alive_after_close_and_reopen": True,
        "lifecycle_sequence": [
            "sidebar_opened",
            "sliver_opened",
            "sidebar_closed:native_should_close",
            "app_reopen",
            "sidebar_opened",
        ],
    },
    "case3_trace": {
        "narrow_button_count": 53,
        "wide_button_count": 60,
        "compact_button_count": 51,
        "disarm_transition": {
            "before_disabled": True,
            "mid_200ms_still_disabled": True,
            "after_enabled": True,
        },
        "modal_disarm_transition": {
            "approve_before_disabled": True,
            "deny_before_disabled": True,
            "approve_mid_200ms_still_disabled": True,
            "deny_mid_200ms_still_disabled": True,
            "approve_after_enabled": True,
            "deny_after_enabled": True,
        },
        "ui_font_picker": {
            "discovered_font_count": 280,
            "prefs_130_bounds_verified": True,
            "browser_scrolled": True,
            "browser_filtered_and_picked": True,
            "picked_font_family": "Menlo",
            "restored_label_observed": True,
            "reset_cleared": True,
            "reset_label_observed": True,
        },
        "screenshot_sha256": {
            "shot-narrow-obsidian.png": png_sha,
            "shot-wide-vellum.png": png_sha,
            "shot-compact-amber.png": png_sha,
            "shot-untrusted-live.png": png_sha,
        },
    },
}
(ev / "live-companion-phase-a.md").write_text(
    "# synthetic M4.5a evidence\n\n```json\n" + json.dumps(report, indent=2) + "\n```\n",
    encoding="utf-8",
)
PY

M45A_FAKE_COMP="fake-companion/CallyardCompanion.app/Contents/MacOS/callyard-companion"
run_verifier_fn "$M45A_FIX" "validate_m45a_live_results_json docs/evidence/M4.5a/live-results.json docs/evidence/M4.5a 0 m5 $M45A_FAKE_COMP" >/dev/null \
  || die "complete M4.5a fixture (post-M4.5a historical mode) should have PASSED!"
pass_msg "complete M4.5a fixture PASSED (post-M4.5a historical mode)"

out="$(run_verifier_fn "$M45A_FIX" "validate_m45a_live_results_json docs/evidence/M4.5a/live-results.json docs/evidence/M4.5a 1 m4.5a $M45A_FAKE_COMP" 2>&1)" \
  || die "M4.5a matching 6-way provenance fixture should have PASSED! Output: $out"
echo "$out" | grep -Fq "M4.5a live 6-way provenance verified:" \
  || die "M4.5a matching provenance failed to print verified line! Output: $out"
pass_msg "M4.5a matching 6-way provenance + zero-driver manifest PASSED"

if out="$(CALLYARD_SKIP_BIN_SHA_MATCH=1 run_verifier_fn "$M45A_FIX" "validate_m45a_live_results_json docs/evidence/M4.5a/live-results.json docs/evidence/M4.5a 1 m4.5a $M45A_FAKE_COMP" 2>&1)"; then
  die "M4.5a CALLYARD_SKIP_BIN_SHA_MATCH env bypass UNEXPECTEDLY PASSED!"
fi
pass_msg "M4.5a env bypass rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

assert_m45a_mutation_fails() {
  local name="$1"
  local enforce_flag="$2"
  local mut_py="$3"
  local copy="$TMP_WORK/m45a-mut-$name"
  rm -rf "$copy"
  cp -R "$M45A_FIX" "$copy"
  (cd "$copy" && python3 -c "$mut_py")
  if out="$(run_verifier_fn "$copy" "validate_m45a_live_results_json docs/evidence/M4.5a/live-results.json docs/evidence/M4.5a $enforce_flag m4.5a $M45A_FAKE_COMP" 2>&1)"; then
    die "M4.5a MUTATION '$name' UNEXPECTEDLY PASSED!"
  fi
  local fail_line
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1 || true)"
  [[ -n "$fail_line" ]] || die "M4.5a MUTATION '$name' failed without FAIL: diagnostic (output was: $out)"
  pass_msg "M4.5a mutation rejected [$name]: $fail_line"
}

assert_m45a_mutation_fails "stale-callyard-bin-sha" 1 \
  'open("target/debug/callyard","wb").write(b"rebuilt\n")'
assert_m45a_mutation_fails "mismatched-signed-companion-sha" 1 \
  'open("fake-companion/CallyardCompanion.app/Contents/MacOS/callyard-companion","wb").write(b"tampered\n")'
assert_m45a_mutation_fails "stale-raw-release-companion-sha" 1 \
  'open("apps/callyard-companion/target/release/callyard-companion","wb").write(b"rebuilt-raw\n")'
assert_m45a_mutation_fails "stale-driver-bin-sha" 1 \
  'open("apps/callyard-companion/target/debug/callyard-companion","wb").write(b"rebuilt-driver\n")'
assert_m45a_mutation_fails "stale-companion-sources-sha" 1 \
  'open("apps/callyard-companion/src/main.rs","wb").write(b"fn main() { /* edited after bundle */ }\n")'
assert_m45a_mutation_fails "stale-protocol-source-sha" 1 \
  'open("crates/callyard-protocol/src/lib.rs","wb").write(b"pub const PROTO: u8 = 2;\n")'
assert_m45a_mutation_fails "mismatched-screenshot-sha" 0 \
  'open("docs/evidence/M4.5a/shot-narrow-obsidian.png","wb").write(b"\x89PNG\r\n\x1a\n" + b"\x01"*12000)'
assert_m45a_mutation_fails "zero-post-revoke-rejects" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"post_revoke_reject_count\": 1", "\"post_revoke_reject_count\": 0"))'
assert_m45a_mutation_fails "missing-companion-manifest" 1 \
  'import os; os.remove("fake-companion/CallyardCompanion.app.manifest.json")'
assert_m45a_mutation_fails "forbidden-driver-feature-in-manifest" 1 \
  'import json; p="fake-companion/CallyardCompanion.app.manifest.json"; d=json.load(open(p)); d["release_artifact_features"]["gpui-kit"].append("driver"); json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "forbidden-test-support-feature-in-manifest" 1 \
  'import json; p="fake-companion/CallyardCompanion.app.manifest.json"; d=json.load(open(p)); d["release_artifact_features"]["callyard-companion"].append("test-support"); json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "missing-gpui-kit-in-manifest" 1 \
  'import json; p="fake-companion/CallyardCompanion.app.manifest.json"; d=json.load(open(p)); d["release_artifact_features"].pop("gpui-kit"); json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "nonzero-entitlement-bytes" 1 \
  'import json; p="fake-companion/CallyardCompanion.app.manifest.json"; d=json.load(open(p)); d["entitlement_bytes"]=64; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "hardened-runtime-false" 1 \
  'import json; p="fake-companion/CallyardCompanion.app.manifest.json"; d=json.load(open(p)); d["hardened_runtime"]=False; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "mixed-build-case2-sha" 0 \
  'import json; p="docs/evidence/M4.5a/live-results.json"; d=json.load(open(p)); d[1]["observations"]["callyard_bin_sha256"]="f"*64; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "zero-disconnected-streams" 0 \
  'import json; p="docs/evidence/M4.5a/live-results.json"; d=json.load(open(p)); d[1]["observations"]["disconnected_streams_on_revoke"]=0; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "bool-spoof-disconnected-streams" 0 \
  'import json; p="docs/evidence/M4.5a/live-results.json"; d=json.load(open(p)); d[1]["observations"]["disconnected_streams_on_revoke"]=True; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "enrollment-ceremony-false" 0 \
  'import json; p="docs/evidence/M4.5a/live-results.json"; d=json.load(open(p)); d[1]["observations"]["enrollment_binding_ceremony_verified"]=False; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "post-revoke-denial-false" 0 \
  'import json; p="docs/evidence/M4.5a/live-results.json"; d=json.load(open(p)); d[1]["observations"]["post_revoke_denial_verified"]=False; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "composer-offscreen-false" 0 \
  'import json; p="docs/evidence/M4.5a/live-results.json"; d=json.load(open(p)); d[2]["observations"]["composer_in_viewport_verified"]=False; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "gui-dep-leaked-in-root-trace" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"gui_hits_in_root_workspace\": []", "\"gui_hits_in_root_workspace\": [\"gpui-kit\"]"))'
assert_m45a_mutation_fails "non-ppid1-launchservices-trace" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"launchservices_ppid\": 1", "\"launchservices_ppid\": 42"))'
assert_m45a_mutation_fails "invalid-png-header-screenshot" 0 \
  'open("docs/evidence/M4.5a/shot-narrow-obsidian.png","wb").write(b"NOT_A_PNG"*2000)'
assert_m45a_mutation_fails "missing-driver-case" 0 \
  'import json; p="docs/evidence/M4.5a/live-results.json"; d=json.load(open(p))[:-1]; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "stale-driver-manifest-sources" 1 \
  'import json; p="apps/callyard-companion/target/debug/callyard-companion.driver-manifest.json"; d=json.load(open(p)); d["companion_sources_sha256"]="0"*64; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "release-accessory-policy-false" 0 \
  'import json; p="docs/evidence/M4.5a/live-results.json"; d=json.load(open(p)); d[1]["observations"]["release_live_accessory_policy_verified"]=False; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "sliver-panel-unconfigured" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("class=GPUIPanel nonactivating=true level=3", "unconfigured"))'
assert_m45a_mutation_fails "close-reopen-missing" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"sidebar_close_count\": 1", "\"sidebar_close_count\": 0"))'
assert_m45a_mutation_fails "disarm-transition-before-false" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"before_disabled\": true", "\"before_disabled\": false"))'
assert_m45a_mutation_fails "disarm-mid-200ms-false" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"mid_200ms_still_disabled\": true", "\"mid_200ms_still_disabled\": false"))'
assert_m45a_mutation_fails "driver-manifest-wrong-builder" 1 \
  'import json; p="apps/callyard-companion/target/debug/callyard-companion.driver-manifest.json"; d=json.load(open(p)); d["built_by"]="live-probe"; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "lifecycle-programmatic-close-only" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("sidebar_closed:native_should_close", "sidebar_closed:programmatic_toggle"))'
assert_m45a_mutation_fails "lifecycle-out-of-order" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"sidebar_closed:native_should_close\",\n      \"app_reopen\"", "\"app_reopen\",\n      \"sidebar_closed:native_should_close\""))'
assert_m45a_mutation_fails "modal-disarm-approve-not-disabled" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"approve_before_disabled\": true", "\"approve_before_disabled\": false"))'
assert_m45a_mutation_fails "modal-disarm-mid-200ms-false" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"approve_mid_200ms_still_disabled\": true", "\"approve_mid_200ms_still_disabled\": false"))'
assert_m45a_mutation_fails "modal-disarm-deny-not-enabled" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"deny_after_enabled\": true", "\"deny_after_enabled\": false"))'
assert_m45a_mutation_fails "ui-font-picker-false" 0 \
  'import json; p="docs/evidence/M4.5a/live-results.json"; d=json.load(open(p)); d[2]["observations"]["ui_font_picker_verified"]=False; json.dump(d,open(p,"w"))'
assert_m45a_mutation_fails "ui-font-restored-label-false" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"restored_label_observed\": true", "\"restored_label_observed\": false"))'
assert_m45a_mutation_fails "ui-font-browser-scroll-false" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"browser_scrolled\": true", "\"browser_scrolled\": false"))'
assert_m45a_mutation_fails "ui-font-wrong-picked-family" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5a/live-companion-phase-a.md"); p.write_text(p.read_text().replace("\"picked_font_family\": \"Menlo\"", "\"picked_font_family\": \"OtherFont\""))'

M45A_LEAK="$TMP_WORK/m45a-redaction-leak"
rm -rf "$M45A_LEAK"
cp -R "$M45A_FIX" "$M45A_LEAK"
printf '\nleaked path: /Users/alice/private/companion.json\n' >> "$M45A_LEAK/docs/evidence/M4.5a/live-companion-phase-a.md"
if out="$(run_verifier_fn "$M45A_LEAK" "check_evidence_redacted" 2>&1)"; then
  die "M4.5a unredacted personal path leak UNEXPECTEDLY PASSED!"
fi
pass_msg "M4.5a redaction leak rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

echo "==> [10/10] M4.5b typed live-results.json, AX docking hosts, sliver, split-divider & provenance adversarial mutations"
M45B_FIX="$TMP_WORK/m45b-fix"
mkdir -p "$M45B_FIX/docs/evidence/M4.5b" "$M45B_FIX/scripts" "$M45B_FIX/probes/m45b" \
         "$M45B_FIX/target/debug" \
         "$M45B_FIX/crates/callyard-protocol/src" \
         "$M45B_FIX/apps/callyard-companion/target/release" \
         "$M45B_FIX/apps/callyard-companion/target/debug" \
         "$M45B_FIX/apps/callyard-companion/src" \
         "$M45B_FIX/apps/callyard-companion/Resources" \
         "$M45B_FIX/apps/callyard-companion/scripts" \
         "$M45B_FIX/fake-companion/CallyardCompanion.app/Contents/MacOS"
cp "$ROOT_DIR/scripts/verify-milestone.sh" "$M45B_FIX/scripts/verify-milestone.sh"
printf 'synthetic-callyard-m45b-bin\n' > "$M45B_FIX/target/debug/callyard"
printf 'synthetic-raw-companion-m45b-bin\n' > "$M45B_FIX/apps/callyard-companion/target/release/callyard-companion"
printf 'synthetic-debug-driver-m45b-bin\n' > "$M45B_FIX/apps/callyard-companion/target/debug/callyard-companion"
printf 'synthetic-signed-companion-m45b-bin\n' > "$M45B_FIX/fake-companion/CallyardCompanion.app/Contents/MacOS/callyard-companion"
printf '#!/usr/bin/env python3\n# synthetic m45b probe\n' > "$M45B_FIX/probes/m45b/live-docking-phase-b.py"
printf '[package]\nname = "callyard-protocol"\n' > "$M45B_FIX/crates/callyard-protocol/Cargo.toml"
printf 'pub const PROTO: u8 = 2;\n' > "$M45B_FIX/crates/callyard-protocol/src/lib.rs"
printf '[package]\nname = "callyard-companion"\n' > "$M45B_FIX/apps/callyard-companion/Cargo.toml"
printf '# lock\n' > "$M45B_FIX/apps/callyard-companion/Cargo.lock"
printf '0.1.0\n' > "$M45B_FIX/apps/callyard-companion/VERSION"
printf 'fn main() {}\n' > "$M45B_FIX/apps/callyard-companion/src/main.rs"
printf '<plist/>\n' > "$M45B_FIX/apps/callyard-companion/Resources/Info.plist.template"
printf '#!/usr/bin/env bash\n' > "$M45B_FIX/apps/callyard-companion/scripts/bundle-app.sh"
printf '#!/usr/bin/env bash\n' > "$M45B_FIX/apps/callyard-companion/scripts/build-driver.sh"

M45B_BIN_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M45B_FIX/target/debug/callyard")"
M45B_RAW_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M45B_FIX/apps/callyard-companion/target/release/callyard-companion")"
M45B_DRIVER_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M45B_FIX/apps/callyard-companion/target/debug/callyard-companion")"
M45B_SIGNED_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M45B_FIX/fake-companion/CallyardCompanion.app/Contents/MacOS/callyard-companion")"
M45B_PROBE_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$M45B_FIX/probes/m45b/live-docking-phase-b.py")"
M45B_SOURCES_SHA="$(python3 - "$M45B_FIX/apps/callyard-companion" <<'PY'
import hashlib, sys
from pathlib import Path
comp_dir = Path(sys.argv[1]).resolve()
repo_root = comp_dir.parent.parent
h = hashlib.sha256()
entries = []
for rel in ("Cargo.toml", "Cargo.lock", "VERSION", "scripts/bundle-app.sh", "scripts/build-driver.sh"):
    p = comp_dir / rel
    if p.is_file():
        entries.append((f"companion/{rel}", p))
for sub in ("src", "Resources"):
    d = comp_dir / sub
    if d.is_dir():
        for p in sorted(d.rglob("*")):
            if p.is_file() and not p.name.startswith("."):
                entries.append((f"companion/{p.relative_to(comp_dir).as_posix()}", p))
proto_dir = repo_root / "crates" / "callyard-protocol"
if (proto_dir / "Cargo.toml").is_file():
    entries.append(("callyard-protocol/Cargo.toml", proto_dir / "Cargo.toml"))
if (proto_dir / "src").is_dir():
    for p in sorted((proto_dir / "src").rglob("*")):
        if p.is_file() and not p.name.startswith("."):
            entries.append((f"callyard-protocol/{p.relative_to(proto_dir).as_posix()}", p))
entries = sorted(set(entries), key=lambda kv: kv[0])
for rel, p in entries:
    h.update(rel.encode("utf-8"))
    h.update(b"\x00")
    h.update(p.read_bytes())
    h.update(b"\x00")
print(h.hexdigest())
PY
)"

cat > "$M45B_FIX/apps/callyard-companion/target/debug/callyard-companion.driver-manifest.json" <<JSON
{
  "built_by": "build-driver.sh",
  "companion_sources_sha256": "$M45B_SOURCES_SHA",
  "driver_bin_sha256": "$M45B_DRIVER_SHA"
}
JSON

cat > "$M45B_FIX/fake-companion/CallyardCompanion.app.manifest.json" <<JSON
{
  "bundle_identifier": "dev.callyard.companion",
  "version": "0.1.0",
  "entitlement_bytes": 0,
  "hardened_runtime": true,
  "companion_sources_sha256": "$M45B_SOURCES_SHA",
  "raw_release_bin_sha256": "$M45B_RAW_SHA",
  "signed_installed_bin_sha256": "$M45B_SIGNED_SHA",
  "signing_policy": "adhoc",
  "cdhash": "11223344556677889900aabbccddeeff11223344",
  "release_artifact_features": {
    "callyard-companion": ["default"],
    "gpui-kit": ["assets", "component", "gpui-pre"],
    "gpui": ["default"]
  }
}
JSON

python3 - "$M45B_FIX" "$M45B_BIN_SHA" "$M45B_RAW_SHA" "$M45B_SIGNED_SHA" "$M45B_DRIVER_SHA" "$M45B_SOURCES_SHA" "$M45B_PROBE_SHA" <<'PY'
import hashlib, json, sys
from pathlib import Path

fix_dir = Path(sys.argv[1])
bin_sha, raw_sha, signed_sha, driver_sha, sources_sha, probe_sha = sys.argv[2:8]
ev = fix_dir / "docs" / "evidence" / "M4.5b"
png_stub = b"\x89PNG\r\n\x1a\n" + (b"\x00" * 8000)
png_sha = hashlib.sha256(png_stub).hexdigest()
for shot in (
    "shot-m45b-dock-modal-stale-grant.png",
    "shot-m45b-docked-rail-divider.png",
):
    (ev / shot).write_bytes(png_stub)

prov = {
    "callyard_bin_sha256": bin_sha,
    "companion_raw_release_sha256": raw_sha,
    "companion_signed_installed_sha256": signed_sha,
    "companion_driver_bin_sha256": driver_sha,
    "companion_sources_sha256": sources_sha,
    "probe_script_sha256": probe_sha,
}
results = [
    {
        "case_id": "m45b-live-release-bundle-ax-fallback-hotkey-and-enumeration",
        "version": "callyard=0.1.0-dev",
        "status": "pass",
        "evidence_file": "docs/evidence/M4.5b/live-docking-phase-b.md",
        "observations": {
            **prov,
            "zero_gui_leak": True,
            "zero_entitlements": True,
            "zero_driver_in_release": True,
            "driver_manifest_matches": True,
            "bundle_id": "dev.callyard.companion",
            "lsui_element": True,
            "cdhash": "11223344556677889900aabbccddeeff11223344",
            "launchservices_ppid": 1,
            "release_trust_observed": "trusted",
            "release_live_ax_write_verified": True,
            "displays_detected": 1,
            "attachable_windows_detected": 4,
            "hotkey_registered_count": 1,
            "hotkey_label": "⌃⌥Space",
            "sliver_nonactivating_accessory_verified": True,
            "sidebar_accessory_verified": True,
            "accessibility_denied_fallback_verified": True,
        },
    },
    {
        "case_id": "m45b-live-driver-dock-modal-split-divider-and-sliver-ui",
        "version": "callyard=0.1.0-dev",
        "status": "pass",
        "evidence_file": "docs/evidence/M4.5b/live-docking-phase-b.md",
        "observations": {
            **prov,
            "stale_grant_modal_verified": True,
            "recovery_banner_verified": True,
            "docked_rail_controls_verified": True,
            "screenshots_count": 2,
        },
    },
    {
        "case_id": "m45b-live-macos-ax-hosts-docking-resize-layout-and-deep-focus",
        "version": "callyard=0.1.0-dev",
        "status": "pass",
        "evidence_file": "docs/evidence/M4.5b/live-docking-phase-b.md",
        "observations": {
            **prov,
            "ax_trusted": True,
            "hosts_verified": ["cmux2", "rex", "terminal"],
            "all_three_hosts_verified": True,
            "config_private_mode_0600_verified": True,
            "split_divider_initial_width": 460.0,
            "split_divider_persisted_width": 340.0,
            "sliver_nonactivating_focus_preserved": True,
            "sliver_click_reexpand_verified": True,
            "host_restore_width_delta_px": 4.0,
            "vorssaint_layout_applied": True,
            "operator_preexisting_terminal_windows_untouched": True,
            "crash_recovery_auto_restored": True,
            "crash_recovery_manual_preserved": True,
            "deep_focus_hint_verified": True,
            "deep_focus_stale_refused_null_hint": True,
            "deep_focus_os_window_raise_verified": True,
        },
    },
]
(ev / "live-results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
report = {
    "milestone": "M4.5b",
    "versions": "callyard=0.1.0-dev",
    "operator_home_config_untouched": True,
    "provenance": prov,
    "case1_trace": {
        "gui_hits_in_root_workspace": [],
        "signing_id": "dev.callyard.companion",
        "cdhash": "11223344556677889900aabbccddeeff11223344",
        "release_artifact_features": {
            "callyard-companion": ["default"],
            "gpui-kit": ["assets", "component", "gpui-pre"],
            "gpui": ["default"],
        },
        "launchservices_ppid": 1,
        "release_dock_init": {
            "trust": "trusted",
            "displays": 1,
            "attachable_windows": 4,
            "hotkey_registered": 1,
            "hotkey_label": "⌃⌥Space",
        },
        "release_live_ax_restore": {
            "crash_recovery_source": "seeded_managed_dock_record",
            "target_original_frame": {"x": 100.0, "y": 90.0, "width": 980.0, "height": 560.0},
            "before_frame": {"x": 460.0, "y": 90.0, "width": 620.0, "height": 560.0},
            "after_frame": {"x": 100.0, "y": 90.0, "width": 980.0, "height": 560.0},
            "managed_dock_cleared": True,
        },
        "sliver_nonactivating_panel_verified": True,
        "sidebar_accessory_verified": True,
        "accessibility_denied_fallback_verified": True,
        "denied_fallback_mode": "simulated_force_floating_dock",
    },
    "case2_trace": {
        "simulated_dock_states": ["stale_grant", "docked_left"],
        "screenshot_sha256": {
            "shot-m45b-dock-modal-stale-grant.png": png_sha,
            "shot-m45b-docked-rail-divider.png": png_sha,
        }
    },
    "case3_trace": {
        "hosts_verified": {
            "terminal": {
                "disposable_window_id": 101,
                "before_attach_frame": {"x": 40.0, "y": 80.0, "width": 1080.0, "height": 620.0},
                "while_docked_frame": {"x": 500.0, "y": 80.0, "width": 620.0, "height": 620.0},
                "after_detach_frame": {"x": 40.0, "y": 80.0, "width": 1080.0, "height": 620.0},
                "shrink_px": 460.0,
                "restore_delta_px": 0.0,
                "managed_dock_present_while_docked": True,
                "managed_dock_cleared_after_detach": True,
                "attached_and_detached_ok": True,
            },
            "cmux2": {
                "disposable_window_id": 102,
                "before_attach_frame": {"x": 80.0, "y": 90.0, "width": 1040.0, "height": 620.0},
                "while_docked_frame": {"x": 420.0, "y": 90.0, "width": 700.0, "height": 620.0},
                "after_detach_frame": {"x": 80.0, "y": 90.0, "width": 1040.0, "height": 620.0},
                "shrink_px": 340.0,
                "restore_delta_px": 0.0,
                "managed_dock_present_while_docked": True,
                "managed_dock_cleared_after_detach": True,
                "attached_and_detached_ok": True,
            },
            "rex": {
                "disposable_window_id": 103,
                "before_attach_frame": {"x": 120.0, "y": 100.0, "width": 1000.0, "height": 600.0},
                "while_docked_frame": {"x": 460.0, "y": 100.0, "width": 660.0, "height": 600.0},
                "after_detach_frame": {"x": 120.0, "y": 100.0, "width": 1000.0, "height": 600.0},
                "shrink_px": 340.0,
                "restore_delta_px": 0.0,
                "managed_dock_present_while_docked": True,
                "managed_dock_cleared_after_detach": True,
                "attached_and_detached_ok": True,
            },
        },
        "term_display_id": 1,
        "split_divider_initial_width": 460.0,
        "split_divider_persisted_width": 340.0,
        "split_divider_before_drag_host_frame": {"x": 500.0, "y": 80.0, "width": 620.0, "height": 620.0},
        "split_divider_after_drag_host_frame": {"x": 380.0, "y": 80.0, "width": 740.0, "height": 620.0},
        "sliver_panel_nonactivating_verified": True,
        "sliver_frontmost_pid_after": 2001,
        "sliver_expected_frontmost_pid": 2001,
        "sliver_companion_driver_pid": 9999,
        "sliver_before_collapse_host_frame": {"x": 40.0, "y": 80.0, "width": 1080.0, "height": 620.0},
        "sliver_while_docked_host_frame": {"x": 380.0, "y": 80.0, "width": 740.0, "height": 620.0},
        "sliver_after_collapse_host_frame": {"x": 40.0, "y": 80.0, "width": 1076.0, "height": 620.0},
        "sliver_reexpanded_host_frame": {"x": 380.0, "y": 80.0, "width": 740.0, "height": 620.0},
        "sliver_window_closed_after_click": True,
        "sliver_click_reexpand_verified": True,
        "host_restore_width_delta_px": 4.0,
        "vorssaint_layout_title_hint": "CALLYARD-M45B-DISP-1234",
        "vorssaint_layout_before": {"x": 460.0, "y": 250.0, "width": 580.0, "height": 380.0},
        "vorssaint_layout_after": {"x": 120.0, "y": 126.0, "width": 846.0, "height": 548.0},
        "operator_preexisting_terminal_windows_untouched": True,
        "operator_preexisting_terminal_frames_before": [
            {"slot": 0, "frame": {"x": 20.0, "y": 40.0, "width": 800.0, "height": 500.0}}
        ],
        "operator_preexisting_terminal_frames_after": [
            {"slot": 0, "frame": {"x": 20.0, "y": 40.0, "width": 800.0, "height": 500.0}}
        ],
        "crash_recovery_frames": {
            "crash_recovery_source": "seeded_managed_dock_record",
            "saved_frame": {"x": 70.0, "y": 90.0, "width": 920.0, "height": 580.0},
            "shrunk_frame": {"x": 380.0, "y": 80.0, "width": 720.0, "height": 560.0},
            "auto_recovered_frame": {"x": 70.0, "y": 90.0, "width": 920.0, "height": 580.0},
            "manual_frame": {"x": 260.0, "y": 140.0, "width": 660.0, "height": 480.0},
            "after_manual_guard_frame": {"x": 260.0, "y": 140.0, "width": 660.0, "height": 480.0},
        },
        "crash_recovery_auto_restored": True,
        "crash_recovery_manual_preserved": True,
        "deep_focus_hint": {
            "outcome": "unsupported_with_hint",
            "focus_result_source": "live_daemon_replayed_via_driver_hook",
            "bundle_id": "com.apple.Terminal",
            "root_pid_matched": True,
            "resolved_gui_pid_matched_terminal": True,
            "companion_raise_event_verified": True,
            "companion_raise_os_outcome": "activated_app_only",
            "frontmost_before_raise_pid": 3001,
            "expected_focus_away_pid": 3001,
            "frontmost_after_raise_pid": 2001,
            "expected_raise_pid": 2001,
            "os_window_raise_frontmost_matched": True,
            "attachment_gen": 1,
            "stale_outcome": "stale_member_identity",
            "stale_os_window_hint_key_present": True,
            "stale_os_window_hint": None,
        },
    },
}
(ev / "live-docking-phase-b.md").write_text(
    "# synthetic M4.5b evidence\n\n```json\n" + json.dumps(report, indent=2) + "\n```\n",
    encoding="utf-8",
)
PY

M45B_FAKE_COMP="fake-companion/CallyardCompanion.app/Contents/MacOS/callyard-companion"
run_verifier_fn "$M45B_FIX" "validate_m45b_live_results_json docs/evidence/M4.5b/live-results.json docs/evidence/M4.5b 0 m5 $M45B_FAKE_COMP" >/dev/null \
  || die "complete M4.5b fixture (post-M4.5b historical mode) should have PASSED!"
pass_msg "complete M4.5b fixture PASSED (post-M4.5b historical mode)"

out="$(run_verifier_fn "$M45B_FIX" "validate_m45b_live_results_json docs/evidence/M4.5b/live-results.json docs/evidence/M4.5b 1 m4.5b $M45B_FAKE_COMP" 2>&1)" \
  || die "M4.5b matching 6-way provenance fixture should have PASSED! Output: $out"
echo "$out" | grep -Fq "M4.5b live 6-way provenance verified:" \
  || die "M4.5b matching provenance failed to print verified line! Output: $out"
pass_msg "M4.5b matching 6-way provenance + zero-driver manifest PASSED"

if out="$(CALLYARD_SKIP_BIN_SHA_MATCH=1 run_verifier_fn "$M45B_FIX" "validate_m45b_live_results_json docs/evidence/M4.5b/live-results.json docs/evidence/M4.5b 1 m4.5b $M45B_FAKE_COMP" 2>&1)"; then
  die "M4.5b CALLYARD_SKIP_BIN_SHA_MATCH env bypass UNEXPECTEDLY PASSED!"
fi
pass_msg "M4.5b env bypass rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

assert_m45b_mutation_fails() {
  local name="$1"
  local enforce_flag="$2"
  local mut_py="$3"
  local copy="$TMP_WORK/m45b-mut-$name"
  rm -rf "$copy"
  cp -R "$M45B_FIX" "$copy"
  (cd "$copy" && python3 -c "$mut_py")
  if out="$(run_verifier_fn "$copy" "validate_m45b_live_results_json docs/evidence/M4.5b/live-results.json docs/evidence/M4.5b $enforce_flag m4.5b $M45B_FAKE_COMP" 2>&1)"; then
    die "M4.5b MUTATION '$name' UNEXPECTEDLY PASSED!"
  fi
  local fail_line
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1 || true)"
  [[ -n "$fail_line" ]] || die "M4.5b MUTATION '$name' failed without FAIL: diagnostic (output was: $out)"
  pass_msg "M4.5b mutation rejected [$name]: $fail_line"
}

assert_m45b_mutation_fails "stale-callyard-bin-sha" 1 \
  'open("target/debug/callyard","wb").write(b"rebuilt\n")'
assert_m45b_mutation_fails "stale-signed-companion-sha" 1 \
  'open("fake-companion/CallyardCompanion.app/Contents/MacOS/callyard-companion","wb").write(b"tampered\n")'
assert_m45b_mutation_fails "stale-raw-release-sha" 1 \
  'open("apps/callyard-companion/target/release/callyard-companion","wb").write(b"rebuilt\n")'
assert_m45b_mutation_fails "stale-driver-bin-sha" 1 \
  'open("apps/callyard-companion/target/debug/callyard-companion","wb").write(b"rebuilt\n")'
assert_m45b_mutation_fails "stale-companion-sources-sha" 1 \
  'open("apps/callyard-companion/src/main.rs","wb").write(b"fn main() { /* mutated */ }\n")'
assert_m45b_mutation_fails "stale-protocol-source-sha" 1 \
  'open("crates/callyard-protocol/src/lib.rs","wb").write(b"pub const PROTO: u8 = 9;\n")'
assert_m45b_mutation_fails "stale-probe-script-sha" 1 \
  'open("probes/m45b/live-docking-phase-b.py","a").write("# mutated\n")'
assert_m45b_mutation_fails "forbidden-driver-feature-in-manifest" 1 \
  'import json; p="fake-companion/CallyardCompanion.app.manifest.json"; d=json.load(open(p)); d["release_artifact_features"]["gpui-kit"].append("driver"); json.dump(d,open(p,"w"))'
assert_m45b_mutation_fails "nonzero-entitlement-bytes" 1 \
  'import json; p="fake-companion/CallyardCompanion.app.manifest.json"; d=json.load(open(p)); d["entitlement_bytes"]=32; json.dump(d,open(p,"w"))'
assert_m45b_mutation_fails "missing-rex-host" 0 \
  'import json; p="docs/evidence/M4.5b/live-results.json"; d=json.load(open(p)); d[2]["observations"]["hosts_verified"]=["cmux2","terminal"]; json.dump(d,open(p,"w"))'
assert_m45b_mutation_fails "split-divider-not-shifted" 0 \
  'import json; p="docs/evidence/M4.5b/live-results.json"; d=json.load(open(p)); d[2]["observations"]["split_divider_persisted_width"]=440.0; json.dump(d,open(p,"w"))'
assert_m45b_mutation_fails "split-divider-bool-spoof" 0 \
  'import json; p="docs/evidence/M4.5b/live-results.json"; d=json.load(open(p)); d[2]["observations"]["split_divider_persisted_width"]=True; json.dump(d,open(p,"w"))'
assert_m45b_mutation_fails "host-did-not-actually-shrink" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"while_docked_frame\": {\n          \"x\": 460.0,\n          \"y\": 100.0,\n          \"width\": 660.0", "\"while_docked_frame\": {\n          \"x\": 120.0,\n          \"y\": 100.0,\n          \"width\": 995.0"))'
assert_m45b_mutation_fails "split-divider-host-unmoved" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"split_divider_after_drag_host_frame\": {\n      \"x\": 380.0,\n      \"y\": 80.0,\n      \"width\": 740.0", "\"split_divider_after_drag_host_frame\": {\n      \"x\": 500.0,\n      \"y\": 80.0,\n      \"width\": 622.0"))'
assert_m45b_mutation_fails "sliver-stole-frontmost-focus" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"sliver_frontmost_pid_after\": 2001", "\"sliver_frontmost_pid_after\": 9999"))'
assert_m45b_mutation_fails "sliver-frontmost-wrong-unrelated-pid" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"sliver_frontmost_pid_after\": 2001", "\"sliver_frontmost_pid_after\": 3333"))'
assert_m45b_mutation_fails "release-trust-not-trusted" 0 \
  'import json; p="docs/evidence/M4.5b/live-results.json"; d=json.load(open(p)); d[0]["observations"]["release_trust_observed"]="denied"; json.dump(d,open(p,"w"))'
assert_m45b_mutation_fails "release-live-ax-restore-unmoved" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"after_frame\": {\n        \"x\": 100.0,\n        \"y\": 90.0,\n        \"width\": 980.0", "\"after_frame\": {\n        \"x\": 460.0,\n        \"y\": 90.0,\n        \"width\": 622.0"))'
assert_m45b_mutation_fails "operator-preexisting-terminal-frame-shifted" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"operator_preexisting_terminal_frames_after\": [\n      {\n        \"slot\": 0,\n        \"frame\": {\n          \"x\": 20.0", "\"operator_preexisting_terminal_frames_after\": [\n      {\n        \"slot\": 0,\n        \"frame\": {\n          \"x\": 45.0"))'
assert_m45b_mutation_fails "vorssaint-layout-unmoved" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"vorssaint_layout_after\": {\n      \"x\": 120.0,\n      \"y\": 126.0,\n      \"width\": 846.0", "\"vorssaint_layout_after\": {\n      \"x\": 465.0,\n      \"y\": 250.0,\n      \"width\": 585.0"))'
assert_m45b_mutation_fails "operator-terminal-touched-false" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"operator_preexisting_terminal_windows_untouched\": true", "\"operator_preexisting_terminal_windows_untouched\": false"))'
assert_m45b_mutation_fails "crash-manual-guard-moved-window" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"after_manual_guard_frame\": {\n        \"x\": 260.0", "\"after_manual_guard_frame\": {\n        \"x\": 70.0"))'
assert_m45b_mutation_fails "deep-focus-os-raise-false" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"os_window_raise_frontmost_matched\": true", "\"os_window_raise_frontmost_matched\": false"))'
assert_m45b_mutation_fails "sliver-focus-false" 0 \
  'import json; p="docs/evidence/M4.5b/live-results.json"; d=json.load(open(p)); d[2]["observations"]["sliver_nonactivating_focus_preserved"]=False; json.dump(d,open(p,"w"))'
assert_m45b_mutation_fails "vorssaint-layout-false" 0 \
  'import json; p="docs/evidence/M4.5b/live-results.json"; d=json.load(open(p)); d[2]["observations"]["vorssaint_layout_applied"]=False; json.dump(d,open(p,"w"))'
assert_m45b_mutation_fails "crash-manual-guard-false" 0 \
  'import json; p="docs/evidence/M4.5b/live-results.json"; d=json.load(open(p)); d[2]["observations"]["crash_recovery_manual_preserved"]=False; json.dump(d,open(p,"w"))'
assert_m45b_mutation_fails "deep-focus-stale-refused-false" 0 \
  'import json; p="docs/evidence/M4.5b/live-results.json"; d=json.load(open(p)); d[2]["observations"]["deep_focus_stale_refused_null_hint"]=False; json.dump(d,open(p,"w"))'
assert_m45b_mutation_fails "deep-focus-stale-leaked-hint-in-trace" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"stale_os_window_hint\": null", "\"stale_os_window_hint\": {\"root_pid\": 123}"))'
assert_m45b_mutation_fails "home-config-touched-false" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"operator_home_config_untouched\": true", "\"operator_home_config_untouched\": false"))'
assert_m45b_mutation_fails "wrong-hotkey-stickies" 0 \
  'import json; p="docs/evidence/M4.5b/live-results.json"; d=json.load(open(p)); d[0]["observations"]["hotkey_label"]="⌘⇧Y"; json.dump(d,open(p,"w"))'
assert_m45b_mutation_fails "mismatched-screenshot-sha" 0 \
  'open("docs/evidence/M4.5b/shot-m45b-dock-modal-stale-grant.png","wb").write(b"\x89PNG\r\n\x1a\n" + b"\x02"*8000)'
assert_m45b_mutation_fails "invalid-png-header" 0 \
  'open("docs/evidence/M4.5b/shot-m45b-docked-rail-divider.png","wb").write(b"NOTPNG"*2000)'
assert_m45b_mutation_fails "missing-case-3" 0 \
  'import json; p="docs/evidence/M4.5b/live-results.json"; d=json.load(open(p))[:-1]; json.dump(d,open(p,"w"))'
assert_m45b_mutation_fails "reversed-divider-movement" 0 \
  'import json, pathlib; p="docs/evidence/M4.5b/live-results.json"; d=json.load(open(p)); d[2]["observations"]["split_divider_persisted_width"]=540.0; json.dump(d,open(p,"w")); m=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); m.write_text(m.read_text().replace("\"split_divider_persisted_width\": 340.0", "\"split_divider_persisted_width\": 540.0"))'
assert_m45b_mutation_fails "displaced-rex-restore-x" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"after_detach_frame\": {\n          \"x\": 120.0", "\"after_detach_frame\": {\n          \"x\": 260.0"))'
assert_m45b_mutation_fails "crash-manual-guard-moved-y" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"after_manual_guard_frame\": {\n        \"x\": 260.0,\n        \"y\": 140.0", "\"after_manual_guard_frame\": {\n        \"x\": 260.0,\n        \"y\": 220.0"))'
assert_m45b_mutation_fails "duplicate-host-window-id" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"disposable_window_id\": 103", "\"disposable_window_id\": 101"))'
assert_m45b_mutation_fails "nonfinite-recovery-width" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"auto_recovered_frame\": {\n        \"x\": 70.0,\n        \"y\": 90.0,\n        \"width\": 920.0", "\"auto_recovered_frame\": {\n        \"x\": 70.0,\n        \"y\": 90.0,\n        \"width\": NaN"))'
assert_m45b_mutation_fails "sliver-never-shrank-before-collapse" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"sliver_while_docked_host_frame\": {\n      \"x\": 380.0,\n      \"y\": 80.0,\n      \"width\": 740.0", "\"sliver_while_docked_host_frame\": {\n      \"x\": 40.0,\n      \"y\": 80.0,\n      \"width\": 1076.0"))'
assert_m45b_mutation_fails "sliver-click-orphaned" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"sliver_window_closed_after_click\": true", "\"sliver_window_closed_after_click\": false"))'
assert_m45b_mutation_fails "missing-stale-null-key" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"stale_os_window_hint_key_present\": true", "\"stale_os_window_hint_key_present\": false"))'
assert_m45b_mutation_fails "missing-companion-raise-event" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"companion_raise_event_verified\": true", "\"companion_raise_event_verified\": false"))'
assert_m45b_mutation_fails "missing-denied-fallback-mode-label" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"denied_fallback_mode\": \"simulated_force_floating_dock\"", "\"denied_fallback_mode\": \"\""))'
assert_m45b_mutation_fails "missing-simulated-dock-states-label" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"simulated_dock_states\": [\n      \"stale_grant\",\n      \"docked_left\"\n    ]", "\"simulated_dock_states\": []"))'
assert_m45b_mutation_fails "missing-case1-crash-recovery-source-label" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"crash_recovery_source\": \"seeded_managed_dock_record\"", "\"crash_recovery_source\": \"unknown\"", 1))'
assert_m45b_mutation_fails "missing-case3-crash-recovery-source-label" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); t=p.read_text(); i=t.rfind("\"crash_recovery_source\": \"seeded_managed_dock_record\""); assert i!=-1; p.write_text(t[:i] + "\"crash_recovery_source\": \"unknown\"" + t[i+len("\"crash_recovery_source\": \"seeded_managed_dock_record\""):])'
assert_m45b_mutation_fails "missing-focus-result-source-label" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"focus_result_source\": \"live_daemon_replayed_via_driver_hook\"", "\"focus_result_source\": \"unknown\""))'
assert_m45b_mutation_fails "deep-focus-wrong-before-app" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M4.5b/live-docking-phase-b.md"); p.write_text(p.read_text().replace("\"frontmost_before_raise_pid\": 3001", "\"frontmost_before_raise_pid\": 4444"))'

M45B_LEAK="$TMP_WORK/m45b-redaction-leak"
rm -rf "$M45B_LEAK"
cp -R "$M45B_FIX" "$M45B_LEAK"
printf '\nleaked path: /Users/bob/private/companion.json\n' >> "$M45B_LEAK/docs/evidence/M4.5b/live-docking-phase-b.md"
if out="$(run_verifier_fn "$M45B_LEAK" "check_evidence_redacted" 2>&1)"; then
  die "M4.5b unredacted personal path leak UNEXPECTEDLY PASSED!"
fi
pass_msg "M4.5b redaction leak rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

echo "==> [M5] validate_m5_live_results_json strict 14-way provenance, zero-skip bun & closed-matrix mutation tests"
M5_FIX="$TMP_WORK/m5-fixture"
rm -rf "$M5_FIX"
mkdir -p \
  "$M5_FIX/scripts" \
  "$M5_FIX/crates/demo/src" \
  "$M5_FIX/docs/evidence/M5" \
  "$M5_FIX/target/release" \
  "$M5_FIX/probes/m5" \
  "$M5_FIX/adapters/pi-extension/src" \
  "$M5_FIX/adapters/omp-extension/src" \
  "$M5_FIX/adapters/opencode-plugin/src" \
  "$M5_FIX/adapters/agy-plugin/skills/callyard" \
  "$M5_FIX/adapters/agy-plugin/sidecars/callyard-bridge"

cp scripts/verify-milestone.sh "$M5_FIX/scripts/verify-milestone.sh"
cp probes/m5/live-6-harness-matrix.py "$M5_FIX/probes/m5/live-6-harness-matrix.py"

printf '[workspace]\n' > "$M5_FIX/Cargo.toml"
printf 'version = 3\n' > "$M5_FIX/Cargo.lock"
printf '[package]\nname="demo"\n' > "$M5_FIX/crates/demo/Cargo.toml"
printf 'pub fn demo() {}\n' > "$M5_FIX/crates/demo/src/lib.rs"
printf 'fake-m5-callyard-bin\n' > "$M5_FIX/target/release/callyard"
printf '# m5 common\n' > "$M5_FIX/probes/m5/_common.py"
printf 'export default function pi() {}\n' > "$M5_FIX/adapters/pi-extension/src/index.ts"
printf 'export const piCore = 1;\n' > "$M5_FIX/adapters/pi-extension/src/core.ts"
printf 'export default function omp() {}\n' > "$M5_FIX/adapters/omp-extension/src/index.ts"
printf 'export const ompCore = 1;\n' > "$M5_FIX/adapters/omp-extension/src/core.ts"
printf 'export default function oc() {}\n' > "$M5_FIX/adapters/opencode-plugin/src/index.ts"
printf 'export const ocCore = 1;\n' > "$M5_FIX/adapters/opencode-plugin/src/core.ts"
printf '{"name":"callyard"}\n' > "$M5_FIX/adapters/agy-plugin/plugin.json"
printf '{"callyard":{}}\n' > "$M5_FIX/adapters/agy-plugin/hooks.json"
printf '# callyard skill\n' > "$M5_FIX/adapters/agy-plugin/skills/callyard/SKILL.md"
printf '{"command":"callyard"}\n' > "$M5_FIX/adapters/agy-plugin/sidecars/callyard-bridge/sidecar.json"

python3 - "$M5_FIX" <<'PY'
import hashlib, json, sys
from pathlib import Path

fix = Path(sys.argv[1])
def sha(rel):
    return hashlib.sha256((fix / rel).read_bytes()).hexdigest()

h_rust = hashlib.sha256()
for p in sorted([fix / "Cargo.toml", fix / "Cargo.lock", fix / "crates/demo/Cargo.toml", fix / "crates/demo/src/lib.rs"]):
    h_rust.update(p.relative_to(fix).as_posix().encode("utf-8"))
    h_rust.update(b"\x00")
    h_rust.update(p.read_bytes())
    h_rust.update(b"\x00")

prov = {
    "run_id": "m5-fixture-001",
    "timestamp_utc": "2026-12-27T04:00:00Z",
    "callyard_bin_sha256": sha("target/release/callyard"),
    "rust_sources_sha256": h_rust.hexdigest(),
    "probe_script_sha256": sha("probes/m5/live-6-harness-matrix.py"),
    "m5_common_sha256": sha("probes/m5/_common.py"),
    "pi_extension_index_sha256": sha("adapters/pi-extension/src/index.ts"),
    "pi_extension_core_sha256": sha("adapters/pi-extension/src/core.ts"),
    "omp_extension_index_sha256": sha("adapters/omp-extension/src/index.ts"),
    "omp_extension_core_sha256": sha("adapters/omp-extension/src/core.ts"),
    "opencode_plugin_index_sha256": sha("adapters/opencode-plugin/src/index.ts"),
    "opencode_plugin_core_sha256": sha("adapters/opencode-plugin/src/core.ts"),
    "agy_plugin_json_sha256": sha("adapters/agy-plugin/plugin.json"),
    "agy_hooks_json_sha256": sha("adapters/agy-plugin/hooks.json"),
    "agy_skill_md_sha256": sha("adapters/agy-plugin/skills/callyard/SKILL.md"),
    "agy_sidecar_json_sha256": sha("adapters/agy-plugin/sidecars/callyard-bridge/sidecar.json"),
    "operator_profiles_unchanged": True,
}
records = [
    {
        "case_id": "m5-live-pi-full-matrix",
        "harness": "pi",
        "version": "1.11.0",
        "status": "pass",
        "evidence_file": "docs/evidence/M5/live-6-harness-matrix.md",
        "observations": {
            **prov,
            "pi_node_executable_verified_live": True,
            "pi_tmux_host_captured": True,
            "joined_ok": True,
            "idle_delivery_accepted": True,
            "ticketed_reply_verified": True,
            "incoming_hook_correlated": True,
            "outgoing_tool_call_correlated": True,
            "live_slash_command_verified": True,
            "operator_gating_denied_live": True,
            "busy_delivery_verified": True,
            "pause_held_verified": True,
            "resume_released_and_delivered": True,
            "click_to_focus_verified": True,
            "service_restart_recovery_verified": True,
            "two_window_single_receiver_fence": True,
            "two_window_reclaim_blocked_while_second_window_open": True,
            "two_window_live_observer_switch_detach_unblocks_reclaim": True,
            "subagent_worker_rejected_affirmatively": True,
            "brb_planned_restart_resume_note_handback": True,
            "post_compaction_guidance_restored_and_acked": True,
            "clear_new_reclaim_verified": True,
            "offline_resume_cmd_fallback": True,
        },
    },
    {
        "case_id": "m5-live-omp-full-matrix",
        "harness": "omp",
        "version": "omp/19.8.14",
        "status": "pass",
        "evidence_file": "docs/evidence/M5/live-6-harness-matrix.md",
        "observations": {
            **prov,
            "omp_registered_and_tmux_host_captured": True,
            "joined_ok": True,
            "idle_delivery_and_ticketed_reply": True,
            "incoming_hook_correlated": True,
            "outgoing_tool_call_correlated": True,
            "in_process_task_subagent_blocked_affirmatively": True,
            "live_slash_command_verified": True,
            "operator_gating_denied_live": True,
            "busy_delivery_verified": True,
            "pause_held_verified": True,
            "resume_released_and_delivered": True,
            "click_to_focus_verified": True,
            "service_restart_recovery_verified": True,
            "two_window_single_receiver_fence": True,
            "omp_second_window_autofork_stays_unjoined": True,
            "brb_planned_restart_resume_note_handback": True,
            "post_compaction_guidance_restored_and_acked": True,
            "clear_new_reclaim_verified": True,
            "offline_resume_cmd_fallback": True,
        },
    },
    {
        "case_id": "m5-live-opencode-full-matrix",
        "harness": "opencode",
        "version": "opencode v2.6.7",
        "status": "pass",
        "evidence_file": "docs/evidence/M5/live-6-harness-matrix.md",
        "observations": {
            **prov,
            "third_party_serve_unauth_401": True,
            "opencode_registered_and_tmux_host_captured": True,
            "slash_command_registered_zero_mcp": True,
            "joined_ok": True,
            "live_slash_command_verified": True,
            "operator_gating_denied_live": True,
            "live_slash_error_visible_verified": True,
            "synthetic_delivery_and_ticketed_reply": True,
            "deterministic_synthetic_id_and_correlation": True,
            "outgoing_tool_call_correlated": True,
            "opencode_broker_state_idle_after_turn": True,
            "busy_delivery_verified": True,
            "subagent_parent_id_blocked_affirmatively": True,
            "fork_excluded_and_unjoined": True,
            "opencode_new_session_isolated_unjoined": True,
            "pause_held_verified": True,
            "resume_released_and_delivered": True,
            "service_restart_recovery_verified": True,
            "click_to_focus_verified": True,
            "two_window_single_receiver_fence": True,
            "all_opencode_servers_unauth_401": True,
            "brb_planned_restart_resume_note_handback": True,
            "serve_1_port_closed": True,
            "restart_recovery_and_compaction_guidance_on_mail_1": True,
            "opencode_guidance_debounced_mail_2": True,
            "serve_2_port_closed": True,
            "offline_resume_cmd_fallback": True,
        },
    },
    {
        "case_id": "m5-live-agy-full-matrix",
        "harness": "agy",
        "version": "1.6.4",
        "status": "pass",
        "evidence_file": "docs/evidence/M5/live-6-harness-matrix.md",
        "observations": {
            **prov,
            "agy_plugin_validate_strict_passed": True,
            "agy_shipped_plugin_loaded_verbatim": True,
            "preinvocation_slash_rc": 3,
            "preinvocation_slash_unjoined_acl_intercept": True,
            "agy_session_registered_via_shipped_plugin": True,
            "agy_tmux_host_captured": True,
            "agy_joined_ok": True,
            "pause_held_verified": True,
            "live_push_failure_kept_visible": True,
            "durable_single_envelope_fallback_reached_model_and_confirmed": True,
            "agy_pretool_ticket_minted_live": True,
            "outgoing_tool_call_correlated": True,
            "agy_csrf_absent_from_sqlite": True,
            "agy_live_agentapi_push_accepted": True,
            "agy_live_reply_verified": True,
            "agy_stop_system_message_correlated": True,
            "agy_tui_pane_inspected_after_push": True,
            "agy_tui_title_banner_behavior": "silent_system_message_wake_no_title_banner",
            "agy_tui_rendered_wake_response": True,
            "busy_delivery_verified": True,
            "agy_cross_harness_peer_roundtrip_replied": True,
            "agy_private_mail_acl_403_verified": True,
            "preinvocation_slash_joined_zero_token_intercept": True,
            "operator_gating_denied_live": True,
            "agy_no_stale_slash_replay_on_agentapi_wakeup": True,
            "agy_subagent_blocked_affirmatively": True,
            "agy_compaction_checkpoint_guidance_restored_and_acked": True,
            "click_to_focus_verified": True,
            "agy_service_restart_recovery_verified": True,
            "agy_two_window_single_receiver_fence": True,
            "agy_brb_planned_restart_resume_note_handback": True,
            "agy_clear_fresh_session_unjoined": True,
            "agy_hook_max_ms": 42.5,
            "agy_hook_within_150ms": True,
            "offline_resume_cmd_fallback": True,
            "daemon_down_fail_open_ms": 5.1,
            "daemon_down_within_150ms": True,
            "agy_db_safe_cleanup_all_zero": True,
            "agy_preexisting_conversations_intact": True,
            "agy_settings_guard_clean": True,
        },
    },
    {
        "case_id": "m5-live-six-harness-cross-delivery-and-requalification",
        "harness": "all-6",
        "version": "claude=2.1.358; codex=codex-cli 0.180.0; agy=1.6.4; pi=1.11.0; omp=omp/19.8.14; opencode=opencode v2.6.7",
        "status": "pass",
        "evidence_file": "docs/evidence/M5/live-6-harness-matrix.md",
        "observations": {
            **prov,
            "daemon_zero_tcp_listening_ports": True,
            "daemon_down_fail_open_ms": {"claude": 5.0, "codex": 4.8, "agy": 4.9},
            "daemon_down_used_real_callyard_command": True,
            "all_hooks_daemon_down_within_150ms": True,
            "ts_adapter_stalled_hook_ms": {
                "pi": {"session_start_20mb_stalled": 122.1, "context_stalled": 121.0, "tool_call_stalled": 120.5, "tool_result_stalled": 120.8},
                "omp": {"session_start_20mb_stalled": 121.8, "context_stalled": 120.9, "tool_call_unrelated_20mb": 0.4, "tool_call_stalled": 121.2, "tool_result_stalled": 120.9},
                "opencode": {"hello_stalled": 121.4, "record_compaction_stalled": 120.7, "context_stalled": 122.5, "execute_before_stalled": 121.3, "execute_after_stalled": 121.0},
            },
            "ts_adapter_stalled_hook_hits": {
                "pi": {"session_start_20mb_stalled": 1, "context_stalled": 1, "tool_call_stalled": 1, "tool_result_stalled": 1},
                "omp": {"session_start_20mb_stalled": 1, "context_stalled": 1, "tool_call_stalled": 1, "tool_result_stalled": 1},
                "opencode": {"hello_stalled": 1, "record_compaction_stalled": 1, "context_stalled": 1, "execute_before_stalled": 1, "execute_after_stalled": 1},
            },
            "ts_adapter_stalled_hook_within_150ms": True,
            "unjoined_static_cost": {
                "claude_mcp_servers": 0,
                "claude_command_bytes": 177,
                "codex_mcp_servers": 0,
                "codex_skill_chars": 319,
                "agy_mcp_servers": 0,
                "agy_skill_chars": 791,
                "pi_mcp_servers": 0,
                "pi_register_command_count": 1,
                "omp_mcp_servers": 0,
                "omp_register_command_count": 1,
                "opencode_mcp_servers": 0,
                "opencode_command_registered": True,
                "ts_system_prompt_mutations": 0,
                "claude_unjoined_startup_turns": 0,
                "pi_unjoined_startup_turns": 0,
                "omp_unjoined_startup_turns": 0,
            },
            "unjoined_static_cost_measured": True,
            "claude_requal_proof": {
                "idle_verified_before_send": True,
                "autonomous_computed": True,
                "retries_used": 0,
                "in_reply_to_matched": True,
                "native_route_matched": True,
                "ticket_consumed_for_reply": True,
            },
            "claude_upgraded_live_idle_push_and_reply": True,
            "claude_upgraded_live_requalified": True,
            "claude_config_guard_clean": True,
            "codex_requal_proof": {
                "idle_verified_before_send": True,
                "autonomous_computed": True,
                "retries_used": 0,
                "in_reply_to_matched": True,
                "native_route_matched": True,
                "relay_matched_reply": True,
            },
            "codex_upgraded_live_idle_push_and_reply": True,
            "codex_upgraded_live_requalified": True,
            "codex_profile_guard_clean": True,
            "live_cross_harness_pi_to_omp_roundtrip_replied": True,
            "live_cross_harness_omp_to_opencode_roundtrip_replied": True,
            "private_mail_acl_403_verified": True,
            "omp_private_mail_acl_403_verified": True,
            "opencode_private_mail_acl_403_verified": True,
            "opencode_cross_server_auth_401_and_port_closed": True,
            "operator_watch_snapshot_works": True,
        },
    },
]
ev = fix / "docs" / "evidence" / "M5"
(ev / "live-results.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
ver_map = {
    "claude": "2.1.358",
    "codex": "codex-cli 0.180.0",
    "agy": "1.6.4",
    "pi": "1.11.0",
    "omp": "omp/19.8.14",
    "opencode": "opencode v2.6.7",
}
import ast
probe_src = (fix / "probes/m5/live-6-harness-matrix.py").read_text(encoding="utf-8")
tree = ast.parse(probe_src)
fn_ns = {"Any": object, "json": json}
for node in tree.body:
    if isinstance(node, ast.FunctionDef) and node.name in ("_yn", "build_dynamic_capability_table", "render_m5_markdown_report"):
        mod = ast.Module(body=[node], type_ignores=[])
        ast.fix_missing_locations(mod)
        exec(compile(mod, "live-6-harness-matrix.py", "exec"), fn_ns)
md = fn_ns["render_m5_markdown_report"](
    "m5-fixture-001",
    "2026-12-27T04:00:00Z",
    True,
    prov,
    ver_map,
    records,
)
(ev / "live-6-harness-matrix.md").write_text(md, encoding="utf-8")
PY

run_verifier_fn "$M5_FIX" "validate_m5_live_results_json docs/evidence/M5/live-results.json docs/evidence/M5 0 m6" >/dev/null \
  || die "complete M5 fixture (post-M5 historical mode) should have PASSED!"
pass_msg "complete M5 fixture PASSED (post-M5 historical mode)"

out="$(run_verifier_fn "$M5_FIX" "validate_m5_live_results_json docs/evidence/M5/live-results.json docs/evidence/M5 1 m5" 2>&1)" \
  || die "M5 matching 14-way provenance fixture should have PASSED! Output: $out"
echo "$out" | grep -Fq "M5 live 14-way provenance verified:" \
  || die "M5 matching provenance failed to print verified line! Output: $out"
pass_msg "M5 matching 14-way provenance fixture PASSED"

if out="$(CALLYARD_SKIP_M5_PROVENANCE=1 run_verifier_fn "$M5_FIX" "validate_m5_live_results_json docs/evidence/M5/live-results.json docs/evidence/M5 1 m5" 2>&1)"; then
  die "M5 CALLYARD_SKIP_M5_PROVENANCE env bypass UNEXPECTEDLY PASSED!"
fi
pass_msg "M5 env bypass rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

# Verify zero-skip Bun parser rejects real multiline skipped-test output (`A-M11`, `Astra L1`)
if out="$(run_verifier_fn "$M5_FIX" 'verify_bun_test_output_zero_skip adapters/pi-extension 5 "$(printf " 5 pass\n 1 skip\n 0 fail\n")"' 2>&1)"; then
  die "Bun skipped test output UNEXPECTEDLY PASSED!"
fi
printf '%s\n' "$out" | grep -Fq "reported skipped/todo tests" \
  || die "Bun skipped-test fixture failed for wrong reason (expected skipped/todo diagnostic): $out"
pass_msg "Bun zero-skip gate rejected skipped test: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

assert_m5_mutation_fails() {
  local name="$1"
  local enforce_flag="$2"
  local mut_py="$3"
  local copy="$TMP_WORK/m5-mut-$name"
  rm -rf "$copy"
  cp -R "$M5_FIX" "$copy"
  (cd "$copy" && python3 -c "$mut_py")
  if out="$(run_verifier_fn "$copy" "validate_m5_live_results_json docs/evidence/M5/live-results.json docs/evidence/M5 $enforce_flag m5" 2>&1)"; then
    die "M5 MUTATION '$name' UNEXPECTEDLY PASSED!"
  fi
  local fail_line
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1 || true)"
  [[ -n "$fail_line" ]] || die "M5 MUTATION '$name' failed without FAIL: diagnostic (output was: $out)"
  pass_msg "M5 mutation rejected [$name]: $fail_line"
}

assert_m5_mutation_fails "stale-callyard-bin-sha" 1 \
  'open("target/release/callyard","wb").write(b"rebuilt-bin\n")'
assert_m5_mutation_fails "stale-rust-sources-sha" 1 \
  'open("crates/demo/src/lib.rs","a").write("// changed\n")'
assert_m5_mutation_fails "stale-probe-script-sha" 1 \
  'open("probes/m5/live-6-harness-matrix.py","a").write("# tampered\n")'
assert_m5_mutation_fails "stale-pi-index-sha" 1 \
  'open("adapters/pi-extension/src/index.ts","a").write("// tampered\n")'
assert_m5_mutation_fails "stale-pi-core-sha" 1 \
  'open("adapters/pi-extension/src/core.ts","a").write("// tampered\n")'
assert_m5_mutation_fails "stale-agy-hooks-sha" 1 \
  'open("adapters/agy-plugin/hooks.json","w").write("{\"tampered\":true}\n")'
assert_m5_mutation_fails "stale-agy-sidecar-sha" 1 \
  'open("adapters/agy-plugin/sidecars/callyard-bridge/sidecar.json","w").write("{\"tampered\":true}\n")'
assert_m5_mutation_fails "missing-case-5" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p))[:-1]; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "operator-profiles-drifted" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[0]["observations"]["operator_profiles_unchanged"]=False; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "agy-hook-over-150ms" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[3]["observations"]["agy_hook_max_ms"]=151.2; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "agy-live-agentapi-push-false" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[3]["observations"]["agy_live_agentapi_push_accepted"]=False; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "agy-slash-rc-bool-spoof" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[3]["observations"]["preinvocation_slash_rc"]=True; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "agy-cleanup-false" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[3]["observations"]["agy_db_safe_cleanup_all_zero"]=False; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "agy-tui-title-banner-behavior-invalid" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[3]["observations"]["agy_tui_title_banner_behavior"]="not_observed"; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "daemon-tcp-listener-opened" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[4]["observations"]["daemon_zero_tcp_listening_ports"]=False; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "claude-daemon-down-over-150ms" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[4]["observations"]["daemon_down_fail_open_ms"]["claude"]=200.0; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "ts-adapter-stalled-over-150ms" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[4]["observations"]["ts_adapter_stalled_hook_ms"]["pi"]["session_start_20mb_stalled"]=210.0; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "failing-capability-table-cell" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("PASS (pi.sendMessage)", "FAIL (pi.sendMessage)", 1))'
assert_m5_mutation_fails "missing-capability-table-header" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("Full 6-Harness Capability Table", "Summary"))'
assert_m5_mutation_fails "removed-all-6-capability-rows" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); lines=[l for l in p.read_text().splitlines() if not l.strip().startswith("| `")]; p.write_text("\n".join(lines)+"\n")'
assert_m5_mutation_fails "missing-single-capability-row" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); lines=[l for l in p.read_text().splitlines() if not l.strip().startswith("| `opencode`")]; p.write_text("\n".join(lines)+"\n")'
assert_m5_mutation_fails "wrong-capability-table-version" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("| `pi` | `1.11.0` |", "| `pi` | `9.9.9` |"))'
assert_m5_mutation_fails "removed-11th-capability-cell" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("| [M5-LIVE] `pi.registerCommand` (1), 0 unjoined startup turns, 0 prompt mutations, 0 MCP/tools; [M1b-BASELINE] API `system_sha256` delta=0 |\n| `omp`", "|\n| `omp`"))'
assert_m5_mutation_fails "mismatched-all6-aggregate-version" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[4]["version"]=d[4]["version"].replace("pi=1.11.0","pi=9.9.9"); json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "removed-markdown-observation-json-blocks" 0 \
  'import pathlib, re; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(re.sub(r"```json.*?```", "", p.read_text(), flags=re.S))'
assert_m5_mutation_fails "ts-stalled-zero-hits-disconnected" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[4]["observations"]["ts_adapter_stalled_hook_hits"]["pi"]["tool_result_stalled"]=0; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "removed-requalified-versions-table" 0 \
  'import pathlib, re; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(re.sub(r"## Requalified Harness Versions.*?(?=## Full 6-Harness)", "", p.read_text(), flags=re.S))'
assert_m5_mutation_fails "duplicate-contradictory-md-obs-block" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); txt=p.read_text(); p.write_text(txt.replace("## Live Case Verdicts\n\n", "## Live Case Verdicts\n\n### `m5-live-pi-full-matrix` — `PASS`\n```json\n{\"spoof\": true}\n```\n\n", 1))'
assert_m5_mutation_fails "bool-int-spoof-in-md-obs-block" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("\"joined_ok\": true", "\"joined_ok\": 1", 1))'
assert_m5_mutation_fails "missing-unjoined-static-cost-dict" 0 \
  'import json, pathlib; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[4]["observations"].pop("unjoined_static_cost", None); json.dump(d,open(p,"w")); mp=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); mp.write_text(mp.read_text().replace("unjoined_static_cost", "removed_cost"))'
assert_m5_mutation_fails "md-heading-pass-to-fail" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("### `m5-live-pi-full-matrix` — `PASS`", "### `m5-live-pi-full-matrix` — `FAIL`", 1))'
assert_m5_mutation_fails "md-capability-startup-turns-0-to-17" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("0 unjoined startup turns", "17 unjoined startup turns", 1))'
assert_m5_mutation_fails "md-capability-claude-bytes-177-to-977" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("(177 B)", "(977 B)", 1))'
assert_m5_mutation_fails "md-capability-pi-register-cmd-1-to-5" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("`pi.registerCommand` (1)", "`pi.registerCommand` (5)", 1))'
assert_m5_mutation_fails "md-stray-fail-heading-without-json" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("### `m5-live-pi-full-matrix` — `PASS`", "### `m5-live-pi-full-matrix` — `PASS`\n\n### `m5-live-pi-full-matrix` — `FAIL`", 1))'
assert_m5_mutation_fails "md-header-profiles-unchanged-false" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("`ProfileWatchdog`):** `True`", "`ProfileWatchdog`):** `False`", 1))'
assert_m5_mutation_fails "md-claude-retries-0-to-1" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("CC_LIVE_221; retries=0)", "CC_LIVE_221; retries=1)", 1))'
assert_m5_mutation_fails "md-codex-retries-0-to-97" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("CDX_LIVE_224; retries=0)", "CDX_LIVE_224; retries=97)", 1))'
assert_m5_mutation_fails "md-wrong-header-binary-digest" 0 \
  'import pathlib, re; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(re.sub(r"(\*\*Binary SHA-256 \(`target/release/callyard`\):\*\*\s*`)[0-9a-f]{64}`", r"\g<1>" + "0"*64 + "`", p.read_text(), count=1))'
assert_m5_mutation_fails "md-pi-idle-pass-to-na-skipped" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("[M5-LIVE] PASS (pi.sendMessage)", "[M5-LIVE] N/A (skipped)", 1))'
assert_m5_mutation_fails "md-opencode-registered-to-unregistered" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("PASS (registered)", "PASS (unregistered)", 1))'
assert_m5_mutation_fails "md-duplicate-emphasized-pass-heading" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("### `m5-live-pi-full-matrix` — `PASS`", "### `m5-live-pi-full-matrix` — `PASS`\n\n### **m5-live-pi-full-matrix** — PASS", 1))'
assert_m5_mutation_fails "md-indented-dup-heading" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("### `m5-live-pi-full-matrix` — `PASS`", "### `m5-live-pi-full-matrix` — `PASS`\n\n  ### **m5-live-pi-full-matrix** — SKIPPED", 1))'
assert_m5_mutation_fails "md-alt-bullet-binary-digest" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("## Requalified Harness Versions", "* **Binary SHA-256 (`target/release/callyard`):** `" + "0"*64 + "`\n\n## Requalified Harness Versions", 1))'
assert_m5_mutation_fails "md-swapped-idle-busy-columns" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("| Live Idle Push (`accepted`) | Live Busy Delivery |", "| Live Busy Delivery | Live Idle Push (`accepted`) |", 1))'
assert_m5_mutation_fails "md-wrong-pi-case-version" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("- **Harness:** `pi` (`1.11.0`)", "- **Harness:** `pi` (`9.9.9`)", 1))'
assert_m5_mutation_fails "md-dup-json-key-contradictory" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("\"joined_ok\": true,", "\"joined_ok\": false,\n  \"joined_ok\": true,", 1))'
assert_m5_mutation_fails "md-extra-json-obs-block" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text() + "\n```json\n{\"extra_contradiction\": false}\n```\n")'
assert_m5_mutation_fails "missing-canonical-renderer-fails-closed" 0 \
  'import pathlib; p=pathlib.Path("probes/m5/live-6-harness-matrix.py"); p.write_text(p.read_text().replace("def render_m5_markdown_report(", "def renamed_renderer("))'
assert_m5_mutation_fails "md-crlf-newlines" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))'
assert_m5_mutation_fails "md-substituted-run-id" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("`m5-fixture-001`", "`m5-forged-999`", 1))'
assert_m5_mutation_fails "md-substituted-timestamp" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5/live-6-harness-matrix.md"); p.write_text(p.read_text().replace("`2026-12-27T04:00:00Z`", "`2026-12-27T05:00:00Z`", 1))'
assert_m5_mutation_fails "json-mismatched-run-id-across-cases" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[1]["observations"]["run_id"]="m5-mismatch-999"; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "agy-clear-isolation-false" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[3]["observations"]["agy_clear_fresh_session_unjoined"]=False; json.dump(d,open(p,"w"))'
assert_m5_mutation_fails "opencode-new-session-isolation-false" 0 \
  'import json; p="docs/evidence/M5/live-results.json"; d=json.load(open(p)); d[2]["observations"]["opencode_new_session_isolated_unjoined"]=False; json.dump(d,open(p,"w"))'

M5_LEAK="$TMP_WORK/m5-redaction-leak"
rm -rf "$M5_LEAK"
cp -R "$M5_FIX" "$M5_LEAK"
printf '\nleaked path: /Users/bob/private/callyard-m5.log\n' >> "$M5_LEAK/docs/evidence/M5/live-6-harness-matrix.md"
if out="$(run_verifier_fn "$M5_LEAK" "check_evidence_redacted" 2>&1)"; then
  die "M5 unredacted personal path leak UNEXPECTEDLY PASSED!"
fi
pass_msg "M5 redaction leak rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

echo "==> [M5.5] Devin CLI typed live-results.json, 6-way provenance & report reconciliation mutations"
M55_FIX="$TMP_WORK/m55-fix"
mkdir -p \
  "$M55_FIX/docs/evidence/M5.5" \
  "$M55_FIX/scripts" \
  "$M55_FIX/target/release" \
  "$M55_FIX/crates/callyard-harnesses/src" \
  "$M55_FIX/adapters/devin-plugin/.devin-plugin" \
  "$M55_FIX/adapters/devin-plugin/skills/callyard" \
  "$M55_FIX/probes/m5.5"
cp "$ROOT_DIR/scripts/verify-milestone.sh" "$M55_FIX/scripts/verify-milestone.sh"
printf 'synthetic-callyard-m55-bin\n' > "$M55_FIX/target/release/callyard"
printf '// synthetic devin.rs\n' > "$M55_FIX/crates/callyard-harnesses/src/devin.rs"
printf '{"name":"callyard"}\n' > "$M55_FIX/adapters/devin-plugin/.devin-plugin/plugin.json"
printf '{"hooks":{}}\n' > "$M55_FIX/adapters/devin-plugin/hooks.json"
printf '# Callyard Skill\n' > "$M55_FIX/adapters/devin-plugin/skills/callyard/SKILL.md"
printf '#!/usr/bin/env python3\n# synthetic probe\n' > "$M55_FIX/probes/m5.5/live-devin-qualification.py"
chmod +x "$M55_FIX/probes/m5.5/live-devin-qualification.py"

python3 - "$M55_FIX" <<'PY'
import hashlib, json, sys
from pathlib import Path

fix = Path(sys.argv[1])
def sha(rel):
    return hashlib.sha256((fix / rel).read_bytes()).hexdigest()

run_id = "m55-fixture-001"
ts = "2026-12-28T08:00:00Z"
prov = {
    "run_id": run_id,
    "timestamp_utc": ts,
    "callyard_bin_sha256": sha("target/release/callyard"),
    "devin_rs_sha256": sha("crates/callyard-harnesses/src/devin.rs"),
    "devin_plugin_json_sha256": sha("adapters/devin-plugin/.devin-plugin/plugin.json"),
    "devin_plugin_hooks_sha256": sha("adapters/devin-plugin/hooks.json"),
    "devin_plugin_skill_sha256": sha("adapters/devin-plugin/skills/callyard/SKILL.md"),
    "probe_script_sha256": sha("probes/m5.5/live-devin-qualification.py"),
}
req_bools = [
    "plugin_installed_cleanly",
    "plugin_zero_mcp_servers",
    "plugin_zero_always_on_rules",
    "daemon_down_within_150ms",
    "daemon_zero_tcp_listening_ports",
    "sibling_distinct_session_ids",
    "devin_sandbox_mode_verified",
    "devin_daemon_sock_captured",
    "devin_tmux_host_captured",
    "joined_both_siblings",
    "idle_delivery_and_computed_reply_verified",
    "sandbox_uds_tcp_decoy_write_blocked",
    "outside_sandbox_hook_relay_verified",
    "sibling_private_mail_acl_403_verified",
    "busy_delivery_verified",
    "pause_held_verified",
    "resume_released_and_delivered",
    "click_to_focus_verified",
    "service_restart_recovery_verified",
    "brb_planned_restart_ready_reply_verified",
    "subagent_blocked_affirmatively",
    "post_compact_recorded_epoch",
    "post_compaction_guidance_restored_and_acked",
    "offline_held_false_not_delivered_headlessly",
    "offline_resume_cmd_exact",
    "operator_devin_profile_unchanged",
]
obs = {k: True for k in req_bools}
obs["daemon_down_fail_open_ms"] = {"session-start": 9.1, "pre-tool-use": 6.4}
obs.update(prov)

doc = {
    "milestone": "M5.5",
    "run_id": run_id,
    "timestamp_utc": ts,
    "overall": "pass",
    "provenance": prov,
    "cases": [
        {
            "case_id": "m55-live-devin-full-matrix",
            "harness": "devin",
            "version": "3000.18.13",
            "route": "devin-daemon-acp",
            "sandbox_mode": "sandbox",
            "permission_mode": "autonomous",
            "status": "pass",
            "evidence_file": "docs/evidence/M5.5/live-devin-qualification.md",
            "observations": obs,
        }
    ],
}
ev = fix / "docs" / "evidence" / "M5.5"
(ev / "live-results.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
md_lines = [
    "# M5.5 Live Empirical Qualification Report — Devin CLI (`devin`)",
    "",
    f"- **Run ID:** `{run_id}`",
    f"- **Timestamp (UTC):** `{ts}`",
    "- **Devin Version:** `3000.18.13`",
    "- **Overall Status:** `PASS`",
    "- **Operator Devin Profile Unchanged:** `True`",
    f"- **Binary SHA-256 (`target/release/callyard`):** `{prov['callyard_bin_sha256']}`",
    f"- **Adapter SHA-256 (`crates/callyard-harnesses/src/devin.rs`):** `{prov['devin_rs_sha256']}`",
    f"- **Plugin Hooks SHA-256 (`adapters/devin-plugin/hooks.json`):** `{prov['devin_plugin_hooks_sha256']}`",
    f"- **Probe Script SHA-256 (`probes/m5.5/live-devin-qualification.py`):** `{prov['probe_script_sha256']}`",
    "",
    "## Qualification Observations",
    "",
    "| Check | Verified |",
    "|---|---|",
    *[f"| `{k}` | `True` |" for k in req_bools],
    "",
]
(ev / "live-devin-qualification.md").write_text("\n".join(md_lines), encoding="utf-8")
PY

run_verifier_fn "$M55_FIX" "validate_m55_live_results_json docs/evidence/M5.5/live-results.json docs/evidence/M5.5 0 m6" >/dev/null \
  || die "complete M5.5 fixture (post-M5.5 historical mode) should have PASSED!"
pass_msg "complete M5.5 fixture PASSED (post-M5.5 historical mode)"

out="$(run_verifier_fn "$M55_FIX" "validate_m55_live_results_json docs/evidence/M5.5/live-results.json docs/evidence/M5.5 1 m5.5" 2>&1)" \
  || die "M5.5 matching 6-way provenance fixture should have PASSED! Output: $out"
echo "$out" | grep -Fq "M5.5 live 6-way provenance verified:" \
  || die "M5.5 matching provenance failed to print verified line! Output: $out"
pass_msg "M5.5 matching 6-way provenance fixture PASSED"

if out="$(CALLYARD_SKIP_M55_PROVENANCE=1 run_verifier_fn "$M55_FIX" "validate_m55_live_results_json docs/evidence/M5.5/live-results.json docs/evidence/M5.5 1 m5.5" 2>&1)"; then
  die "M5.5 CALLYARD_SKIP_M55_PROVENANCE env bypass UNEXPECTEDLY PASSED!"
fi
pass_msg "M5.5 env bypass rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

assert_m55_mutation_fails() {
  local name="$1"
  local enforce_flag="$2"
  local mut_py="$3"
  local copy="$TMP_WORK/m55-mut-$name"
  rm -rf "$copy"
  cp -R "$M55_FIX" "$copy"
  (cd "$copy" && python3 -c "$mut_py")
  if out="$(run_verifier_fn "$copy" "validate_m55_live_results_json docs/evidence/M5.5/live-results.json docs/evidence/M5.5 $enforce_flag m5.5" 2>&1)"; then
    die "M5.5 MUTATION '$name' UNEXPECTEDLY PASSED!"
  fi
  local fail_line
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1 || true)"
  [[ -n "$fail_line" ]] || die "M5.5 MUTATION '$name' failed without FAIL: diagnostic (output was: $out)"
  pass_msg "M5.5 mutation rejected [$name]: $fail_line"
}

assert_m55_mutation_fails "stale-callyard-bin-sha" 1 \
  'open("target/release/callyard","wb").write(b"rebuilt-bin\n")'
assert_m55_mutation_fails "stale-devin-rs-sha" 1 \
  'open("crates/callyard-harnesses/src/devin.rs","a").write("// tampered\n")'
assert_m55_mutation_fails "stale-devin-hooks-sha" 1 \
  'open("adapters/devin-plugin/hooks.json","w").write("{\"tampered\":true}\n")'
assert_m55_mutation_fails "stale-probe-script-sha" 1 \
  'open("probes/m5.5/live-devin-qualification.py","a").write("# tampered\n")'
assert_m55_mutation_fails "subagent-blocked-false" 0 \
  'import json; p="docs/evidence/M5.5/live-results.json"; d=json.load(open(p)); d["cases"][0]["observations"]["subagent_blocked_affirmatively"]=False; json.dump(d,open(p,"w"))'
assert_m55_mutation_fails "offline-held-false-not-enforced" 0 \
  'import json; p="docs/evidence/M5.5/live-results.json"; d=json.load(open(p)); d["cases"][0]["observations"]["offline_held_false_not_delivered_headlessly"]=False; json.dump(d,open(p,"w"))'
assert_m55_mutation_fails "daemon-down-over-150ms" 0 \
  'import json; p="docs/evidence/M5.5/live-results.json"; d=json.load(open(p)); d["cases"][0]["observations"]["daemon_down_fail_open_ms"]["pre-tool-use"]=151.0; json.dump(d,open(p,"w"))'
assert_m55_mutation_fails "operator-profile-drifted" 0 \
  'import json; p="docs/evidence/M5.5/live-results.json"; d=json.load(open(p)); d["cases"][0]["observations"]["operator_devin_profile_unchanged"]=False; json.dump(d,open(p,"w"))'
assert_m55_mutation_fails "md-row-false" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M5.5/live-devin-qualification.md"); p.write_text(p.read_text().replace("| `subagent_blocked_affirmatively` | `True` |", "| `subagent_blocked_affirmatively` | `False` |"))'
assert_m55_mutation_fails "md-missing-digest" 0 \
  'import pathlib, re; p=pathlib.Path("docs/evidence/M5.5/live-devin-qualification.md"); p.write_text(re.sub(r"[0-9a-f]{64}", "0"*64, p.read_text(), count=1))'

M55_LEAK="$TMP_WORK/m55-redaction-leak"
rm -rf "$M55_LEAK"
cp -R "$M55_FIX" "$M55_LEAK"
printf '\nleaked path: /Users/bob/private/callyard-m55.log\n' >> "$M55_LEAK/docs/evidence/M5.5/live-devin-qualification.md"
if out="$(run_verifier_fn "$M55_LEAK" "check_evidence_redacted" 2>&1)"; then
  die "M5.5 unredacted personal path leak UNEXPECTEDLY PASSED!"
fi
pass_msg "M5.5 redaction leak rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

echo "==> [M6] Testing validate_m6_live_results_json provenance, lifecycle invariants & adversarial mutations"
M6_FIX="$TMP_WORK/m6-fixture"
mkdir -p \
  "$M6_FIX/scripts" \
  "$M6_FIX/docs/evidence/M6" \
  "$M6_FIX/target/release" \
  "$M6_FIX/crates/callyard-cli/src" \
  "$M6_FIX/crates/callyard-daemon/src" \
  "$M6_FIX/crates/callyard-telemetry/src" \
  "$M6_FIX/probes/m6"
cp "$ROOT_DIR/scripts/verify-milestone.sh" "$M6_FIX/scripts/verify-milestone.sh"
printf 'synthetic-callyard-m6-bin\n' > "$M6_FIX/target/release/callyard"
printf '// full_install.rs\n' > "$M6_FIX/crates/callyard-cli/src/full_install.rs"
printf '// doctor.rs\n' > "$M6_FIX/crates/callyard-cli/src/doctor.rs"
printf '// selfcheck.rs\n' > "$M6_FIX/crates/callyard-daemon/src/selfcheck.rs"
printf '// telemetry lib.rs\n' > "$M6_FIX/crates/callyard-telemetry/src/lib.rs"
printf '#!/usr/bin/env python3\n# m6 probe\n' > "$M6_FIX/probes/m6/live-packaging-doctor-otel.py"
chmod +x "$M6_FIX/probes/m6/live-packaging-doctor-otel.py"

python3 - "$M6_FIX" <<'PY'
import hashlib, json, sys
from pathlib import Path

fix = Path(sys.argv[1])
def sha(rel):
    return hashlib.sha256((fix / rel).read_bytes()).hexdigest()

run_id = "m6-fixture-001"
ts = "2026-12-28T10:00:00Z"
prov = {
    "callyard_bin_sha256": sha("target/release/callyard"),
    "full_install_rs_sha256": sha("crates/callyard-cli/src/full_install.rs"),
    "doctor_rs_sha256": sha("crates/callyard-cli/src/doctor.rs"),
    "selfcheck_rs_sha256": sha("crates/callyard-daemon/src/selfcheck.rs"),
    "telemetry_rs_sha256": sha("crates/callyard-telemetry/src/lib.rs"),
    "probe_script_sha256": sha("probes/m6/live-packaging-doctor-otel.py"),
}
c1_bools = [
    "install_succeeded",
    "install_manifest_created",
    "launchd_plist_created",
    "cyrd_symlink_works_offline",
    "doctor_live_ok",
    "doctor_isolation_labels_present",
    "auto_self_check_detects_broken_and_alerts",
    "uninstall_oob_confirmed_in_standard",
    "uninstall_succeeded",
    "user_edited_hook_preserved",
    "user_db_preserved_on_uninstall",
    "zero_stray_callyard_artifacts",
    "operator_configs_unchanged",
]
c2_bools = [
    "interrupted_migration_zero_loss",
    "n_minus_1_binary_compat_verified",
    "otel_default_off_and_oob_gated",
    "otel_synthetic_secrets_stripped",
    "daemon_zero_tcp_listening_ports",
    "retention_and_purge_preserve_tombstones",
    "operator_configs_unchanged",
]
cases = [
    {
        "case_id": "m6-live-install-doctor-selfcheck-uninstall",
        "version": "callyard 0.1.0-dev",
        "run_id": run_id,
        "started_utc": ts,
        "status": "pass",
        "evidence_file": "docs/evidence/M6/live-m6-lifecycle.md",
        "provenance": prov,
        "observations": {k: True for k in c1_bools},
    },
    {
        "case_id": "m6-live-upgrades-n-minus-1-retention-purge-otel",
        "version": "callyard 0.1.0-dev",
        "run_id": run_id,
        "started_utc": ts,
        "status": "pass",
        "evidence_file": "docs/evidence/M6/live-m6-lifecycle.md",
        "provenance": prov,
        "observations": {k: True for k in c2_bools},
    },
]
ev = fix / "docs" / "evidence" / "M6"
(ev / "live-results.json").write_text(json.dumps(cases, indent=2) + "\n", encoding="utf-8")
md_lines = [
    "# Milestone M6 — Live Lifecycle Qualification Report",
    "",
    f"- **Run ID:** `{run_id}`",
    f"- **Timestamp (UTC):** `{ts}`",
    "- **Callyard Version:** `callyard 0.1.0-dev`",
    f"- **Binary SHA-256 (`target/release/callyard`):** `{prov['callyard_bin_sha256']}`",
    f"- **Installer SHA-256 (`crates/callyard-cli/src/full_install.rs`):** `{prov['full_install_rs_sha256']}`",
    f"- **Doctor SHA-256 (`crates/callyard-cli/src/doctor.rs`):** `{prov['doctor_rs_sha256']}`",
    f"- **Self-Check SHA-256 (`crates/callyard-daemon/src/selfcheck.rs`):** `{prov['selfcheck_rs_sha256']}`",
    f"- **Telemetry SHA-256 (`crates/callyard-telemetry/src/lib.rs`):** `{prov['telemetry_rs_sha256']}`",
    f"- **Probe Script SHA-256 (`probes/m6/live-packaging-doctor-otel.py`):** `{prov['probe_script_sha256']}`",
    "- **Overall Result:** `PASS`",
    "",
    *[f"| `{k}` | `True` |" for k in c1_bools + c2_bools],
    "",
]
(ev / "live-m6-lifecycle.md").write_text("\n".join(md_lines), encoding="utf-8")
PY

run_verifier_fn "$M6_FIX" "validate_m6_live_results_json docs/evidence/M6/live-results.json docs/evidence/M6 0 m7a" >/dev/null \
  || die "complete M6 fixture (post-M6 historical mode) should have PASSED!"
pass_msg "complete M6 fixture PASSED (post-M6 historical mode)"

out="$(run_verifier_fn "$M6_FIX" "validate_m6_live_results_json docs/evidence/M6/live-results.json docs/evidence/M6 1 m6" 2>&1)" \
  || die "M6 matching 6-way provenance fixture should have PASSED! Output: $out"
echo "$out" | grep -Fq "M6 live 6-way provenance verified:" \
  || die "M6 matching provenance failed to print verified line! Output: $out"
pass_msg "M6 matching 6-way provenance fixture PASSED"

if out="$(CALLYARD_SKIP_M6_PROVENANCE=1 run_verifier_fn "$M6_FIX" "validate_m6_live_results_json docs/evidence/M6/live-results.json docs/evidence/M6 1 m6" 2>&1)"; then
  die "M6 CALLYARD_SKIP_M6_PROVENANCE env bypass UNEXPECTEDLY PASSED!"
fi
pass_msg "M6 env bypass rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

assert_m6_mutation_fails() {
  local name="$1"
  local enforce_flag="$2"
  local mut_py="$3"
  local copy="$TMP_WORK/m6-mut-$name"
  rm -rf "$copy"
  cp -R "$M6_FIX" "$copy"
  (cd "$copy" && python3 -c "$mut_py")
  if out="$(run_verifier_fn "$copy" "validate_m6_live_results_json docs/evidence/M6/live-results.json docs/evidence/M6 $enforce_flag m6" 2>&1)"; then
    die "M6 MUTATION '$name' UNEXPECTEDLY PASSED!"
  fi
  local fail_line
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1 || true)"
  [[ -n "$fail_line" ]] || die "M6 MUTATION '$name' failed without FAIL: diagnostic (output was: $out)"
  pass_msg "M6 mutation rejected [$name]: $fail_line"
}

assert_m6_mutation_fails "stale-callyard-bin-sha" 1 \
  'open("target/release/callyard","wb").write(b"rebuilt-bin\n")'
assert_m6_mutation_fails "stale-full-install-sha" 1 \
  'open("crates/callyard-cli/src/full_install.rs","a").write("// tampered\n")'
assert_m6_mutation_fails "stale-telemetry-sha" 1 \
  'open("crates/callyard-telemetry/src/lib.rs","a").write("// tampered\n")'
assert_m6_mutation_fails "stale-probe-sha" 1 \
  'open("probes/m6/live-packaging-doctor-otel.py","a").write("# tampered\n")'
assert_m6_mutation_fails "zero-tcp-ports-false" 0 \
  'import json; p="docs/evidence/M6/live-results.json"; d=json.load(open(p)); d[1]["observations"]["daemon_zero_tcp_listening_ports"]=False; json.dump(d,open(p,"w"))'
assert_m6_mutation_fails "otel-secrets-leaked" 0 \
  'import json; p="docs/evidence/M6/live-results.json"; d=json.load(open(p)); d[1]["observations"]["otel_synthetic_secrets_stripped"]=False; json.dump(d,open(p,"w"))'
assert_m6_mutation_fails "edited-hook-not-preserved" 0 \
  'import json; p="docs/evidence/M6/live-results.json"; d=json.load(open(p)); d[0]["observations"]["user_edited_hook_preserved"]=False; json.dump(d,open(p,"w"))'
assert_m6_mutation_fails "n-minus-1-compat-false" 0 \
  'import json; p="docs/evidence/M6/live-results.json"; d=json.load(open(p)); d[1]["observations"]["n_minus_1_binary_compat_verified"]=False; json.dump(d,open(p,"w"))'
assert_m6_mutation_fails "md-row-false" 0 \
  'import pathlib; p=pathlib.Path("docs/evidence/M6/live-m6-lifecycle.md"); p.write_text(p.read_text().replace("| `daemon_zero_tcp_listening_ports` | `True` |", "| `daemon_zero_tcp_listening_ports` | `False` |"))'
assert_m6_mutation_fails "md-missing-digest" 0 \
  'import pathlib, re; p=pathlib.Path("docs/evidence/M6/live-m6-lifecycle.md"); p.write_text(re.sub(r"[0-9a-f]{64}", "0"*64, p.read_text(), count=1))'

M6_LEAK="$TMP_WORK/m6-redaction-leak"
rm -rf "$M6_LEAK"
cp -R "$M6_FIX" "$M6_LEAK"
printf '\nleaked path: /Users/bob/private/callyard-m6.log\n' >> "$M6_LEAK/docs/evidence/M6/live-m6-lifecycle.md"
if out="$(run_verifier_fn "$M6_LEAK" "check_evidence_redacted" 2>&1)"; then
  die "M6 unredacted personal path leak UNEXPECTEDLY PASSED!"
fi
pass_msg "M6 redaction leak rejected: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"

echo "==> All verifier regression tests PASSED!"
