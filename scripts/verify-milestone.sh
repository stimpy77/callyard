#!/usr/bin/env bash
set -euo pipefail

SPEC_EXPECTED_SHA256="3c730d70dcce549f87a061e6312c98c57722a72f6ed80c5fa34ecbe213a7fd3c"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

require_nonempty_file() {
  local path="$1"
  [[ -s "$path" ]] || fail "missing or empty required file: $path"
}

require_rust_module() {
  local base="$1"
  local label="${2:-$base}"
  if [[ -s "${base}.rs" ]] || [[ -s "${base}/mod.rs" ]]; then
    return 0
  fi
  fail "missing compiled Rust module (.rs or /mod.rs) for: $label"
}

require_accepted_adr() {
  local num="$1"
  local matched=""
  shopt -s nullglob
  for f in docs/adr/${num}-*.md; do
    if [[ -s "$f" ]]; then
      matched="$f"
      break
    fi
  done
  shopt -u nullglob
  [[ -n "$matched" ]] || fail "missing non-empty ADR ${num}"
  grep -Eq '^- \*\*Status:\*\* `ACCEPTED`' "$matched" \
    || fail "ADR ${matched} must declare '- **Status:** \`ACCEPTED\`'"
}

require_executable_probes() {
  local dir="$1"
  shift
  [[ -d "$dir" ]] || fail "missing probe directory: $dir"
  if [[ $# -gt 0 ]]; then
    local name f
    for name in "$@"; do
      f="$dir/$name"
      [[ -f "$f" && -x "$f" && -s "$f" ]] || fail "missing, empty, or non-executable required probe script: $f"
      head -n 1 "$f" | grep -q '^#!' || fail "required probe script missing #! shebang: $f"
    done
    return 0
  fi
  local found=0
  shopt -s nullglob
  for f in "$dir"/*; do
    local base
    base="$(basename "$f")"
    [[ "$base" == "README.md" ]] && continue
    if [[ -f "$f" && -x "$f" && -s "$f" ]]; then
      if head -n 1 "$f" | grep -q '^#!'; then
        found=1
        break
      fi
    fi
  done
  shopt -u nullglob
  [[ "$found" -eq 1 ]] || fail "no executable script with #! shebang found in $dir"
}

check_evidence_redacted() {
  [[ -d docs/evidence ]] || return 0
  local hits
  hits="$(grep -rnE '/(Users|home)/[A-Za-z0-9._-]+/' docs/evidence/ 2>/dev/null || true)"
  if [[ -n "$hits" ]]; then
    echo "$hits" >&2
    fail "raw personal home directory path found in docs/evidence/ (redact to <repo> or <home>)"
  fi
}

# Executes tests matching $filter in $crate and verifies:
# - cargo test exits 0
# - zero failed tests
# - zero ignored tests
# - at least $min_passed tests actually executed and passed
require_executed_tests() {
  local crate="$1"
  local filter="$2"
  local min_passed="$3"
  local desc="${4:-$crate::$filter}"

  local out
  if [[ -n "$filter" ]]; then
    out="$(cargo test -q -p "$crate" "$filter" 2>&1)" || {
      echo "$out" >&2
      fail "cargo test failed for $desc"
    }
  else
    out="$(cargo test -q -p "$crate" 2>&1)" || {
      echo "$out" >&2
      fail "cargo test failed for $desc"
    }
  fi

  TEST_OUT="$out" python3 - "$desc" "$min_passed" <<'PY' || fail "executed test check failed for $desc"
import os, re, sys

desc = sys.argv[1]
min_passed = int(sys.argv[2])
text = os.environ["TEST_OUT"]

matches = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", text)
if not matches:
    print(f"FAIL: no cargo test summary found for {desc}", file=sys.stderr)
    sys.exit(1)

passed = sum(int(p) for p, _, _ in matches)
failed = sum(int(f) for _, f, _ in matches)
ignored = sum(int(i) for _, _, i in matches)

if failed > 0:
    print(f"FAIL: {desc} had {failed} failed tests", file=sys.stderr)
    sys.exit(1)
if ignored > 0:
    print(f"FAIL: {desc} had {ignored} ignored tests (ignored tests are forbidden in milestone gates)", file=sys.stderr)
    sys.exit(1)
if passed < min_passed:
    print(f"FAIL: {desc} executed {passed} passed tests (requires at least {min_passed})", file=sys.stderr)
    sys.exit(1)
PY
}

# Validates M1a / M1b evidence directories with strict schema, path scoping, orphan rejection,
# required harness/route/scenario coverage, and the Claude idle stop rule.
validate_m1_verdicts() {
  local milestone="$1"
  local ev_dir="$2"
  python3 - "$milestone" "$ev_dir" <<'PY' || fail "M1 verdict validation failed for $milestone"
import glob, json, os, sys

milestone = sys.argv[1]
ev_dir = sys.argv[2]
if os.path.islink(ev_dir):
    print(f"FAIL: symlinked evidence directory is forbidden ('{ev_dir}')", file=sys.stderr)
    sys.exit(1)
ev_real = os.path.realpath(ev_dir)

if not os.path.isdir(ev_real):
    print(f"FAIL: missing evidence directory {ev_dir}", file=sys.stderr)
    sys.exit(1)

expected_groups = {
    "m1a": [
        "01-sandbox-transports",
        "02-delivery-routes",
        "03-operator-auth",
        "04-session-auth",
    ],
    "m1b": [
        "01-subagents-hooks-guidance",
        "02-clear-lineage",
        "03-focus-alerts",
        "04-ts-harness-smoke",
    ],
}[milestone]

actual_json_files = sorted(glob.glob(os.path.join(ev_dir, "*.result.json")))
expected_files = [os.path.join(ev_dir, f"{g}.result.json") for g in expected_groups]

# Reject orphan or symlinked *.result.json files
expected_set = {os.path.realpath(p) for p in expected_files}
for actual in actual_json_files:
    if os.path.islink(actual):
        print(f"FAIL: symlinked verdict file is forbidden: {actual}", file=sys.stderr)
        sys.exit(1)
    if os.path.realpath(actual) not in expected_set:
        print(f"FAIL: orphan verdict file not in expected {milestone} group list: {actual}", file=sys.stderr)
        sys.exit(1)

required_str_keys = [
    "case_id",
    "group",
    "harness",
    "route",
    "scenario",
    "version",
    "sandbox_mode",
    "permission_mode",
    "status",
    "evidence_file",
]
allowed_statuses = {
    "pass",
    "fallback_verified",
    "known_limitation_signed_off",
    "candidate_failed",
}
limitation_scenarios = {
    "tmux-send-keys",
    "cmux-terminal-send",
    "launchctl",
    "focus-denied",
}

seen_case_ids = set()
by_group = {}

for group, path in zip(expected_groups, expected_files):
    if os.path.islink(path):
        print(f"FAIL: symlinked verdict file is forbidden: {path}", file=sys.stderr)
        sys.exit(1)
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        print(f"FAIL: missing or empty verdict file: {path}", file=sys.stderr)
        sys.exit(1)
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list) or not data:
        print(f"FAIL: {path} must contain a non-empty JSON array of case objects", file=sys.stderr)
        sys.exit(1)

    records = []
    for idx, rec in enumerate(data):
        if not isinstance(rec, dict):
            print(f"FAIL: {path}[{idx}] must be a JSON object", file=sys.stderr)
            sys.exit(1)
        for k in required_str_keys:
            v = rec.get(k)
            if not isinstance(v, str) or not v.strip():
                print(f"FAIL: {path}[{idx}] requires non-empty string field '{k}'", file=sys.stderr)
                sys.exit(1)
        if rec["group"] != group:
            print(f"FAIL: {path}[{idx}] group '{rec['group']}' does not match expected '{group}'", file=sys.stderr)
            sys.exit(1)
        cid = rec["case_id"]
        if cid in seen_case_ids:
            print(f"FAIL: duplicate case_id '{cid}' in {path}", file=sys.stderr)
            sys.exit(1)
        seen_case_ids.add(cid)

        status = rec["status"]
        if status not in allowed_statuses:
            print(f"FAIL: {cid} has non-passing status '{status}'", file=sys.stderr)
            sys.exit(1)
        if status == "fallback_verified":
            fb = rec.get("fallback_tested")
            notes = rec.get("notes")
            if not isinstance(fb, str) or not fb.strip():
                print(f"FAIL: {cid} has status 'fallback_verified' without non-empty 'fallback_tested'", file=sys.stderr)
                sys.exit(1)
            if not isinstance(notes, str) or not notes.strip():
                print(f"FAIL: {cid} has status 'fallback_verified' without passing demonstration in 'notes'", file=sys.stderr)
                sys.exit(1)
        if status == "known_limitation_signed_off":
            if rec["scenario"] not in limitation_scenarios:
                print(f"FAIL: {cid} cannot use 'known_limitation_signed_off' for scenario '{rec['scenario']}'", file=sys.stderr)
                sys.exit(1)
            note = rec.get("signoff_note")
            if not isinstance(note, str) or not note.strip():
                print(f"FAIL: {cid} has 'known_limitation_signed_off' without non-empty 'signoff_note'", file=sys.stderr)
                sys.exit(1)

        ev_path = rec["evidence_file"]
        expected_ev_raw = os.path.join(ev_dir, f"{group}.md")
        if os.path.islink(ev_path) or os.path.islink(expected_ev_raw):
            print(
                f"FAIL: {cid} symlinked evidence_file is forbidden ('{ev_path}' / '{expected_ev_raw}')",
                file=sys.stderr,
            )
            sys.exit(1)
        if not os.path.isfile(ev_path) or os.path.getsize(ev_path) == 0:
            print(f"FAIL: {cid} references missing or empty evidence_file '{ev_path}'", file=sys.stderr)
            sys.exit(1)
        expected_ev = os.path.realpath(expected_ev_raw)
        ev_file_real = os.path.realpath(ev_path)
        if os.path.commonpath([ev_real, ev_file_real]) != ev_real or not ev_file_real.endswith((".md", ".log")):
            print(f"FAIL: {cid} evidence_file '{ev_path}' must be a .md/.log file inside {ev_dir}", file=sys.stderr)
            sys.exit(1)
        if ev_file_real != expected_ev:
            print(
                f"FAIL: {cid} evidence_file '{ev_path}' must match group evidence '{os.path.join(ev_dir, f'{group}.md')}'",
                file=sys.stderr,
            )
            sys.exit(1)

        records.append(rec)
    by_group[group] = records

def has_passing(recs, **preds):
    for r in recs:
        if r["status"] not in {"pass", "fallback_verified"}:
            continue
        if all(r.get(k) == v for k, v in preds.items()):
            return True
    return False

def has_strict_pass(recs, **preds):
    for r in recs:
        if r["status"] != "pass":
            continue
        if all(r.get(k) == v for k, v in preds.items()):
            return True
    return False

def has_status_in(recs, statuses, **preds):
    for r in recs:
        if r["status"] not in statuses:
            continue
        if all(r.get(k) == v for k, v in preds.items()):
            return True
    return False

if milestone == "m1a":
    g1 = by_group["01-sandbox-transports"]
    for h in ("claude", "codex", "agy"):
        if not has_passing(g1, harness=h):
            print(f"FAIL: M1a 01-sandbox-transports missing passing transport for harness '{h}'", file=sys.stderr)
            sys.exit(1)
    for sm in ("default", "workspace-write", "danger-full-access"):
        if not has_passing(g1, harness="codex", sandbox_mode=sm):
            print(f"FAIL: M1a 01-sandbox-transports missing passing codex sandbox_mode '{sm}'", file=sys.stderr)
            sys.exit(1)
    if not has_passing(g1, harness="claude", sandbox_mode="default"):
        print("FAIL: M1a 01-sandbox-transports missing passing claude sandbox_mode 'default'", file=sys.stderr)
        sys.exit(1)
    if not has_passing(g1, harness="claude", sandbox_mode="sandbox-enabled"):
        print("FAIL: M1a 01-sandbox-transports missing passing claude sandbox_mode 'sandbox-enabled'", file=sys.stderr)
        sys.exit(1)
    if not has_passing(g1, harness="agy", sandbox_mode="default"):
        print("FAIL: M1a 01-sandbox-transports missing passing agy sandbox_mode 'default'", file=sys.stderr)
        sys.exit(1)
    if not has_passing(g1, harness="agy", sandbox_mode="sandbox"):
        print("FAIL: M1a 01-sandbox-transports missing passing agy sandbox_mode 'sandbox'", file=sys.stderr)
        sys.exit(1)
    if not has_strict_pass(g1, scenario="socket-dir-hygiene"):
        print("FAIL: M1a 01-sandbox-transports missing passing 'socket-dir-hygiene' check", file=sys.stderr)
        sys.exit(1)

    qualified_transports = {
        (r["harness"], r["route"], r["version"], r["sandbox_mode"], r["permission_mode"])
        for r in g1
        if r["status"] in {"pass", "fallback_verified"}
    }

    g2 = by_group["02-delivery-routes"]
    for h in ("claude", "codex", "agy"):
        if not has_passing(g2, harness=h):
            print(f"FAIL: M1a 02-delivery-routes missing passing delivery verdict for harness '{h}'", file=sys.stderr)
            sys.exit(1)
    # Hard Claude idle delivery stop rule: must be a real native push/idle-wake route, NEVER inbox-only/poll
    claude_push_routes = {"raw-inbox-socket", "in-session-plugin"}
    codex_push_routes = {"codex-queue-cli", "app-server-queue"}
    agy_push_routes = {"agentapi-send-message"}
    candidate_statuses = {"pass", "fallback_verified", "candidate_failed"}
    for route in ("raw-inbox-socket", "in-session-plugin"):
        if not has_status_in(
            g2,
            candidate_statuses,
            harness="claude",
            route=route,
            scenario="idle-delivery-no-human-input",
        ):
            print(
                f"FAIL: M1a 02-delivery-routes missing head-to-head claude candidate record for route '{route}' on scenario 'idle-delivery-no-human-input'",
                file=sys.stderr,
            )
            sys.exit(1)
    for route in ("app-server-queue", "codex-queue-cli"):
        if not has_status_in(
            g2,
            candidate_statuses,
            harness="codex",
            route=route,
            scenario="idle-delivery-no-human-input",
        ):
            print(
                f"FAIL: M1a 02-delivery-routes missing head-to-head codex route record for route '{route}' on scenario 'idle-delivery-no-human-input'",
                file=sys.stderr,
            )
            sys.exit(1)
    if not any(
        r["status"] == "pass"
        and r["harness"] == "claude"
        and r["scenario"] == "idle-delivery-no-human-input"
        and r["route"] in claude_push_routes
        for r in g2
    ):
        print(
            "FAIL: M1a STOP RULE — no Claude push route (raw-inbox-socket | in-session-plugin) achieved status='pass' for scenario='idle-delivery-no-human-input'",
            file=sys.stderr,
        )
        sys.exit(1)
    if not any(
        r["status"] == "pass"
        and r["harness"] == "codex"
        and r["scenario"] == "idle-delivery-no-human-input"
        and r["route"] in codex_push_routes
        for r in g2
    ):
        print(
            "FAIL: M1a 02-delivery-routes missing status='pass' for codex push route (codex-queue-cli | app-server-queue) on 'idle-delivery-no-human-input'",
            file=sys.stderr,
        )
        sys.exit(1)
    if not any(
        r["status"] in {"pass", "fallback_verified"}
        and r["harness"] == "agy"
        and r["scenario"] == "idle-delivery-no-human-input"
        and r["route"] in agy_push_routes
        for r in g2
    ):
        print(
            "FAIL: M1a 02-delivery-routes missing passing agy native delivery route (agentapi-send-message) on 'idle-delivery-no-human-input'",
            file=sys.stderr,
        )
        sys.exit(1)
    if not any(
        r["status"] in {"pass", "fallback_verified"}
        and r["harness"] == "agy"
        and r["route"] == "preinvocation-inject-steps"
        for r in g2
    ):
        print(
            "FAIL: M1a 02-delivery-routes missing passing agy route 'preinvocation-inject-steps'",
            file=sys.stderr,
        )
        sys.exit(1)

    g3 = by_group["03-operator-auth"]
    for h in ("claude", "codex", "agy"):
        if not has_passing(g3, harness=h, scenario="isolation-audit"):
            print(f"FAIL: M1a 03-operator-auth missing passing 'isolation-audit' for '{h}'", file=sys.stderr)
            sys.exit(1)
    for h, sm in (
        ("claude", "default"),
        ("claude", "sandbox-enabled"),
        ("codex", "default"),
        ("codex", "workspace-write"),
        ("codex", "danger-full-access"),
        ("agy", "default"),
        ("agy", "sandbox"),
    ):
        if not has_passing(g3, harness=h, scenario="isolation-audit", sandbox_mode=sm):
            print(
                f"FAIL: M1a 03-operator-auth missing passing 'isolation-audit' for harness '{h}' sandbox_mode '{sm}'",
                file=sys.stderr,
            )
            sys.exit(1)
    for pm in ("default", "dangerously-skip-permissions"):
        if not has_passing(
            g3,
            harness="agy",
            scenario="isolation-audit",
            sandbox_mode="sandbox",
            permission_mode=pm,
        ):
            print(
                f"FAIL: M1a 03-operator-auth missing passing 'isolation-audit' for harness 'agy' sandbox_mode 'sandbox' permission_mode '{pm}'",
                file=sys.stderr,
            )
            sys.exit(1)
    if not has_strict_pass(g3, scenario="env-stripped-agent-shell"):
        print("FAIL: M1a 03-operator-auth missing passing 'env-stripped-agent-shell' check", file=sys.stderr)
        sys.exit(1)
    for h in ("claude", "codex"):
        if not has_passing(g3, harness=h, scenario="human-input-signal"):
            print(
                f"FAIL: M1a 03-operator-auth missing passing 'human-input-signal' for '{h}'",
                file=sys.stderr,
            )
            sys.exit(1)
    if not has_strict_pass(g3, scenario="ppid-1-detached"):
        print("FAIL: M1a 03-operator-auth missing passing 'ppid-1-detached' rejection check", file=sys.stderr)
        sys.exit(1)
    for lim in ("launchctl", "tmux-send-keys", "cmux-terminal-send"):
        if not has_status_in(g3, {"pass", "known_limitation_signed_off"}, scenario=lim):
            print(f"FAIL: M1a 03-operator-auth missing pass/known_limitation_signed_off for '{lim}'", file=sys.stderr)
            sys.exit(1)
    for req_s in ("bang-escape-distinguishability", "brb-foreground-blocking"):
        if not has_passing(g3, scenario=req_s):
            print(f"FAIL: M1a 03-operator-auth missing passing verdict for '{req_s}'", file=sys.stderr)
            sys.exit(1)

    qualified_isolations = {
        (r["harness"], r["version"], r["sandbox_mode"], r["permission_mode"])
        for r in g3
        if r["status"] in {"pass", "fallback_verified"} and r["scenario"] == "isolation-audit"
    }

    g4 = by_group["04-session-auth"]
    for h in ("claude", "codex"):
        matching = [
            r
            for r in g4
            if r["status"] == "pass"
            and r["harness"] == h
            and r["scenario"] == "joint-transport-sibling-auth"
        ]
        if not matching:
            print(f"FAIL: M1a 04-session-auth missing passing 'joint-transport-sibling-auth' for '{h}'", file=sys.stderr)
            sys.exit(1)
    for h, sm in (
        ("claude", "sandbox-enabled"),
        ("codex", "workspace-write"),
        ("codex", "danger-full-access"),
    ):
        if not has_strict_pass(
            g4,
            harness=h,
            sandbox_mode=sm,
            scenario="joint-transport-sibling-auth",
        ):
            print(
                f"FAIL: M1a 04-session-auth missing strict 'pass' 'joint-transport-sibling-auth' for harness '{h}' sandbox_mode '{sm}'",
                file=sys.stderr,
            )
            sys.exit(1)

    for r in g4:
        if r["status"] not in {"pass", "fallback_verified"} or r["scenario"] != "joint-transport-sibling-auth":
            continue
        t_key = (r["harness"], r["route"], r["version"], r["sandbox_mode"], r["permission_mode"])
        i_key = (r["harness"], r["version"], r["sandbox_mode"], r["permission_mode"])
        if t_key not in qualified_transports:
            print(
                f"FAIL: M1a 04-session-auth case '{r['case_id']}' "
                f"(harness={r['harness']}, route={r['route']}, version={r['version']}, "
                f"sandbox_mode={r['sandbox_mode']}, permission_mode={r['permission_mode']}) "
                f"does not match any qualified transport in 01-sandbox-transports",
                file=sys.stderr,
            )
            sys.exit(1)
        if i_key not in qualified_isolations:
            print(
                f"FAIL: M1a 04-session-auth case '{r['case_id']}' "
                f"(harness={r['harness']}, route={r['route']}, version={r['version']}, "
                f"sandbox_mode={r['sandbox_mode']}, permission_mode={r['permission_mode']}) "
                f"does not match any qualified isolation-audit in 03-operator-auth",
                file=sys.stderr,
            )
            sys.exit(1)

elif milestone == "m1b":
    all_six = ("claude", "codex", "agy", "pi", "omp", "opencode")
    g1 = by_group["01-subagents-hooks-guidance"]
    for h in all_six:
        if not has_passing(g1, harness=h):
            print(f"FAIL: M1b 01-subagents-hooks-guidance missing passing verdict for '{h}'", file=sys.stderr)
            sys.exit(1)
    if not has_strict_pass(g1, scenario="guidance-with-or-before-first-mail"):
        print("FAIL: M1b 01-subagents-hooks-guidance missing passing 'guidance-with-or-before-first-mail'", file=sys.stderr)
        sys.exit(1)

    g2 = by_group["02-clear-lineage"]
    for h in all_six:
        if not has_passing(g2, harness=h):
            print(f"FAIL: M1b 02-clear-lineage missing passing verdict for '{h}'", file=sys.stderr)
            sys.exit(1)

    g3 = by_group["03-focus-alerts"]
    if not has_passing(g3, harness="macos-focus", scenario="focus-allowed"):
        print("FAIL: M1b 03-focus-alerts missing passing 'focus-allowed' observation", file=sys.stderr)
        sys.exit(1)
    if not has_status_in(g3, {"pass", "fallback_verified", "known_limitation_signed_off"}, harness="macos-focus", scenario="focus-denied"):
        print("FAIL: M1b 03-focus-alerts missing 'focus-denied' observation", file=sys.stderr)
        sys.exit(1)

    g4 = by_group["04-ts-harness-smoke"]
    for h in ("pi", "omp", "opencode"):
        if not has_passing(g4, harness=h, scenario="idle-visible-delivery"):
            print(f"FAIL: M1b 04-ts-harness-smoke missing passing 'idle-visible-delivery' for '{h}'", file=sys.stderr)
            sys.exit(1)
PY
}

# Validates structured live-test JSON verdicts for M2a..M7d (preventing "LIVE TEST FAILED" logs passing).
validate_live_results_json() {
  local json_path="$1"
  local ev_dir="$2"
  local min_cases="${3:-1}"
  require_nonempty_file "$json_path"
  python3 - "$json_path" "$ev_dir" "$min_cases" <<'PY' || fail "live-test verdict check failed for $json_path"
import json, os, sys

path, ev_dir, min_cases = sys.argv[1], sys.argv[2], int(sys.argv[3])
ev_real = os.path.realpath(ev_dir)
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)
if not isinstance(data, list) or len(data) < min_cases:
    print(f"FAIL: {path} must contain at least {min_cases} structured live-test case(s)", file=sys.stderr)
    sys.exit(1)

seen = set()
for idx, rec in enumerate(data):
    if not isinstance(rec, dict):
        print(f"FAIL: {path}[{idx}] must be an object", file=sys.stderr)
        sys.exit(1)
    for k in ("case_id", "version", "status", "evidence_file"):
        v = rec.get(k)
        if not isinstance(v, str) or not v.strip():
            print(f"FAIL: {path}[{idx}] requires non-empty string '{k}'", file=sys.stderr)
            sys.exit(1)
    if rec["case_id"] in seen:
        print(f"FAIL: duplicate case_id '{rec['case_id']}' in {path}", file=sys.stderr)
        sys.exit(1)
    seen.add(rec["case_id"])
    if rec["status"] != "pass":
        print(f"FAIL: live case '{rec['case_id']}' in {path} has status '{rec['status']}' (expected 'pass')", file=sys.stderr)
        sys.exit(1)
    ev = rec["evidence_file"]
    if not os.path.isfile(ev) or os.path.getsize(ev) == 0:
        print(f"FAIL: live case '{rec['case_id']}' references missing/empty evidence_file '{ev}'", file=sys.stderr)
        sys.exit(1)
    ev_file_real = os.path.realpath(ev)
    if os.path.commonpath([ev_real, ev_file_real]) != ev_real or not ev_file_real.endswith((".md", ".log")):
        print(f"FAIL: live case '{rec['case_id']}' evidence_file '{ev}' must be a .md/.log file inside {ev_dir}", file=sys.stderr)
        sys.exit(1)
PY
}

check_m0() {
  echo "==> [M0] Continuity files, ADRs, SPEC SHA-256 & split milestone dossiers"
  for required in \
    AGENTS.md \
    CLAUDE.md \
    docs/SPEC.md \
    docs/STATUS.md \
    docs/ARCHITECTURE.md \
    docs/RESEARCH_NOTES.md \
    docs/adr/README.md \
    docs/milestones/M0-foundation.md \
    docs/milestones/M1a-go-no-go-probes.md \
    docs/milestones/M1b-remaining-probes.md \
    docs/milestones/M2a-minimal-claude-codex.md \
    docs/milestones/M2b-full-core-events-notifier.md \
    docs/milestones/M3-hosts-and-restarts.md \
    docs/milestones/M4-alerts-and-watch.md \
    docs/milestones/M5-agy-pi-omp-opencode.md \
    docs/milestones/M6-packaging-doctor-otel.md \
    docs/milestones/M7-cross-platform-federation.md; do
    require_nonempty_file "$required"
  done

  for adr in 0001 0002 0003 0004; do
    require_accepted_adr "$adr"
  done

  local actual_sha
  actual_sha="$(shasum -a 256 docs/SPEC.md | awk '{print $1}')"
  [[ "$actual_sha" == "$SPEC_EXPECTED_SHA256" ]] \
    || fail "docs/SPEC.md SHA-256 mismatch: got $actual_sha, expected $SPEC_EXPECTED_SHA256"

  echo "==> [M0] Evidence path-redaction check"
  check_evidence_redacted

  echo "==> [M0] cargo fmt --check"
  cargo fmt --all -- --check

  echo "==> [M0] cargo clippy --workspace --all-targets -- -D warnings"
  cargo clippy --workspace --all-targets -- -D warnings

  echo "==> [M0] cargo test --workspace (executed, 0 ignored)"
  local ws_out
  ws_out="$(cargo test -q --workspace 2>&1)" || {
    echo "$ws_out" >&2
    fail "cargo test --workspace failed"
  }
  TEST_OUT="$ws_out" python3 - <<'PY' || fail "workspace test summary check failed"
import os, re, sys
text = os.environ["TEST_OUT"]
matches = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", text)
if not matches:
    print("FAIL: no workspace cargo test summary found", file=sys.stderr)
    sys.exit(1)
passed = sum(int(p) for p, _, _ in matches)
failed = sum(int(f) for _, f, _ in matches)
ignored = sum(int(i) for _, _, i in matches)
if failed > 0 or ignored > 0 or passed < 20:
    print(f"FAIL: workspace tests had passed={passed}, failed={failed}, ignored={ignored} (expected >=20 passed, 0 failed, 0 ignored)", file=sys.stderr)
    sys.exit(1)
PY
  require_executed_tests callyard-protocol "" 16 "callyard-protocol"
  require_executed_tests callyard-cli "" 4 "callyard-cli"

  echo "==> [M0] Embedded --doc smoke check & closed-pipe safety"
  cargo build -q -p callyard-cli
  ./target/debug/callyard --doc | grep -q "Callyard Protocol Reference"
  ./target/debug/callyard --doc type:2 | grep -q 'callyard reply <id>'
  ./target/debug/callyard --doc brb | grep -q 'callyard brb --status <id>'
  ./target/debug/callyard --doc security | grep -q 'dangerously-skip-guardrails'
  python3 - <<'PY' || fail "closed-pipe --doc safety check failed"
import subprocess, sys
p = subprocess.Popen(["./target/debug/callyard", "--doc"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
p.stdout.close()
_, err = p.communicate(timeout=5)
if p.returncode != 0 or err:
    print(f"FAIL: closed-pipe --doc exited {p.returncode} with stderr={err!r}", file=sys.stderr)
    sys.exit(1)
PY
}

check_m1a() {
  echo "==> [M1a] Go/no-go empirical probes, strict JSON matrix & ACCEPTED ADRs 0005..0008"
  for adr in 0005 0006 0007 0008; do
    require_accepted_adr "$adr"
  done
  require_executable_probes "probes/m1a" 01-sandbox-transports.py 02-delivery-routes.py 03-operator-auth.py 04-session-auth.py
  validate_m1_verdicts "m1a" "docs/evidence/M1a"
  check_evidence_redacted
}

check_m1b() {
  echo "==> [M1b] Remaining empirical probes, TS smoke tests & ACCEPTED ADRs 0009..0011"
  for adr in 0009 0010 0011; do
    require_accepted_adr "$adr"
  done
  require_executable_probes "probes/m1b"
  validate_m1_verdicts "m1b" "docs/evidence/M1b"
  check_evidence_redacted
}

check_m2a() {
  echo "==> [M2a] Minimal core, executed fake-adapter tests, compiled Claude/Codex adapters & live verdicts"
  require_rust_module "crates/callyard-harnesses/src/claude" "Claude harness adapter"
  require_rust_module "crates/callyard-harnesses/src/codex" "Codex harness adapter"
  require_executed_tests callyard-store "" 1 "callyard-store"
  require_executed_tests callyard-harnesses "claude" 1 "callyard-harnesses::claude"
  require_executed_tests callyard-harnesses "codex" 1 "callyard-harnesses::codex"
  require_executed_tests callyard-daemon "m2a_crash_" 1 "callyard-daemon::m2a_crash_"
  require_executed_tests callyard-daemon "m2a_idempotency_" 1 "callyard-daemon::m2a_idempotency_"
  require_executed_tests callyard-daemon "m2a_yolo_" 1 "callyard-daemon::m2a_yolo_"
  require_executed_tests callyard-daemon "m2a_retention_" 1 "callyard-daemon::m2a_retention_"
  require_executed_tests callyard-daemon "m2a_inbox_" 1 "callyard-daemon::m2a_inbox_"
  validate_live_results_json "docs/evidence/M2a/live-results.json" "docs/evidence/M2a" 2
  check_evidence_redacted
}

check_m2b() {
  echo "==> [M2b] Full core, join events, pause barrier, safe event commands, minimal Swift notifier & live verdicts"
  require_nonempty_file "adapters/swift-notifier/Package.swift"
  if [[ "$(uname -s)" == "Darwin" ]]; then
    (cd adapters/swift-notifier && swift build)
  fi
  require_executed_tests callyard-notify "" 1 "callyard-notify"
  require_executed_tests callyard-daemon "m2b_join_event_" 1 "callyard-daemon::m2b_join_event_"
  require_executed_tests callyard-daemon "m2b_pause_" 1 "callyard-daemon::m2b_pause_"
  require_executed_tests callyard-daemon "m2b_acl_" 1 "callyard-daemon::m2b_acl_"
  require_executed_tests callyard-daemon "m2b_tombstone_" 1 "callyard-daemon::m2b_tombstone_"
  require_executed_tests callyard-daemon "m2b_execve_" 1 "callyard-daemon::m2b_execve_"
  validate_live_results_json "docs/evidence/M2b/live-results.json" "docs/evidence/M2b" 3
  check_evidence_redacted
}

check_m3() {
  echo "==> [M3] Terminal hosts (cmux2, tmux, plain), minimal launchd, restarts & brb"
  require_rust_module "crates/callyard-hosts/src/cmux2" "cmux2 host adapter"
  require_rust_module "crates/callyard-hosts/src/tmux" "tmux host adapter"
  require_rust_module "crates/callyard-hosts/src/plain" "plain host adapter"
  require_executed_tests callyard-hosts "" 3 "callyard-hosts"
  require_executed_tests callyard-daemon "m3_brb_" 1 "callyard-daemon::m3_brb_"
  validate_live_results_json "docs/evidence/M3/live-results.json" "docs/evidence/M3" 2
  check_evidence_redacted
}

check_m4() {
  echo "==> [M4] Full Swift notifier, watch panel, DND overlap & request_obligations (owed)"
  require_nonempty_file "adapters/swift-notifier/Package.swift"
  if [[ "$(uname -s)" == "Darwin" ]]; then
    (cd adapters/swift-notifier && swift build)
  fi
  require_executed_tests callyard-notify "" 2 "callyard-notify"
  require_executed_tests callyard-watch "" 1 "callyard-watch"
  require_executed_tests callyard-daemon "m4_dnd_" 1 "callyard-daemon::m4_dnd_"
  require_executed_tests callyard-daemon "m4_owed_" 1 "callyard-daemon::m4_owed_"
  validate_live_results_json "docs/evidence/M4/live-results.json" "docs/evidence/M4" 2
  check_evidence_redacted
}

check_m5() {
  echo "==> [M5] agy plugin, pi/omp/opencode TS adapters (tsc + bun test) & 6-harness matrix"
  require_nonempty_file "adapters/agy-plugin/hooks.json"
  require_nonempty_file "adapters/agy-plugin/skills/callyard/SKILL.md"
  require_nonempty_file "adapters/agy-plugin/sidecars/callyard-bridge/sidecar.json"
  for ext in adapters/pi-extension adapters/omp-extension adapters/opencode-plugin; do
    require_nonempty_file "$ext/package.json"
    require_nonempty_file "$ext/tsconfig.json"
    (cd "$ext" && bunx tsc --noEmit && bun test)
  done
  for mod in agy pi omp opencode; do
    require_rust_module "crates/callyard-harnesses/src/${mod}" "${mod} harness adapter"
    require_executed_tests callyard-harnesses "$mod" 1 "callyard-harnesses::${mod}"
  done
  validate_live_results_json "docs/evidence/M5/live-results.json" "docs/evidence/M5" 4
  check_evidence_redacted
}

check_m6() {
  echo "==> [M6] Full installer, self-check, doctor, interrupted migration, retention & OTel"
  require_executed_tests callyard-telemetry "m6_telemetry_redact_" 1 "callyard-telemetry::m6_telemetry_redact_"
  require_executed_tests callyard-cli "m6_install_" 1 "callyard-cli::m6_install_"
  require_executed_tests callyard-cli "m6_uninstall_" 1 "callyard-cli::m6_uninstall_"
  require_executed_tests callyard-cli "m6_doctor_" 1 "callyard-cli::m6_doctor_"
  require_executed_tests callyard-daemon "m6_migration_" 1 "callyard-daemon::m6_migration_"
  require_executed_tests callyard-daemon "m6_retention_" 1 "callyard-daemon::m6_retention_"
  validate_live_results_json "docs/evidence/M6/live-results.json" "docs/evidence/M6" 2
  check_evidence_redacted
}

check_m7a() {
  echo "==> [M7a] Linux platform support and evidence"
  require_executed_tests callyard-daemon "m7a_linux_" 1 "callyard-daemon::m7a_linux_"
  validate_live_results_json "docs/evidence/M7/m7a.result.json" "docs/evidence/M7" 1
  check_evidence_redacted
}

check_m7b() {
  echo "==> [M7b] LAN encrypted paired bridge and evidence"
  require_executed_tests callyard-bridge "m7b_lan_" 1 "callyard-bridge::m7b_lan_"
  validate_live_results_json "docs/evidence/M7/m7b.result.json" "docs/evidence/M7" 1
  check_evidence_redacted
}

check_m7c() {
  echo "==> [M7c] Windows platform support and evidence"
  require_executed_tests callyard-daemon "m7c_windows_" 1 "callyard-daemon::m7c_windows_"
  validate_live_results_json "docs/evidence/M7/m7c.result.json" "docs/evidence/M7" 1
  check_evidence_redacted
}

check_m7d() {
  echo "==> [M7d] A2A Internet bridge and evidence"
  require_executed_tests callyard-bridge "m7d_a2a_" 1 "callyard-bridge::m7d_a2a_"
  validate_live_results_json "docs/evidence/M7/m7d.result.json" "docs/evidence/M7" 1
  check_evidence_redacted
}

echo "==> Callyard verification gate for milestone: ${1:-m0.3}"
MILESTONE="${1:-m0.3}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

case "$MILESTONE" in
  m0|m0.1|m0.2|m0.3)
    check_m0
    ;;
  m1a)
    check_m0; check_m1a
    ;;
  m1b)
    check_m0; check_m1a; check_m1b
    ;;
  m2a)
    check_m0; check_m1a; check_m1b; check_m2a
    ;;
  m2b)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b
    ;;
  m3)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3
    ;;
  m4)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4
    ;;
  m5)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m5
    ;;
  m6)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m5; check_m6
    ;;
  m7a)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m5; check_m6; check_m7a
    ;;
  m7b)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m5; check_m6; check_m7a; check_m7b
    ;;
  m7c)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m5; check_m6; check_m7a; check_m7b; check_m7c
    ;;
  m7d)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m5; check_m6; check_m7a; check_m7b; check_m7c; check_m7d
    ;;
  *)
    fail "unknown milestone '$MILESTONE'"
    ;;
esac

echo "==> ${MILESTONE} gate checks passed."
