#!/usr/bin/env bash
set -euo pipefail

MILESTONE="${1:-m0.2}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

require_nonempty_file() {
  local path="$1"
  [[ -s "$path" ]] || fail "missing or empty required file: $path"
}

require_glob_nonempty() {
  local pattern="$1"
  local label="${2:-$pattern}"
  local matched=0
  shopt -s nullglob
  for f in $pattern; do
    if [[ -s "$f" ]]; then
      matched=1
      break
    fi
  done
  shopt -u nullglob
  [[ "$matched" -eq 1 ]] || fail "missing non-empty file matching: $label"
}

require_crate_min_tests() {
  local crate="$1"
  local min_tests="$2"
  local count
  count="$(cargo test -q -p "$crate" -- --list 2>/dev/null | grep -c ': test$' || true)"
  [[ "$count" -ge "$min_tests" ]] || fail "crate '$crate' has $count tests (requires at least $min_tests)"
}

require_crate_test_matching() {
  local crate="$1"
  local regex="$2"
  local desc="${3:-$regex}"
  cargo test -q -p "$crate" -- --list 2>/dev/null | grep -Eq "$regex" \
    || fail "crate '$crate' is missing required test matching '$desc'"
}

# Validates machine-readable probe verdict JSON files (single object or array of objects).
# Fails on missing file, invalid JSON, missing schema fields, missing evidence_file,
# or any status other than "pass" or "fallback_verified".
require_probe_verdict_json() {
  local json_path="$1"
  require_nonempty_file "$json_path"
  python3 - "$json_path" <<'PY' || fail "probe verdict check failed for $json_path"
import json, os, sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

records = data if isinstance(data, list) else [data]
if not records:
    print(f"FAIL: empty verdict list in {path}", file=sys.stderr)
    sys.exit(1)

required = {"probe_id", "harness", "version", "sandbox_mode", "permission_mode", "status", "evidence_file"}
allowed_passing = {"pass", "fallback_verified"}

for idx, rec in enumerate(records):
    if not isinstance(rec, dict):
        print(f"FAIL: record {idx} in {path} is not a JSON object", file=sys.stderr)
        sys.exit(1)
    missing = required - set(rec.keys())
    if missing:
        print(f"FAIL: record {idx} in {path} missing keys: {sorted(missing)}", file=sys.stderr)
        sys.exit(1)
    status = rec["status"]
    if status not in allowed_passing:
        print(f"FAIL: probe {rec['probe_id']} ({rec['harness']}) has non-passing status '{status}'", file=sys.stderr)
        sys.exit(1)
    ev = rec["evidence_file"]
    if not ev or not os.path.isfile(ev) or os.path.getsize(ev) == 0:
        print(f"FAIL: probe {rec['probe_id']} references missing/empty evidence_file '{ev}'", file=sys.stderr)
        sys.exit(1)
PY
}

check_m0() {
  echo "==> [M0] Continuity files, ADRs & split milestone dossiers"
  for required in \
    AGENTS.md \
    CLAUDE.md \
    docs/SPEC.md \
    docs/STATUS.md \
    docs/ARCHITECTURE.md \
    docs/RESEARCH_NOTES.md \
    docs/adr/README.md \
    docs/adr/0001-rust-and-locked-scope.md \
    docs/adr/0002-milestone-continuity-workflow.md \
    docs/adr/0003-bare-short-ids-in-commands.md \
    docs/adr/0004-broker-contracts-threat-model-and-brb-semantics.md \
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

  echo "==> [M0] cargo fmt --check"
  cargo fmt --all -- --check

  echo "==> [M0] cargo clippy --workspace --all-targets -- -D warnings"
  cargo clippy --workspace --all-targets -- -D warnings

  echo "==> [M0] cargo test --workspace"
  cargo test --workspace
  require_crate_min_tests callyard-protocol 16
  require_crate_min_tests callyard-cli 4

  echo "==> [M0] Embedded --doc smoke check (bare IDs per ADR-0003)"
  cargo run -q -p callyard-cli -- --doc | grep -q "Callyard Protocol Reference"
  cargo run -q -p callyard-cli -- --doc type:2 | grep -q 'callyard reply <id>'
  cargo run -q -p callyard-cli -- --doc brb | grep -q 'callyard reply <id> ready --note'
  cargo run -q -p callyard-cli -- --doc security | grep -q 'dangerously-skip-guardrails'
}

check_m1a() {
  echo "==> [M1a] Go/no-go empirical probes, JSON verdicts & ADRs 0005..0008"
  for adr in 0005 0006 0007 0008; do
    require_glob_nonempty "docs/adr/${adr}-*.md" "M1a ADR ${adr}"
  done
  require_glob_nonempty "probes/m1a/*.sh probes/m1a/*.rs probes/m1a/*.ts probes/m1a/*.py" "rerunnable probe scripts in probes/m1a/"
  for probe in \
    01-sandbox-transports \
    02-delivery-routes \
    03-operator-auth \
    04-session-auth; do
    require_probe_verdict_json "docs/evidence/M1a/${probe}.result.json"
  done
}

check_m1b() {
  echo "==> [M1b] Remaining empirical probes, TS smoke tests, JSON verdicts & ADRs 0009..0011"
  for adr in 0009 0010 0011; do
    require_glob_nonempty "docs/adr/${adr}-*.md" "M1b ADR ${adr}"
  done
  require_glob_nonempty "probes/m1b/*.sh probes/m1b/*.rs probes/m1b/*.ts probes/m1b/*.py probes/m1b/*" "rerunnable probe scripts in probes/m1b/"
  for probe in \
    01-subagents-hooks-guidance \
    02-clear-lineage \
    03-focus-alerts \
    04-ts-harness-smoke; do
    require_probe_verdict_json "docs/evidence/M1b/${probe}.result.json"
  done
}

check_m2a() {
  echo "==> [M2a] Minimal core, fake-adapter failure suite, dev installer & Claude<->Codex"
  require_glob_nonempty "docs/evidence/M2a/*" "M2a interactive Claude<->Codex evidence"
  require_glob_nonempty "crates/callyard-harnesses/src/claude*" "Claude harness adapter module"
  require_glob_nonempty "crates/callyard-harnesses/src/codex*" "Codex harness adapter module"
  require_crate_min_tests callyard-store 1
  require_crate_min_tests callyard-daemon 1
  require_crate_min_tests callyard-harnesses 1
  require_crate_test_matching callyard-daemon "crash" "fake-adapter crash-injection test"
  require_crate_test_matching callyard-daemon "idempoten" "client op_id idempotency test"
}

check_m2b() {
  echo "==> [M2b] Full core, fan-out, join events, pause barrier, safe event commands & minimal Swift notifier"
  require_glob_nonempty "docs/evidence/M2b/*" "M2b >=3-root interactive evidence"
  require_nonempty_file "adapters/swift-notifier/Package.swift"
  (cd adapters/swift-notifier && swift build)
  require_crate_min_tests callyard-notify 1
  require_crate_test_matching callyard-daemon "join_event" "atomic join event test"
  require_crate_test_matching callyard-daemon "pause" "pause dispatch-barrier test"
  require_crate_test_matching callyard-daemon "acl" "3-root per-principal ACL isolation test"
  require_crate_test_matching callyard-daemon "tombstone|short_id" "unified short-ID tombstone test"
  require_crate_test_matching callyard-daemon "execve|event_cmd" "non-shell event command test"
}

check_m3() {
  echo "==> [M3] Terminal hosts (cmux2, tmux, plain), minimal launchd, restarts & brb"
  require_glob_nonempty "docs/evidence/M3/*" "M3 host/restart/reboot evidence"
  require_glob_nonempty "crates/callyard-hosts/src/cmux2*" "cmux2 host adapter module"
  require_glob_nonempty "crates/callyard-hosts/src/tmux*" "tmux host adapter module"
  require_glob_nonempty "crates/callyard-hosts/src/plain*" "plain host adapter module"
  require_crate_min_tests callyard-hosts 1
  require_crate_test_matching callyard-daemon "brb" "brb state-machine/race test"
}

check_m4() {
  echo "==> [M4] Full Swift notifier, watch panel, DND overlap & request_obligations (owed)"
  require_glob_nonempty "docs/evidence/M4/*" "M4 alerts/watch/DND/owed evidence"
  require_nonempty_file "adapters/swift-notifier/Package.swift"
  (cd adapters/swift-notifier && swift build)
  require_crate_min_tests callyard-notify 1
  require_crate_min_tests callyard-watch 1
  require_crate_test_matching callyard-daemon "dnd" "DND + pause overlap test"
  require_crate_test_matching callyard-daemon "owed|obligation" "Type-2 request obligation & single-reminder test"
}

check_m5() {
  echo "==> [M5] agy plugin, pi/omp/opencode TS adapters & full 6-harness matrix"
  require_glob_nonempty "docs/evidence/M5/*" "M5 6-harness matrix evidence"
  require_nonempty_file "adapters/agy-plugin/hooks.json"
  require_nonempty_file "adapters/agy-plugin/skills/callyard/SKILL.md"
  require_nonempty_file "adapters/agy-plugin/sidecars/callyard-bridge/sidecar.json"
  for ext in adapters/pi-extension adapters/omp-extension adapters/opencode-plugin; do
    require_nonempty_file "$ext/package.json"
    (cd "$ext" && bun test)
  done
  for mod in agy pi omp opencode; do
    require_glob_nonempty "crates/callyard-harnesses/src/${mod}*" "${mod} harness adapter module"
  done
}

check_m6() {
  echo "==> [M6] Full installer, self-check, doctor, interrupted migration, retention & OTel"
  require_glob_nonempty "docs/evidence/M6/*" "M6 install/doctor/uninstall/OTel evidence"
  require_crate_min_tests callyard-telemetry 1
  require_crate_test_matching callyard-telemetry "redact|allowlist" "OTel field-allowlist & secret redaction test"
  require_crate_test_matching callyard-cli "install|doctor" "install/doctor test in callyard-cli"
}

check_m7a() {
  echo "==> [M7a] Linux platform support and evidence"
  require_glob_nonempty "docs/evidence/M7/m7a*" "M7a Linux verification evidence"
  grep -rqE "SO_PEERCRED|boot_id" crates/ || fail "missing Linux peer-cred/boot_id implementation in crates/"
}

check_m7b() {
  echo "==> [M7b] LAN encrypted paired bridge and evidence"
  require_glob_nonempty "docs/evidence/M7/m7b*" "M7b LAN bridge evidence"
  require_crate_min_tests callyard-bridge 1
  require_crate_test_matching callyard-bridge "lan" "LAN bridge test in callyard-bridge"
}

check_m7c() {
  echo "==> [M7c] Windows platform support and evidence"
  require_glob_nonempty "docs/evidence/M7/m7c*" "M7c Windows verification evidence"
  grep -rqE "named_pipe|target_os = \"windows\"" crates/ || fail "missing Windows IPC implementation in crates/"
}

check_m7d() {
  echo "==> [M7d] A2A Internet bridge and evidence"
  require_glob_nonempty "docs/evidence/M7/m7d*" "M7d A2A bridge evidence"
  require_crate_test_matching callyard-bridge "a2a" "A2A bridge test in callyard-bridge"
}

echo "==> Callyard verification gate for milestone: ${MILESTONE}"

case "$MILESTONE" in
  m0|m0.1|m0.2)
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
