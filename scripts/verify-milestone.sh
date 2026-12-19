#!/usr/bin/env bash
set -euo pipefail

MILESTONE="${1:-m0}"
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

check_m0() {
  echo "==> [M0] Continuity files & ADRs"
  for required in \
    AGENTS.md \
    CLAUDE.md \
    docs/SPEC.md \
    docs/STATUS.md \
    docs/ARCHITECTURE.md \
    docs/RESEARCH_NOTES.md \
    docs/adr/0001-rust-and-locked-scope.md \
    docs/adr/0002-milestone-continuity-workflow.md \
    docs/adr/0003-bare-short-ids-in-commands.md; do
    require_nonempty_file "$required"
  done

  echo "==> [M0] cargo fmt --check"
  cargo fmt --all -- --check

  echo "==> [M0] cargo clippy --workspace --all-targets -- -D warnings"
  cargo clippy --workspace --all-targets -- -D warnings

  echo "==> [M0] cargo test --workspace"
  cargo test --workspace
  require_crate_min_tests callyard-protocol 10
  require_crate_min_tests callyard-cli 4

  echo "==> [M0] Embedded --doc smoke check (bare IDs per ADR-0003)"
  cargo run -q -p callyard-cli -- --doc | grep -q "Callyard Protocol Reference"
  cargo run -q -p callyard-cli -- --doc type:2 | grep -q 'callyard reply <id>'
  cargo run -q -p callyard-cli -- --doc brb | grep -q 'callyard reply <id> ready --note'
}

check_m1() {
  echo "==> [M1] Empirical probes, evidence, and ADRs 0004..0009"
  for adr in 0004 0005 0006 0007 0008 0009; do
    require_glob_nonempty "docs/adr/${adr}-*.md" "M1 ADR ${adr}"
  done
  require_glob_nonempty "probes/*.sh probes/*.rs probes/*.ts probes/*.py probes/*/*" "executable/reproducible probe scripts in probes/"
  for probe in \
    01-sandbox \
    02-delivery \
    03-idle-resume \
    04-operator-auth \
    05-subagents \
    06-hooks-guidance \
    07-clear-lineage \
    08-focus-alerts; do
    require_glob_nonempty "docs/evidence/M1/${probe}*" "M1 evidence for ${probe}"
  done
}

check_m2() {
  echo "==> [M2] Core store, daemon, crash-injection, Claude & Codex adapters, and evidence"
  require_glob_nonempty "docs/evidence/M2/*" "M2 interactive Claude<->Codex evidence"
  require_glob_nonempty "crates/callyard-harnesses/src/claude*" "Claude harness adapter module"
  require_glob_nonempty "crates/callyard-harnesses/src/codex*" "Codex harness adapter module"
  require_crate_min_tests callyard-store 1
  require_crate_min_tests callyard-daemon 1
  require_crate_min_tests callyard-harnesses 1
  require_crate_test_matching callyard-daemon "crash" "daemon crash-injection test"
}

check_m3() {
  echo "==> [M3] Terminal hosts (cmux2, tmux, plain), restarts, brb, and evidence"
  require_glob_nonempty "docs/evidence/M3/*" "M3 host/restart/reboot evidence"
  require_glob_nonempty "crates/callyard-hosts/src/cmux2*" "cmux2 host adapter module"
  require_glob_nonempty "crates/callyard-hosts/src/tmux*" "tmux host adapter module"
  require_glob_nonempty "crates/callyard-hosts/src/plain*" "plain host adapter module"
  require_crate_min_tests callyard-hosts 1
  require_crate_test_matching callyard-daemon "brb" "brb state-machine/race test"
}

check_m4() {
  echo "==> [M4] Swift notifier, watch panel, DND, owed tracker, and evidence"
  require_glob_nonempty "docs/evidence/M4/*" "M4 alerts/watch/DND/owed evidence"
  require_nonempty_file "adapters/swift-notifier/Package.swift"
  (cd adapters/swift-notifier && swift build)
  require_crate_min_tests callyard-notify 1
  require_crate_min_tests callyard-watch 1
  require_crate_test_matching callyard-daemon "dnd" "DND hold/release test"
  require_crate_test_matching callyard-daemon "owed" "open Type-2 request tracker test"
}

check_m5() {
  echo "==> [M5] agy plugin, pi/omp/opencode TS adapters, and 6-harness evidence"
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
  echo "==> [M6] Installer, self-check, doctor, purge, OTel telemetry, and evidence"
  require_glob_nonempty "docs/evidence/M6/*" "M6 install/doctor/uninstall/OTel evidence"
  require_crate_min_tests callyard-telemetry 1
  require_crate_test_matching callyard-telemetry "redact" "OTel body-redaction test"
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
  m0|m0.1)
    check_m0
    ;;
  m1)
    check_m0; check_m1
    ;;
  m2)
    check_m0; check_m1; check_m2
    ;;
  m3)
    check_m0; check_m1; check_m2; check_m3
    ;;
  m4)
    check_m0; check_m1; check_m2; check_m3; check_m4
    ;;
  m5)
    check_m0; check_m1; check_m2; check_m3; check_m4; check_m5
    ;;
  m6)
    check_m0; check_m1; check_m2; check_m3; check_m4; check_m5; check_m6
    ;;
  m7a)
    check_m0; check_m1; check_m2; check_m3; check_m4; check_m5; check_m6; check_m7a
    ;;
  m7b)
    check_m0; check_m1; check_m2; check_m3; check_m4; check_m5; check_m6; check_m7a; check_m7b
    ;;
  m7c)
    check_m0; check_m1; check_m2; check_m3; check_m4; check_m5; check_m6; check_m7a; check_m7b; check_m7c
    ;;
  m7d)
    check_m0; check_m1; check_m2; check_m3; check_m4; check_m5; check_m6; check_m7a; check_m7b; check_m7c; check_m7d
    ;;
  *)
    fail "unknown milestone '$MILESTONE'"
    ;;
esac

echo "==> ${MILESTONE} gate checks passed."
