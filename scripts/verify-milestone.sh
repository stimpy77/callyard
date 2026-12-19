#!/usr/bin/env bash
set -euo pipefail

MILESTONE="${1:-m0}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Callyard verification gate for milestone: ${MILESTONE}"

echo "==> [1/5] Continuity files check"
for required in AGENTS.md CLAUDE.md docs/SPEC.md docs/STATUS.md docs/ARCHITECTURE.md docs/adr/0001-rust-and-locked-scope.md docs/adr/0002-milestone-continuity-workflow.md; do
  if [[ ! -s "$required" ]]; then
    echo "FAIL: missing or empty required file: $required" >&2
    exit 1
  fi
done

echo "==> [2/5] cargo fmt --check"
cargo fmt --all -- --check

echo "==> [3/5] cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [4/5] cargo test --workspace"
cargo test --workspace

echo "==> [5/5] Embedded --doc smoke check"
cargo run -q -p callyard-cli -- --doc | grep -q "Callyard Protocol Reference"
cargo run -q -p callyard-cli -- --doc type:2 | grep -q "Type 2 — Request"
cargo run -q -p callyard-cli -- --doc brb | grep -q "callyard reply #<id> ready"

case "$MILESTONE" in
  m0)
    echo "==> M0 gate checks passed."
    ;;
  m1)
    for adr in 0003 0004 0005 0006 0007 0008; do
      if ! ls docs/adr/${adr}-*.md >/dev/null 2>&1; then
        echo "FAIL: missing M1 ADR ${adr}" >&2
        exit 1
      fi
    done
    if [[ ! -d docs/evidence/M1 ]] || [[ -z "$(ls -A docs/evidence/M1 2>/dev/null)" ]]; then
      echo "FAIL: docs/evidence/M1 is empty" >&2
      exit 1
    fi
    echo "==> M1 gate checks passed."
    ;;
  m2|m3|m4|m5|m6|m7a|m7b|m7c|m7d)
    if [[ -d adapters/swift-notifier ]] && [[ -f adapters/swift-notifier/Package.swift ]]; then
      echo "==> Checking Swift notifier package"
      (cd adapters/swift-notifier && swift build)
    fi
    for ext in adapters/pi-extension adapters/omp-extension adapters/opencode-plugin; do
      if [[ -f "$ext/package.json" ]]; then
        echo "==> Checking TypeScript adapter: $ext"
        (cd "$ext" && bun test)
      fi
    done
    echo "==> ${MILESTONE} gate checks passed."
    ;;
  *)
    echo "FAIL: unknown milestone '$MILESTONE'" >&2
    exit 1
    ;;
esac
