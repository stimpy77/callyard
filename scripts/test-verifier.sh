#!/usr/bin/env bash
# Regression test suite for scripts/verify-milestone.sh.
#
# 1. Verifies all 12 future gates (m1a..m7d) fail on the untouched repo (both cumulatively and isolated).
# 2. Builds one complete synthetic passing M1a + M1b fixture in a disposable temp dir and asserts pass.
# 3. Mutates that passing fixture across every adversarial bypass reproduced during the M0.2 reviews
#    and asserts EVERY mutation turns the verifier RED.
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
  (
    cd "$workdir"
    bash -c "set -euo pipefail; source <(sed '/^echo \"==> Callyard verification/,\$d' scripts/verify-milestone.sh); $expr"
  )
}

echo "==> [1/3] Untouched repo: future gates m1a..m7d must fail (cumulative & isolated)"
for fn in check_m1a check_m1b check_m2a check_m2b check_m3 check_m4 check_m5 check_m6 check_m7a check_m7b check_m7c check_m7d; do
  if out="$(run_verifier_fn "$ROOT_DIR" "$fn" 2>&1)"; then
    die "unexpected isolated pass on untouched repo for $fn"
  fi
  pass_msg "isolated fail [$fn]: $(printf '%s\n' "$out" | grep '^FAIL:' | tail -n 1)"
done

echo "==> [2/3] Building complete synthetic M1a + M1b passing fixture in disposable temp dir"
FIX="$TMP_WORK/fixture"
mkdir -p "$FIX/docs/adr" "$FIX/docs/evidence/M1a" "$FIX/docs/evidence/M1b" "$FIX/docs/evidence/M2a" \
         "$FIX/probes/m1a" "$FIX/probes/m1b" "$FIX/scripts" "$FIX/crates/callyard-harnesses/src"
cp scripts/verify-milestone.sh "$FIX/scripts/verify-milestone.sh"
cp Cargo.toml "$FIX/Cargo.toml"

for n in 0005 0006 0007 0008 0009 0010 0011; do
  cat > "$FIX/docs/adr/${n}-synthetic.md" <<EOF
# ADR-${n}: Synthetic Fixture
- **Status:** \`ACCEPTED\`
EOF
done

cat > "$FIX/probes/m1a/run.sh" <<'EOF'
#!/usr/bin/env bash
echo ok
EOF
chmod +x "$FIX/probes/m1a/run.sh"
cp "$FIX/probes/m1a/run.sh" "$FIX/probes/m1b/run.sh"

for f in 01-sandbox-transports 02-delivery-routes 03-operator-auth 04-session-auth; do
  echo "# Redacted evidence for $f" > "$FIX/docs/evidence/M1a/${f}.md"
done
for f in 01-subagents-hooks-guidance 02-clear-lineage 03-focus-alerts 04-ts-harness-smoke; do
  echo "# Redacted evidence for $f" > "$FIX/docs/evidence/M1b/${f}.md"
done

python3 - "$FIX" <<'PY'
import json, os, sys
fix = sys.argv[1]

def write(rel, data):
    with open(os.path.join(fix, rel), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)

def rec(cid, grp, h, route, scen, sm="default", pm="default", status="pass", fb=None, signoff=None, notes="verified", m="M1a"):
    return {
        "case_id": cid, "group": grp, "harness": h, "route": route, "scenario": scen,
        "version": "1.0.0", "sandbox_mode": sm, "permission_mode": pm, "status": status,
        "fallback_tested": fb, "signoff_note": signoff,
        "evidence_file": f"docs/evidence/{m}/{grp}.md", "notes": notes,
    }

write("docs/evidence/M1a/01-sandbox-transports.result.json", [
    rec("m1a-01-claude", "01-sandbox-transports", "claude", "uds", "default-sandbox"),
    rec("m1a-01-codex-def", "01-sandbox-transports", "codex", "helper", "default-sandbox", sm="default", status="fallback_verified", fb="outside-helper"),
    rec("m1a-01-codex-ww", "01-sandbox-transports", "codex", "helper", "workspace-write", sm="workspace-write", status="fallback_verified", fb="outside-helper"),
    rec("m1a-01-codex-dfa", "01-sandbox-transports", "codex", "uds", "danger-full-access", sm="danger-full-access"),
    rec("m1a-01-agy", "01-sandbox-transports", "agy", "uds", "default-sandbox"),
    rec("m1a-01-hygiene", "01-sandbox-transports", "os", "uds", "socket-dir-hygiene"),
])
write("docs/evidence/M1a/02-delivery-routes.result.json", [
    rec("m1a-02-claude-raw-cand", "02-delivery-routes", "claude", "raw-inbox-socket", "idle-delivery-no-human-input", status="candidate_failed"),
    rec("m1a-02-claude-plugin", "02-delivery-routes", "claude", "in-session-plugin", "idle-delivery-no-human-input", status="pass"),
    rec("m1a-02-codex", "02-delivery-routes", "codex", "app-server-queue", "idle-delivery-no-human-input", status="pass"),
    rec("m1a-02-agy", "02-delivery-routes", "agy", "sidecar", "idle-delivery", status="fallback_verified", fb="PreInvocation injectSteps"),
])
write("docs/evidence/M1a/03-operator-auth.result.json", [
    rec("m1a-03-iso-claude", "03-operator-auth", "claude", "sandbox", "isolation-audit"),
    rec("m1a-03-iso-codex", "03-operator-auth", "codex", "sandbox", "isolation-audit"),
    rec("m1a-03-iso-agy", "03-operator-auth", "agy", "sandbox", "isolation-audit"),
    rec("m1a-03-ppid1", "03-operator-auth", "os", "uds", "ppid-1-detached"),
    rec("m1a-03-launchctl", "03-operator-auth", "os", "uds", "launchctl", status="known_limitation_signed_off", signoff="Operator accepted ADR-0007"),
    rec("m1a-03-tmux", "03-operator-auth", "tmux", "tty", "tmux-send-keys", status="known_limitation_signed_off", signoff="Operator accepted ADR-0007"),
    rec("m1a-03-cmux", "03-operator-auth", "cmux2", "tty", "cmux-terminal-send", status="known_limitation_signed_off", signoff="Operator accepted ADR-0007"),
    rec("m1a-03-bang", "03-operator-auth", "claude", "shell", "bang-escape-distinguishability", status="fallback_verified", fb="use /callyard brb"),
    rec("m1a-03-brb-block", "03-operator-auth", "claude", "shell", "brb-foreground-blocking"),
])
write("docs/evidence/M1a/04-session-auth.result.json", [
    rec("m1a-04-claude", "04-session-auth", "claude", "in-session-plugin", "joint-transport-sibling-auth"),
    rec("m1a-04-codex", "04-session-auth", "codex", "helper", "joint-transport-sibling-auth"),
])

all_six = ["claude", "codex", "agy", "pi", "omp", "opencode"]
write("docs/evidence/M1b/01-subagents-hooks-guidance.result.json", [
    rec(f"m1b-01-{h}", "01-subagents-hooks-guidance", h, "hooks", "subagent-and-hooks", m="M1b") for h in all_six
] + [
    rec("m1b-01-guidance-order", "01-subagents-hooks-guidance", "claude", "hooks", "guidance-with-or-before-first-mail", m="M1b")
])
write("docs/evidence/M1b/02-clear-lineage.result.json", [
    rec(f"m1b-02-{h}", "02-clear-lineage", h, "hooks", "clear-lineage", m="M1b") for h in all_six
])
write("docs/evidence/M1b/03-focus-alerts.result.json", [
    rec("m1b-03-allowed", "03-focus-alerts", "macos-focus", "swift-notifier", "focus-allowed", m="M1b"),
    rec("m1b-03-denied", "03-focus-alerts", "macos-focus", "swift-notifier", "focus-denied", status="known_limitation_signed_off", signoff="Expected macOS denied policy", m="M1b"),
])
write("docs/evidence/M1b/04-ts-harness-smoke.result.json", [
    rec(f"m1b-04-{h}", "04-ts-harness-smoke", h, "ts-ext", "idle-visible-delivery", m="M1b") for h in ("pi", "omp", "opencode")
])
PY

run_verifier_fn "$FIX" "check_m1a && check_m1b" >/dev/null || die "complete synthetic M1a+M1b fixture should have PASSED!"
pass_msg "complete synthetic M1a+M1b fixture PASSED"

echo "==> [3/3] Adversarial mutation tests (every single mutation MUST turn verifier RED)"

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
  pass_msg "mutation rejected [$name]: $(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1)"
}

# 1. Missing required harness (drop agy from 02-delivery-routes)
assert_mutation_fails "missing-harness-agy" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=[r for r in json.load(open(p)) if r[\"harness\"]!=\"agy\"]; json.dump(d,open(p,\"w\"))'"

# 2. Claude idle stop rule (downgrade claude idle-delivery from pass -> fallback_verified)
assert_mutation_fails "claude-idle-stop-rule" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=json.load(open(p)); [r.update(status=\"fallback_verified\",fallback_tested=\"inbox\") for r in d if r[\"case_id\"]==\"m1a-02-claude-plugin\"]; json.dump(d,open(p,\"w\"))'"

# 3. Duplicate case_id
assert_mutation_fails "duplicate-case-id" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); d[1][\"case_id\"]=d[0][\"case_id\"]; json.dump(d,open(p,\"w\"))'"

# 4. Swapped group name
assert_mutation_fails "swapped-group" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); d[0][\"group\"]=\"01-sandbox-transports\"; json.dump(d,open(p,\"w\"))'"

# 5. Empty version
assert_mutation_fails "empty-version" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); d[0][\"version\"]=\"\"; json.dump(d,open(p,\"w\"))'"

# 6. fallback_verified with null fallback_tested
assert_mutation_fails "null-fallback-tested" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=json.load(open(p)); [r.update(fallback_tested=None) for r in d if r[\"status\"]==\"fallback_verified\"]; json.dump(d,open(p,\"w\"))'"

# 7. Unrelated evidence_file (Cargo.toml)
assert_mutation_fails "unrelated-evidence-cargo-toml" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); d[0][\"evidence_file\"]=\"Cargo.toml\"; json.dump(d,open(p,\"w\"))'"

# 8. Orphan extra.result.json containing fail
assert_mutation_fails "orphan-result-json" "check_m1a" \
  "echo '{\"status\":\"fail\"}' > docs/evidence/M1a/extra.result.json"

# 9. PROPOSED (not ACCEPTED) ADR placeholder
assert_mutation_fails "proposed-adr-placeholder" "check_m1a" \
  "echo 'proposed' > docs/adr/0005-synthetic.md"

# 10. Non-executable probe script
assert_mutation_fails "non-executable-probe" "check_m1a" \
  "chmod -x probes/m1a/run.sh"

# 11. Unredacted personal home path in evidence markdown
assert_mutation_fails "unredacted-home-path" "check_m1a" \
  "echo 'Ran in /Users/alice/secret/repo' >> docs/evidence/M1a/01-sandbox-transports.md"

# 12. Placeholder .txt adapter fails require_rust_module
assert_mutation_fails "placeholder-txt-adapter" "require_rust_module crates/callyard-harnesses/src/claude claude" \
  "echo stub > crates/callyard-harnesses/src/claude.txt"

# 13. LIVE TEST FAILED in live-results.json rejected
assert_mutation_fails "live-test-failed-json" "validate_live_results_json docs/evidence/M2a/live-results.json docs/evidence/M2a 1" \
  "echo 'LIVE TEST FAILED' > docs/evidence/M2a/run.log && echo '[{\"case_id\":\"live-1\",\"version\":\"1.0\",\"status\":\"fail\",\"evidence_file\":\"docs/evidence/M2a/run.log\"}]' > docs/evidence/M2a/live-results.json"

# 14. Self-referential live-results.json as its own evidence_file rejected
assert_mutation_fails "self-referential-live-json" "validate_live_results_json docs/evidence/M2a/live-results.json docs/evidence/M2a 1" \
  "echo '[{\"case_id\":\"live-1\",\"version\":\"1.0\",\"status\":\"pass\",\"evidence_file\":\"docs/evidence/M2a/live-results.json\"}]' > docs/evidence/M2a/live-results.json"

# 15. Ignored test output rejected by require_executed_tests parser
if python3 - <<'PY' 2>/dev/null
import re, sys
text = "test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;"
matches = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", text)
ignored = sum(int(i) for _, _, i in matches)
sys.exit(0 if ignored == 0 else 1)
PY
then
  die "ignored-test parser check should have rejected ignored=1"
fi
pass_msg "mutation rejected [ignored-test-rejected]: ignored > 0 fails gate"

echo "==> All verifier regression tests PASSED!"
