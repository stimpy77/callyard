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
  local func_file="$TMP_WORK/verifier-funcs.sh"
  # Use a real temp file rather than process substitution `source <(...)`,
  # which silently loads nothing on macOS built-in /bin/bash 3.2.
  sed '/^echo "==> Callyard verification/,$d' "$workdir/scripts/verify-milestone.sh" > "$func_file"
  (
    cd "$workdir"
    "${BASH:-/bin/bash}" -c "set -euo pipefail; source \"$func_file\"; $expr"
  )
}

echo "==> [1/3] Empty/uncompleted future gates must fail closed (isolated)"
EMPTY_FIX="$TMP_WORK/empty"
mkdir -p "$EMPTY_FIX/scripts"
cp scripts/verify-milestone.sh "$EMPTY_FIX/scripts/verify-milestone.sh"
if out="$(run_verifier_fn "$EMPTY_FIX" "check_m1a" 2>&1)"; then
  die "unexpected isolated pass on empty repo for check_m1a"
fi
fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | tail -n 1 || true)"
[[ -n "$fail_line" ]] || die "isolated failure for check_m1a on empty repo produced no FAIL: diagnostic (output was: $out)"
pass_msg "isolated fail [check_m1a on empty repo]: $fail_line"

for fn in check_m1b check_m2a check_m2b check_m3 check_m4 check_m5 check_m6 check_m7a check_m7b check_m7c check_m7d; do
  if out="$(run_verifier_fn "$ROOT_DIR" "$fn" 2>&1)"; then
    die "unexpected isolated pass on untouched repo for $fn"
  fi
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | tail -n 1 || true)"
  [[ -n "$fail_line" ]] || die "isolated failure for $fn produced no FAIL: diagnostic (output was: $out)"
  pass_msg "isolated fail [$fn]: $fail_line"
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

for p in 01-sandbox-transports.py 02-delivery-routes.py 03-operator-auth.py 04-session-auth.py; do
  cat > "$FIX/probes/m1a/$p" <<'EOF'
#!/usr/bin/env python3
print("ok")
EOF
  chmod +x "$FIX/probes/m1a/$p"
done

cat > "$FIX/probes/m1b/run.sh" <<'EOF'
#!/usr/bin/env bash
echo ok
EOF
chmod +x "$FIX/probes/m1b/run.sh"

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
write("docs/evidence/M1a/02-delivery-routes.result.json", [
    rec("m1a-02-claude-raw-cand", "02-delivery-routes", "claude", "raw-inbox-socket", "idle-delivery-no-human-input", status="candidate_failed"),
    rec("m1a-02-claude-plugin", "02-delivery-routes", "claude", "in-session-plugin", "idle-delivery-no-human-input", status="pass"),
    rec("m1a-02-codex", "02-delivery-routes", "codex", "app-server-queue", "idle-delivery-no-human-input", status="pass"),
    rec("m1a-02-codex-cli", "02-delivery-routes", "codex", "codex-queue-cli", "idle-delivery-no-human-input", status="candidate_failed"),
    rec("m1a-02-agy-agentapi", "02-delivery-routes", "agy", "agentapi-send-message", "idle-delivery-no-human-input", sm="sandbox", pm="default", status="pass"),
    rec("m1a-02-agy-preinv", "02-delivery-routes", "agy", "preinvocation-inject-steps", "command-intercept-and-fallback", sm="sandbox", pm="default", status="pass"),
])
write("docs/evidence/M1a/03-operator-auth.result.json", [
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
write("docs/evidence/M1a/04-session-auth.result.json", [
    rec("m1a-04-claude", "04-session-auth", "claude", "uds", "joint-transport-sibling-auth", sm="sandbox-enabled", pm="allowedTools-Bash"),
    rec("m1a-04-codex-ww", "04-session-auth", "codex", "pretool-hook-uds", "joint-transport-sibling-auth", sm="workspace-write", pm="never"),
    rec("m1a-04-codex-dfa", "04-session-auth", "codex", "pretool-hook-uds", "joint-transport-sibling-auth", sm="danger-full-access", pm="never"),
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
  local fail_line
  fail_line="$(printf '%s\n' "$out" | grep '^FAIL:' | head -n 1 || true)"
  [[ -n "$fail_line" ]] || die "MUTATION '$name' failed without FAIL: diagnostic (output was: $out)"
  pass_msg "mutation rejected [$name]: $fail_line"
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
  "python3 -c 'import json; p=\"docs/evidence/M1a/01-sandbox-transports.result.json\"; d=json.load(open(p)); [r.update(fallback_tested=None) for r in d if r[\"status\"]==\"fallback_verified\"]; json.dump(d,open(p,\"w\"))'"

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
  "chmod -x probes/m1a/01-sandbox-transports.py"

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

# 15. Cross-group mismatch: 04-session-auth uses unqualified transport route
assert_mutation_fails "mismatched-session-auth-route" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); d[0][\"route\"]=\"different-transport\"; json.dump(d,open(p,\"w\"))'"

# 16. Cross-group mismatch: 04-session-auth uses unqualified version/sandbox_mode
assert_mutation_fails "mismatched-session-auth-version-sandbox" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); d[1][\"sandbox_mode\"]=\"danger-full-access\"; d[1][\"version\"]=\"9.9.9\"; json.dump(d,open(p,\"w\"))'"

# 17. Claude idle stop rule bypass attempt: both push routes fail, inbox-only claims pass
assert_mutation_fails "claude-inbox-only-idle-bypass" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=json.load(open(p)); [r.update(status=\"candidate_failed\") for r in d if r[\"harness\"]==\"claude\"]; d.append({\"case_id\":\"m1a-02-claude-inbox\",\"group\":\"02-delivery-routes\",\"harness\":\"claude\",\"route\":\"inbox-only\",\"scenario\":\"idle-delivery-no-human-input\",\"version\":\"1.0.0\",\"sandbox_mode\":\"default\",\"permission_mode\":\"default\",\"status\":\"pass\",\"fallback_tested\":None,\"signoff_note\":None,\"evidence_file\":\"docs/evidence/M1a/02-delivery-routes.md\",\"notes\":\"inbox only\"}); json.dump(d,open(p,\"w\"))'"

# 18. Ignored test output rejected by REAL require_executed_tests function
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

# 19. Missing one of the 4 required M1a probe scripts
assert_mutation_fails "missing-one-m1a-probe-script" "check_m1a" \
  "rm probes/m1a/04-session-auth.py"

# 20. Redirecting evidence_file to a non-group log file (verify-m1a.log)
assert_mutation_fails "redirect-evidence-to-verify-log" "check_m1a" \
  "echo 'synthetic log' > docs/evidence/M1a/verify-m1a.log && python3 -c 'import json; p=\"docs/evidence/M1a/01-sandbox-transports.result.json\"; d=json.load(open(p)); d[0][\"evidence_file\"]=\"docs/evidence/M1a/verify-m1a.log\"; json.dump(d,open(p,\"w\"))'"

# 21. Replacing agy agentapi-send-message with inbox-only
assert_mutation_fails "agy-inbox-only-delivery" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=json.load(open(p)); [r.update(route=\"inbox-only\") for r in d if r[\"route\"]==\"agentapi-send-message\"]; json.dump(d,open(p,\"w\"))'"

# 22. Missing env-stripped-agent-shell in 03-operator-auth
assert_mutation_fails "missing-env-stripped-shell" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/03-operator-auth.result.json\"; d=[r for r in json.load(open(p)) if r[\"scenario\"]!=\"env-stripped-agent-shell\"]; json.dump(d,open(p,\"w\"))'"

# 23. Missing codex human-input-signal in 03-operator-auth
assert_mutation_fails "missing-codex-human-input-signal" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/03-operator-auth.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"codex\" and r[\"scenario\"]==\"human-input-signal\")]; json.dump(d,open(p,\"w\"))'"

# 24. Partial Codex 04-session-auth route mismatch (only workspace-write mutated while danger-full-access stays valid)
assert_mutation_fails "partial-codex-04-route-mismatch" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=json.load(open(p)); [r.update(route=\"unqualified-route\") for r in d if r[\"harness\"]==\"codex\" and r[\"sandbox_mode\"]==\"workspace-write\"]; json.dump(d,open(p,\"w\"))'"

# 25. Partial Codex 04-session-auth isolation missing (only workspace-write removed while danger-full-access stays valid)
assert_mutation_fails "partial-codex-04-isolation-missing" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/03-operator-auth.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"codex\" and r[\"scenario\"]==\"isolation-audit\" and r[\"sandbox_mode\"]==\"workspace-write\")]; json.dump(d,open(p,\"w\"))'"

# 26. Permission mode mismatch between 03-operator-auth and 04-session-auth
assert_mutation_fails "permission-mode-mismatch-03-vs-04" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/03-operator-auth.result.json\"; d=json.load(open(p)); [r.update(permission_mode=\"bypassPermissions\") for r in d if r[\"harness\"]==\"claude\" and r[\"scenario\"]==\"isolation-audit\"]; json.dump(d,open(p,\"w\"))'"

# 27. Missing Codex workspace-write from 04-session-auth while danger-full-access stays
assert_mutation_fails "missing-codex-ww-session-auth" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/04-session-auth.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"codex\" and r[\"sandbox_mode\"]==\"workspace-write\")]; json.dump(d,open(p,\"w\"))'"

# 28. Missing agy sandbox transport (leaving only unsandboxed agy default)
assert_mutation_fails "missing-agy-sandbox-transport" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/01-sandbox-transports.result.json\"; d=json.load(open(p)); d=[r for r in d if not (r[\"harness\"]==\"agy\" and r[\"permission_mode\"]==\"dangerously-skip-permissions\")]; [r.update(sandbox_mode=\"default\") for r in d if r[\"harness\"]==\"agy\"]; json.dump(d,open(p,\"w\"))'"

# 29. Missing agy sandbox + dangerously-skip-permissions isolation-audit
assert_mutation_fails "missing-agy-skip-perms-isolation" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/03-operator-auth.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"agy\" and r[\"sandbox_mode\"]==\"sandbox\" and r[\"permission_mode\"]==\"dangerously-skip-permissions\")]; json.dump(d,open(p,\"w\"))'"

# 30. Missing Claude raw-inbox-socket head-to-head candidate record
assert_mutation_fails "missing-claude-raw-candidate" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"claude\" and r[\"route\"]==\"raw-inbox-socket\")]; json.dump(d,open(p,\"w\"))'"

# 31. Missing Codex codex-queue-cli route record
assert_mutation_fails "missing-codex-cli-route" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"codex\" and r[\"route\"]==\"codex-queue-cli\")]; json.dump(d,open(p,\"w\"))'"

# 32. Symlinked group evidence file pointing to verify-m1a.log
assert_mutation_fails "symlinked-group-evidence" "check_m1a" \
  "echo 'synthetic log' > docs/evidence/M1a/verify-m1a.log && rm -f docs/evidence/M1a/01-sandbox-transports.md && ln -s verify-m1a.log docs/evidence/M1a/01-sandbox-transports.md"

# 33. Symlinked verdict JSON file pointing to valid copy in /tmp
assert_mutation_fails "symlinked-verdict-json" "check_m1a" \
  "cp docs/evidence/M1a/04-session-auth.result.json '$TMP_WORK/valid-04.result.json' && rm -f docs/evidence/M1a/04-session-auth.result.json && ln -s '$TMP_WORK/valid-04.result.json' docs/evidence/M1a/04-session-auth.result.json"

# 34. Missing claude default (unsandboxed) transport in 01-sandbox-transports
assert_mutation_fails "missing-claude-default-transport" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/01-sandbox-transports.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"claude\" and r[\"sandbox_mode\"]==\"default\")]; json.dump(d,open(p,\"w\"))'"

# 35. Missing agy default (unsandboxed) isolation-audit in 03-operator-auth
assert_mutation_fails "missing-agy-default-isolation" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/03-operator-auth.result.json\"; d=[r for r in json.load(open(p)) if not (r[\"harness\"]==\"agy\" and r[\"scenario\"]==\"isolation-audit\" and r[\"sandbox_mode\"]==\"default\")]; json.dump(d,open(p,\"w\"))'"

# 36. Claude raw-inbox-socket candidate has unrelated scenario
assert_mutation_fails "claude-raw-wrong-scenario" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=json.load(open(p)); [r.update(scenario=\"unrelated-scenario\") for r in d if r[\"case_id\"]==\"m1a-02-claude-raw-cand\"]; json.dump(d,open(p,\"w\"))'"

# 37. Codex codex-queue-cli candidate has unrelated scenario
assert_mutation_fails "codex-cli-wrong-scenario" "check_m1a" \
  "python3 -c 'import json; p=\"docs/evidence/M1a/02-delivery-routes.result.json\"; d=json.load(open(p)); [r.update(scenario=\"unrelated-scenario\") for r in d if r[\"case_id\"]==\"m1a-02-codex-cli\"]; json.dump(d,open(p,\"w\"))'"

echo "==> All verifier regression tests PASSED!"
