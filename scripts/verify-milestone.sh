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
  [[ -d "$dir" && ! -L "$dir" ]] || fail "missing or symlinked probe directory: $dir"
  if [[ $# -gt 0 ]]; then
    local name f
    for name in "$@"; do
      f="$dir/$name"
      [[ ! -L "$f" ]] || fail "symlinked required probe script is forbidden: $f"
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
    [[ ! -L "$f" ]] || fail "symlinked probe script is forbidden: $f"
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
  python3 - <<'PY' || fail "redaction or credential leak check failed in docs/evidence/"
import json, os, re, sys, urllib.parse

raw_home = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+(?:/|(?![A-Za-z0-9._-]))")
json_home = re.compile(r"\\/(?:Users|home)\\/[A-Za-z0-9._-]+")
uni_home = re.compile(r"\\u002[fF](?:Users|home)\\u002[fF][A-Za-z0-9._-]+")
url_home = re.compile(r"%2[fF](?:Users|home)%2[fF][A-Za-z0-9._-]+")
secrets_pats = [
    ("api_key", re.compile(r"\bsk-(?:proj|ant|or-v1|live|test)?-?[A-Za-z0-9_-]{16,}\b")),
    ("gh_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("gh_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("hook_token", re.compile(r"X-Callyard-Hook-Token[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9._\-/+=]{6,}", re.IGNORECASE)),
    ("bearer", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b", re.IGNORECASE)),
    (
        "basic_auth",
        re.compile(
            r"(?:Authorization[\"']?\s*[:=]\s*[\"']?Basic\s+[A-Za-z0-9+/]{4,}={0,2}\b|\bBasic\s+[A-Za-z0-9+/]{12,}={0,2}\b)",
            re.IGNORECASE,
        ),
    ),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    (
        "env_secret",
        re.compile(
            r"(?:"
            r"[\"'][A-Za-z0-9_]+(?:_API_KEY|_ACCESS_TOKEN|_CSRF_TOKEN|_AUTH_TOKEN|_REFRESH_TOKEN|_SECRET_KEY|_TOKEN|_SECRET)[\"']\s*:\s*[\"'][A-Za-z0-9._\-/+=]{8,}[\"']"
            r"|\b[A-Za-z0-9_]+(?:_API_KEY|_ACCESS_TOKEN|_CSRF_TOKEN|_AUTH_TOKEN|_REFRESH_TOKEN|_SECRET_KEY|_TOKEN|_SECRET)\s*=\s*[\"']?[A-Za-z0-9._\-/+=]{8,}[\"']?"
            r"|(?:^|[\r\n])\s*[A-Za-z0-9_]+(?:_API_KEY|_ACCESS_TOKEN|_CSRF_TOKEN|_AUTH_TOKEN|_REFRESH_TOKEN|_SECRET_KEY|_TOKEN|_SECRET)\s*:\s*[\"']?[A-Za-z0-9._\-/+=]{8,}[\"']?(?=\s|$)"
            r")",
            re.IGNORECASE,
        ),
    ),
    (
        "generic_secret_kv",
        re.compile(
            r"(?:"
            r"[\"'](?:secret|password|passwd|csrfToken|csrf_token|hook_token|hookToken|auth_token|authToken|access_token|accessToken|refresh_token|refreshToken|api_key|apiKey|client_secret|clientSecret)[\"']\s*:\s*[\"'][A-Za-z0-9._\-/+=]{8,}[\"']"
            r"|\b(?:secret|password|passwd|csrfToken|csrf_token|hook_token|hookToken|auth_token|authToken|access_token|accessToken|refresh_token|refreshToken|api_key|apiKey|client_secret|clientSecret)\s*=\s*[\"']?[A-Za-z0-9._\-/+=]{8,}[\"']?"
            r")",
            re.IGNORECASE,
        ),
    ),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("privkey", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]
json_str_re = re.compile(r'"(?:[^"\\]|\\.)*"')
u_escape_re = re.compile(r"\\u([0-9a-fA-F]{4})")

def decode_unicode_escapes(s):
    return u_escape_re.sub(lambda m: chr(int(m.group(1), 16)), s)

def extract_json_strings(obj, out):
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, list):
        for x in obj:
            extract_json_strings(x, out)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append(k)
            extract_json_strings(v, out)

hits = []
for root, _, files in os.walk("docs/evidence"):
    for fn in sorted(files):
        path = os.path.join(root, fn)
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        views = [("raw", text)]
        if r"\/" in text or r"\u" in text:
            views.append(("unesc", decode_unicode_escapes(text.replace(r"\/", "/"))))
        if "%2f" in text.lower():
            views.append(("url", urllib.parse.unquote(text)))
        # Decode quoted JSON string literals (catches mixed \uXXXX + escaped paths/secrets)
        decoded_lits = []
        for m in json_str_re.finditer(text):
            lit = m.group(0)
            if r"\u" in lit or r"\/" in lit:
                try:
                    val = json.loads(lit)
                    if isinstance(val, str):
                        decoded_lits.append(val)
                except Exception:
                    pass
        if decoded_lits:
            views.append(("json_lits", "\n".join(decoded_lits)))
        # Recursively parse .json files so structured values are always decoded
        if path.endswith(".json"):
            try:
                parsed = json.loads(text)
                strs = []
                extract_json_strings(parsed, strs)
                if strs:
                    views.append(("json_tree", "\n".join(strs)))
            except Exception:
                pass
        for vname, sample in views:
            for pname, pat in (("home_path", raw_home), ("json_home", json_home), ("uni_home", uni_home), ("url_home", url_home)):
                m = pat.search(sample)
                if m:
                    hits.append(f"{path} ({vname}:{pname}, match_len={len(m.group(0))})")
            for sname, pat in secrets_pats:
                m = pat.search(sample)
                if m:
                    hits.append(f"{path} ({vname}:{sname}, match_len={len(m.group(0))})")

if hits:
    for h in hits[:10]:
        print(f"FAIL: leak detected: {h}", file=sys.stderr)
    sys.exit(1)
PY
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
import glob, hashlib, json, os, re, sys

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

# Include hidden dotfiles (e.g. `.extra.result.json`) by scanning os.listdir instead of glob!
actual_json_files = sorted(
    os.path.join(ev_dir, name)
    for name in os.listdir(ev_dir)
    if name.endswith(".result.json")
)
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
    import glob
    import importlib.util
    from datetime import datetime, timedelta, timezone

    sys.dont_write_bytecode = True

    def fail_m1b(msg):
        print(f"FAIL: M1b {msg}", file=sys.stderr)
        sys.exit(1)

    def strict_eq(a, b):
        if type(a) is not type(b):
            return False
        if isinstance(a, dict):
            return a.keys() == b.keys() and all(strict_eq(a[k], b[k]) for k in a)
        if isinstance(a, list):
            return len(a) == len(b) and all(strict_eq(x, y) for x, y in zip(a, b))
        return a == b

    def parse_utc(ts):
        if not isinstance(ts, str) or not ts.strip():
            return None
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else None
        except ValueError:
            return None

    def sha256_file(path):
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def req_bool(cid, obs, key, expected=True):
        val = obs.get(key)
        if type(val) is not bool or val is not expected:
            fail_m1b(f"case '{cid}' observation '{key}'={val!r} (expected bool {expected!r})")

    def req_int(cid, obs, key, expected=None, min_val=None, max_val=None):
        val = obs.get(key)
        if type(val) is not int:
            fail_m1b(f"case '{cid}' observation '{key}'={val!r} must be strict int (not bool/None/str)")
        if expected is not None and val != expected:
            fail_m1b(f"case '{cid}' observation '{key}'={val!r} (expected int {expected!r})")
        if min_val is not None and val < min_val:
            fail_m1b(f"case '{cid}' observation '{key}'={val!r} < min {min_val!r}")
        if max_val is not None and val > max_val:
            fail_m1b(f"case '{cid}' observation '{key}'={val!r} > max {max_val!r}")

    def req_num_range(cid, obs, key, lo_excl, hi_incl):
        val = obs.get(key)
        if type(val) not in (int, float):
            fail_m1b(f"case '{cid}' observation '{key}'={val!r} must be numeric (not bool/None)")
        if not (lo_excl < float(val) <= hi_incl):
            fail_m1b(f"case '{cid}' observation '{key}'={val!r} out of range ({lo_excl}, {hi_incl}]")

    def req_eq(cid, obs, key, expected):
        val = obs.get(key)
        if not strict_eq(val, expected):
            fail_m1b(f"case '{cid}' observation '{key}'={val!r} (expected exact {expected!r})")

    def req_in(cid, obs, key, allowed):
        val = obs.get(key)
        if type(val) is bool or val not in allowed:
            fail_m1b(f"case '{cid}' observation '{key}'={val!r} (expected one of {sorted(allowed)!r})")

    def req_nonempty_str(cid, obs, key):
        val = obs.get(key)
        if not isinstance(val, str) or not val.strip():
            fail_m1b(f"case '{cid}' observation '{key}' must be non-empty string (got {val!r})")

    def req_hex64(cid, obs, key, forbid_all_zero=True):
        val = obs.get(key)
        if not isinstance(val, str) or not re.fullmatch(r"[0-9a-f]{64}", val):
            fail_m1b(f"case '{cid}' observation '{key}'={val!r} must be 64-char lowercase hex SHA-256")
        if forbid_all_zero and val == ("0" * 64):
            fail_m1b(f"case '{cid}' observation '{key}' cannot be all-zero SHA-256")

    def req_exact_keys(cid, obs, expected_keys):
        actual = set(obs.keys())
        exp = set(expected_keys)
        missing = sorted(exp - actual)
        extra = sorted(actual - exp)
        if missing or extra:
            fail_m1b(f"case '{cid}' observation key mismatch (missing={missing}, extra={extra})")

    def parse_raw_telemetry_blocks(md_path, md_txt):
        marker = "## Redacted Raw Probe Telemetry"
        idx = md_txt.find(marker)
        if idx < 0:
            fail_m1b(f"evidence markdown '{md_path}' missing '{marker}'")
        tail = md_txt[idx + len(marker):]
        blocks = []
        cur_heading = "__root__"
        lines = tail.splitlines()
        i = 0
        while i < len(lines):
            ln = lines[i]
            if ln.startswith("### "):
                cur_heading = ln[4:].strip()
                i += 1
                continue
            if ln.strip() == "```json":
                j = i + 1
                buf = []
                while j < len(lines) and lines[j].strip() != "```":
                    buf.append(lines[j])
                    j += 1
                if j >= len(lines):
                    fail_m1b(f"evidence markdown '{md_path}' has unterminated json block under '{cur_heading}'")
                raw_json = "\n".join(buf)
                try:
                    parsed = json.loads(raw_json)
                except Exception as exc:
                    fail_m1b(f"evidence markdown '{md_path}' invalid JSON under '{cur_heading}': {exc}")
                if not isinstance(parsed, dict) or not parsed:
                    fail_m1b(f"evidence markdown '{md_path}' empty or non-object raw telemetry under '{cur_heading}'")
                blocks.append((cur_heading, parsed))
                i = j + 1
                continue
            i += 1
        if not blocks:
            fail_m1b(f"evidence markdown '{md_path}' has zero raw JSON telemetry blocks under '{marker}'")
        return blocks

    def load_probe_module(group_name, probe_path):
        abs_path = os.path.abspath(probe_path)
        probe_dir = os.path.dirname(abs_path)
        if probe_dir not in sys.path:
            sys.path.insert(0, probe_dir)
        # Ensure `_common` is resolved from THIS repo/fixture's `probes/m1b/_common.py`
        sys.modules.pop("_common", None)
        mod_name = "callyard_m1b_verify_" + re.sub(r"[^A-Za-z0-9_]", "_", group_name)
        spec = importlib.util.spec_from_file_location(mod_name, abs_path)
        if spec is None or spec.loader is None:
            fail_m1b(f"could not load probe module '{probe_path}' for raw-telemetry verdict recomputation")
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except Exception as exc:
            fail_m1b(f"failed importing probe module '{probe_path}': {exc}")
        if not callable(getattr(mod, "build_verdicts", None)):
            fail_m1b(f"probe module '{probe_path}' missing callable build_verdicts")
        return mod

    # 1. Exact closed case manifest (case_id -> (group, harness, scenario, allowed_routes, allowed_statuses))
    all_six = ("claude", "codex", "agy", "pi", "omp", "opencode")
    sub_routes = {
        "claude": {"hooks-agent-id-and-tool-use-id"},
        "codex": {"hooks-agent-id-and-rollout-source"},
        "agy": {"hooks-root-cid-toolcall-id-source-metadata"},
        "pi": {"extension-ui-session-and-tool-call-id"},
        "omp": {"extension-fork-trigger-task-and-ui"},
        "opencode": {"session-info-parent-id-and-tool-hook"},
    }
    guid_routes = {
        "claude": {"postcompact-sqlite-epoch-and-plugin-prepend"},
        "codex": {"app-server-inject-items-before-queue-add"},
        "agy": {"preinvocation-inject-steps-real-checkpoint-and-sqlite"},
        "pi": {"context-hook-insert-before-mail-sqlite"},
        "omp": {"context-hook-insert-before-mail-sqlite"},
        "opencode": {"synthetic-guidance-before-mail-sqlite"},
    }
    clear_routes = {
        "claude": {"session-end-start-process-pairing"},
        "codex": {"hook-and-rollout-lineage"},
        "agy": {"session-start-hook-audit"},
        "pi": {"extension-session-start"},
        "omp": {"extension-session-switch"},
        "opencode": {"session-api-lineage"},
    }

    # Exact per-case qualified (sandbox_mode, permission_mode) bindings (R3-M1)
    expected_modes_by_case = {
        "m1b-01-claude-subagents-hooks": ("strict-mcp-local-settings", "allowed-tools-scoped"),
        "m1b-01-codex-subagents-hooks": ("danger-full-access", "approval-never"),
        "m1b-01-agy-subagents-hooks": ("unsandboxed-no-server", "dangerously-skip-permissions"),
        "m1b-01-pi-subagents-hooks": ("isolated-agent-dir", "no-approve"),
        "m1b-01-omp-subagents-hooks": ("isolated-agent-dir", "default"),
        "m1b-01-opencode-subagents-hooks": ("isolated-home-ephemeral-db", "default"),
        "m1b-01-claude-unjoined-cost": ("strict-mcp-local-settings", "default"),
        "m1b-01-codex-unjoined-cost": ("workspace-write", "approval-never"),
        "m1b-01-agy-unjoined-cost": ("unsandboxed-no-server", "default"),
        "m1b-01-pi-unjoined-cost": ("isolated-agent-dir", "default"),
        "m1b-01-omp-unjoined-cost": ("isolated-agent-dir", "default"),
        "m1b-01-opencode-unjoined-cost": ("isolated-home-ephemeral-db", "default"),
        "m1b-01-claude-guidance-order": ("strict-mcp-local-settings", "default"),
        "m1b-01-codex-guidance-order": ("workspace-write", "approval-never"),
        "m1b-01-agy-guidance-order": ("unsandboxed-no-server", "dangerously-skip-permissions"),
        "m1b-01-pi-guidance-order": ("isolated-agent-dir", "default"),
        "m1b-01-omp-guidance-order": ("isolated-agent-dir", "default"),
        "m1b-01-opencode-guidance-order": ("isolated-home-ephemeral-db", "default"),
        "m1b-02-claude-clear-lineage": ("strict-mcp-local-settings", "default"),
        "m1b-02-codex-clear-lineage": ("workspace-write", "approval-never"),
        "m1b-02-agy-clear-lineage": ("unsandboxed-no-server", "default"),
        "m1b-02-pi-clear-lineage": ("isolated-agent-dir", "default"),
        "m1b-02-omp-clear-lineage": ("isolated-agent-dir", "default"),
        "m1b-02-opencode-clear-lineage": ("isolated-home-ephemeral-db", "default"),
        "m1b-03-macos-codesign-status": ("default", "default"),
        "m1b-03-macos-entitlements-plist": ("default", "default"),
        "m1b-03-macos-notification-permission": ("default", "default"),
        "m1b-03-macos-focus-allowed": ("default", "default"),
        "m1b-03-macos-focus-denied": ("default", "default"),
        "m1b-03-macos-sosumi-audio": ("default", "default"),
        "m1b-04-pi-idle-visible-delivery": ("isolated-agent-dir", "default"),
        "m1b-04-omp-idle-visible-delivery": ("isolated-agent-dir", "default"),
        "m1b-04-opencode-idle-visible-delivery": ("isolated-home-ephemeral-db", "default"),
    }

    manifest = {}
    for h in all_six:
        manifest[f"m1b-01-{h}-subagents-hooks"] = ("01-subagents-hooks-guidance", h, "subagent-and-hooks", sub_routes[h], {"pass"})
        manifest[f"m1b-01-{h}-unjoined-cost"] = ("01-subagents-hooks-guidance", h, "unjoined-slash-command-cost", {"static-slash-command-only"}, {"pass"})
        manifest[f"m1b-01-{h}-guidance-order"] = ("01-subagents-hooks-guidance", h, "guidance-with-or-before-first-mail", guid_routes[h], {"pass"})
        manifest[f"m1b-02-{h}-clear-lineage"] = ("02-clear-lineage", h, "clear-lineage", clear_routes[h], {"pass"})

    manifest.update({
        "m1b-03-macos-codesign-status": ("03-focus-alerts", "macos-focus", "codesign-status", {"adhoc-codesign"}, {"pass"}),
        "m1b-03-macos-entitlements-plist": ("03-focus-alerts", "macos-focus", "entitlements-plist", {"swift-un-app-bundle"}, {"pass"}),
        "m1b-03-macos-notification-permission": ("03-focus-alerts", "macos-focus", "notification-permission", {"swift-un-app-bundle"}, {"pass"}),
        "m1b-03-macos-focus-allowed": ("03-focus-alerts", "macos-focus", "focus-allowed", {"swift-un-app-bundle"}, {"pass"}),
        "m1b-03-macos-focus-denied": ("03-focus-alerts", "macos-focus", "focus-denied", {"swift-un-app-bundle"}, {"known_limitation_signed_off"}),
        "m1b-03-macos-sosumi-audio": ("03-focus-alerts", "macos-focus", "sosumi-audio", {"sosumi-aiff-and-paired-audio"}, {"pass"}),
        "m1b-04-pi-idle-visible-delivery": ("04-ts-harness-smoke", "pi", "idle-visible-delivery", {"pi-extension-send-message"}, {"pass"}),
        "m1b-04-omp-idle-visible-delivery": ("04-ts-harness-smoke", "omp", "idle-visible-delivery", {"omp-extension-send-message"}, {"pass"}),
        "m1b-04-opencode-idle-visible-delivery": ("04-ts-harness-smoke", "opencode", "idle-visible-delivery", {"opencode-plugin-synthetic"}, {"pass"}),
    })

    # 2. Bind shared probe library (`probes/m1b/_common.py`) & probe scripts (non-stub + SHA-256)
    common_path = os.path.join("probes", "m1b", "_common.py")
    if os.path.islink(common_path) or not os.path.isfile(common_path):
        fail_m1b(f"missing or symlinked shared probe library: {common_path}")
    if os.path.getsize(common_path) < 2000:
        fail_m1b(f"shared probe library '{common_path}' is too small ({os.path.getsize(common_path)} bytes)")
    common_sha = sha256_file(common_path)

    probe_shas = {}
    probe_mods = {}
    raw_blocks_by_group = {}
    md_text_by_group = {}
    for g in expected_groups:
        ppath = os.path.join("probes", "m1b", f"{g}.py")
        if os.path.islink(ppath) or not os.path.isfile(ppath):
            fail_m1b(f"missing or symlinked probe script: {ppath}")
        if os.path.getsize(ppath) < 1000:
            fail_m1b(f"probe script '{ppath}' is too small ({os.path.getsize(ppath)} bytes); stub probes are forbidden")
        with open(ppath, "r", encoding="utf-8", errors="replace") as pfh:
            ptxt = pfh.read()
        if "build_verdicts" not in ptxt:
            fail_m1b(f"probe script '{ppath}' missing real verdict builder ('build_verdicts')")
        probe_shas[g] = sha256_file(ppath)
        probe_mods[g] = load_probe_module(g, ppath)

        md_path = os.path.join(ev_dir, f"{g}.md")
        if os.path.getsize(md_path) < 400:
            fail_m1b(f"evidence markdown '{md_path}' is too small ({os.path.getsize(md_path)} bytes); placeholder evidence forbidden")
        with open(md_path, "r", encoding="utf-8", errors="replace") as mfh:
            md_txt = mfh.read()
        md_text_by_group[g] = md_txt
        if probe_shas[g] not in md_txt:
            fail_m1b(f"evidence markdown '{md_path}' missing current probe_script_sha256 '{probe_shas[g]}' (stale or mismatched evidence)")
        if common_sha not in md_txt:
            fail_m1b(f"evidence markdown '{md_path}' missing current common_lib_sha256 '{common_sha}' (stale or mismatched shared library)")
        for req_hdr in ("## Verdict Summary", "## Redacted Raw Probe Telemetry"):
            if req_hdr not in md_txt:
                fail_m1b(f"evidence markdown '{md_path}' missing required section '{req_hdr}'")
        if re.search(r"(?im)^(?:FAIL:|LIVE TEST FAILED|skipped all)", md_txt):
            fail_m1b(f"evidence markdown '{md_path}' contains failure/skip marker")
        raw_blocks_by_group[g] = parse_raw_telemetry_blocks(md_path, md_txt)

    # 3. Verify exact closed manifest membership, exact per-case launch modes, cross-group/ADR/M1a version bindings, & SHA bindings
    semver_re = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.]+)?$")
    macos_ver_re = re.compile(r"^macOS\s+\d+(?:\.\d+)*(?:\s+\([A-Za-z0-9]+\))?$")

    all_recs = {}
    version_by_harness = {}
    for g in expected_groups:
        md_path = os.path.join(ev_dir, f"{g}.md")
        md_txt = md_text_by_group[g]
        md_head = md_txt[:md_txt.index("## Redacted Raw Probe Telemetry")]
        for r in by_group[g]:
            cid = r["case_id"]
            if cid not in manifest:
                fail_m1b(f"unexpected case_id '{cid}' in {g} (not in closed M1b manifest)")
            exp_g, exp_h, exp_s, exp_routes, exp_statuses = manifest[cid]
            if r["group"] != exp_g or r["harness"] != exp_h or r["scenario"] != exp_s:
                fail_m1b(f"case '{cid}' mismatch: got ({r['group']}, {r['harness']}, {r['scenario']}), expected ({exp_g}, {exp_h}, {exp_s})")
            if r["route"] not in exp_routes:
                fail_m1b(f"case '{cid}' has disallowed route '{r['route']}' (expected one of {sorted(exp_routes)})")
            if r["status"] not in exp_statuses:
                fail_m1b(f"case '{cid}' has disallowed status '{r['status']}' (expected one of {sorted(exp_statuses)})")
            # Validate version format & exact cross-group consistency per harness
            if exp_h == "macos-focus":
                if not macos_ver_re.match(r["version"]):
                    fail_m1b(f"case '{cid}' has invalid macOS version string {r['version']!r}")
            else:
                if not semver_re.match(r["version"]):
                    fail_m1b(f"case '{cid}' has invalid harness semver string {r['version']!r}")
            prev_ver = version_by_harness.get(exp_h)
            if prev_ver is not None and prev_ver != r["version"]:
                fail_m1b(f"case '{cid}' harness '{exp_h}' version {r['version']!r} disagrees with earlier M1b version {prev_ver!r}")
            version_by_harness[exp_h] = r["version"]
            if f"`{r['version']}`" not in md_head:
                fail_m1b(f"case '{cid}' version `{r['version']}` not recorded in '{md_path}' header/summary")

            # Exact per-case (sandbox_mode, permission_mode) binding (R3-M1)
            exp_sm, exp_pm = expected_modes_by_case[cid]
            if r["sandbox_mode"] != exp_sm or r["permission_mode"] != exp_pm:
                fail_m1b(
                    f"case '{cid}' has disallowed launch mode ({r['sandbox_mode']!r}, {r['permission_mode']!r}); "
                    f"expected exact ({exp_sm!r}, {exp_pm!r})"
                )

            obs = r.get("observations")
            if not isinstance(obs, dict) or not obs:
                fail_m1b(f"case '{cid}' missing required typed 'observations' object")
            req_eq(cid, obs, "probe_script_sha256", probe_shas[g])
            req_eq(cid, obs, "common_lib_sha256", common_sha)
            if cid not in md_txt:
                fail_m1b(f"case '{cid}' not referenced in group markdown '{md_path}'")
            all_recs[cid] = r

    missing_cids = sorted(set(manifest.keys()) - set(all_recs.keys()))
    if missing_cids:
        fail_m1b(f"missing required cases from closed manifest: {missing_cids}")

    # Cross-bind qualified harness versions against accepted M1b ADRs (0009, 0010, 0011) and M1a baseline (R3-M1)
    def read_adr_text(num):
        matches = sorted(glob.glob(os.path.join("docs", "adr", f"{num}-*.md")))
        if not matches:
            fail_m1b(f"missing ADR-{num} for qualified version binding")
        with open(matches[0], "r", encoding="utf-8", errors="replace") as afh:
            return matches[0], afh.read()

    adr9_path, adr9_txt = read_adr_text("0009")
    adr10_path, adr10_txt = read_adr_text("0010")
    adr11_path, adr11_txt = read_adr_text("0011")
    for h in all_six:
        ver = version_by_harness[h]
        pat = re.compile(rf"(?:`{re.escape(h)}\s+{re.escape(ver)}`|\|\s*`{re.escape(h)}`\s*\|\s*`{re.escape(ver)}`\s*\||\b{re.escape(h)}\s+{re.escape(ver)}\b)")
        if not pat.search(adr9_txt):
            fail_m1b(f"harness '{h}' version {ver!r} is not bound in accepted {adr9_path}")
        if not pat.search(adr10_txt):
            fail_m1b(f"harness '{h}' version {ver!r} is not bound in accepted {adr10_path}")
    focus_ver = version_by_harness["macos-focus"]
    if focus_ver not in adr11_txt:
        fail_m1b(f"macos-focus version {focus_ver!r} is not bound in accepted {adr11_path}")

    m1a_t_path = os.path.join("docs", "evidence", "M1a", "01-sandbox-transports.result.json")
    if os.path.isfile(m1a_t_path):
        m1a_vers = {}
        for mr in json.load(open(m1a_t_path, "r", encoding="utf-8")):
            if mr.get("harness") in ("claude", "codex", "agy"):
                m1a_vers[mr["harness"]] = mr.get("version")
        for h in ("claude", "codex", "agy"):
            if h in m1a_vers:
                m1a_mm = m1a_vers[h].split(".")[:2]
                m1b_mm = version_by_harness[h].split(".")[:2]
                if m1a_mm != m1b_mm:
                    fail_m1b(f"harness '{h}' M1b version {version_by_harness[h]!r} major.minor disagrees with M1a qualified version {m1a_vers[h]!r}")

    def check_raw_meta(cid, raw_obj, *, is_focus=False):
        rec = all_recs[cid]
        if is_focus:
            if raw_obj.get("macos_version") != rec["version"]:
                fail_m1b(f"case '{cid}' version {rec['version']!r} != raw static.macos_version {raw_obj.get('macos_version')!r}")
            return
        for k in ("version", "sandbox_mode", "permission_mode"):
            if raw_obj.get(k) != rec[k]:
                fail_m1b(f"case '{cid}' top-level '{k}'={rec[k]!r} != raw telemetry '{k}'={raw_obj.get(k)!r}")

    def find_section(blocks, substr, label):
        for hdr, obj in blocks:
            if substr in hdr:
                return obj
        fail_m1b(f"missing raw telemetry section matching {substr!r} in {label}")

    def check_watchdog_raw(wd, label):
        if wd.get("operator_profiles_unchanged") is not True:
            fail_m1b(f"{label} raw watchdog operator_profiles_unchanged != True")
        if wd.get("preexisting_agy_convs_untouched") is not True:
            fail_m1b(f"{label} raw watchdog preexisting_agy_convs_untouched != True")
        cf = wd.get("changed_files")
        if type(cf) is not list or len(cf) != 0:
            fail_m1b(f"{label} raw watchdog changed_files must be empty list (got {cf!r})")
        req_int(label + ":watchdog", wd, "missing_preexisting_agy_count", expected=0)
        req_int(label + ":watchdog", wd, "checked_files_count", min_val=1)

    def check_claude_config_guard(cid, raw_obj):
        cg = raw_obj.get("claude_config_guard")
        if not isinstance(cg, dict):
            fail_m1b(f"case '{cid}' raw missing claude_config_guard object")
        req_bool(cid + ":guard", cg, "claude_json_verified_clean", True)
        req_bool(cid + ":guard", cg, "settings_json_unchanged", True)
        req_in(cid + ":guard", cg, "restored_mode", {"exact_snapshot_restored", "external_replacement_preserved", "removed_created_file"})
        rm = cg["restored_mode"]
        req_bool(cid + ":guard", cg, "exact_snapshot_restored", expected=(rm == "exact_snapshot_restored"))
        req_bool(cid + ":guard", cg, "orig_existed", expected=(rm != "removed_created_file"))
        if type(cg.get("external_edit_detected")) is not bool:
            fail_m1b(f"case '{cid}' raw claude_config_guard.external_edit_detected must be bool")
        if rm == "exact_snapshot_restored":
            req_bool(cid + ":guard", cg, "external_edit_detected", False)

    def check_int_zero_list(cid, raw_obj, key):
        if key in raw_obj:
            vals = raw_obj[key]
            if type(vals) is not list or not all(type(v) is int and v == 0 for v in vals):
                fail_m1b(f"case '{cid}' raw '{key}' must be list of 0 ints (got {vals!r})")

    # 3b. Extract all raw Markdown telemetry sections and RECOMPUTE ALL 33 VERDICTS (R3-H5)
    g1_blocks = raw_blocks_by_group["01-subagents-hooks-guidance"]
    g1_wd_raw = find_section(g1_blocks, "Watchdog", "01-subagents-hooks-guidance.md")
    check_watchdog_raw(g1_wd_raw, "01-subagents-hooks-guidance.md")
    g1_sub_raw = find_section(g1_blocks, "Part A", "01-subagents-hooks-guidance.md")
    g1_ovh_raw = find_section(g1_blocks, "Part B", "01-subagents-hooks-guidance.md")
    g1_guid_raw = find_section(g1_blocks, "Part C", "01-subagents-hooks-guidance.md")

    g2_blocks = raw_blocks_by_group["02-clear-lineage"]
    g2_wd_raw = find_section(g2_blocks, "Watchdog", "02-clear-lineage.md")
    check_watchdog_raw(g2_wd_raw, "02-clear-lineage.md")
    g2_raw = {h: find_section(g2_blocks, f"`{h}`", "02-clear-lineage.md") for h in all_six}

    g3_state = raw_blocks_by_group["03-focus-alerts"][0][1]
    g3_st = g3_state.get("static") or {}
    if not isinstance(g3_st, dict) or not g3_st:
        fail_m1b("03-focus-alerts.md raw state missing 'static'")

    g4_blocks = raw_blocks_by_group["04-ts-harness-smoke"]
    g4_wd_raw = find_section(g4_blocks, "Watchdog", "04-ts-harness-smoke.md")
    check_watchdog_raw(g4_wd_raw, "04-ts-harness-smoke.md")
    g4_raw = {h: find_section(g4_blocks, f"`{h}`", "04-ts-harness-smoke.md") for h in ("pi", "omp", "opencode")}

    recomputed_by_group = {
        "01-subagents-hooks-guidance": probe_mods["01-subagents-hooks-guidance"].build_verdicts(g1_sub_raw, g1_ovh_raw, g1_guid_raw, g1_wd_raw),
        "02-clear-lineage": probe_mods["02-clear-lineage"].build_verdicts(g2_raw, g2_wd_raw),
        "03-focus-alerts": probe_mods["03-focus-alerts"].build_verdicts(g3_state),
        "04-ts-harness-smoke": probe_mods["04-ts-harness-smoke"].build_verdicts(g4_raw["pi"], g4_raw["omp"], g4_raw["opencode"], g4_wd_raw),
    }

    for g in expected_groups:
        saved_list = by_group[g]
        recomp_list = recomputed_by_group[g]
        if not isinstance(recomp_list, list) or len(recomp_list) != len(saved_list):
            fail_m1b(f"{g} recomputed verdict count ({len(recomp_list) if isinstance(recomp_list, list) else type(recomp_list).__name__}) != saved count ({len(saved_list)})")
        recomp_by_cid = {r["case_id"]: r for r in recomp_list if isinstance(r, dict) and "case_id" in r}
        for saved in saved_list:
            cid = saved["case_id"]
            if cid not in recomp_by_cid:
                fail_m1b(f"{g} recomputed verdicts missing case_id '{cid}'")
            recomp = recomp_by_cid[cid]
            if not strict_eq(recomp, saved):
                # Report the exact first differing key/value (including type mismatches!)
                all_keys = sorted(set(recomp.keys()) | set(saved.keys()))
                for fk in all_keys:
                    if not strict_eq(recomp.get(fk), saved.get(fk)):
                        if fk == "observations" and isinstance(recomp.get(fk), dict) and isinstance(saved.get(fk), dict):
                            for ok in sorted(set(recomp[fk].keys()) | set(saved[fk].keys())):
                                if not strict_eq(recomp[fk].get(ok), saved[fk].get(ok)):
                                    fail_m1b(
                                        f"raw-telemetry recomputation mismatch on '{cid}' observations['{ok}']: "
                                        f"recomputed={recomp[fk].get(ok)!r} ({type(recomp[fk].get(ok)).__name__}) != "
                                        f"saved={saved[fk].get(ok)!r} ({type(saved[fk].get(ok)).__name__})"
                                    )
                        fail_m1b(
                            f"raw-telemetry recomputation mismatch on '{cid}' field '{fk}': "
                            f"recomputed={recomp.get(fk)!r} ({type(recomp.get(fk)).__name__}) != "
                            f"saved={saved.get(fk)!r} ({type(saved.get(fk)).__name__})"
                        )
                fail_m1b(f"raw-telemetry recomputation mismatch on '{cid}'")

    # 4a. Group 01: independent verifier-side closed typed observations + raw-telemetry invariants
    for h in all_six:
        # Part A
        cid = f"m1b-01-{h}-subagents-hooks"
        obs = all_recs[cid]["observations"]
        raw = g1_sub_raw.get(h)
        if not isinstance(raw, dict):
            fail_m1b(f"01 raw Part A missing harness '{h}'")
        check_raw_meta(cid, raw)
        exp_keys = {
            "probe_script_sha256", "common_lib_sha256",
            "root_send_correlated", "root_reply_correlated", "incoming_mail_correlated",
            "native_incoming_route_verified", "incoming_lookalike_rejected",
            "broker_direct_cli_negative_controls_passed",
            "unrelated_cmd_ignored", "child_join_rejected_by_guard", "child_send_rejected_by_guard",
            "child_rejected_by_guard", "broker_child_writes", "broker_child_registrations",
            "operator_profiles_unchanged",
        }
        for k in (
            "root_send_correlated", "root_reply_correlated", "incoming_mail_correlated",
            "native_incoming_route_verified", "incoming_lookalike_rejected",
            "broker_direct_cli_negative_controls_passed",
            "unrelated_cmd_ignored", "child_join_rejected_by_guard", "child_send_rejected_by_guard",
            "child_rejected_by_guard", "operator_profiles_unchanged",
        ):
            req_bool(cid, obs, k, True)
            if k not in ("operator_profiles_unchanged", "child_rejected_by_guard"):
                req_bool(cid + ":raw", raw, k, True)
        cli_neg = raw.get("broker_direct_cli_negative_controls")
        cli_neg_keys = ("unreg_send_403", "unreg_join_403", "same_sid_noticket_send_403", "same_sid_noticket_join_403")
        if not isinstance(cli_neg, dict):
            fail_m1b(f"case '{cid}' raw broker_direct_cli_negative_controls missing or not dict")
        for ck in cli_neg_keys:
            req_bool(cid + ":raw:cli_neg", cli_neg, ck, True)
        rebuilt_cli_neg_all = all(cli_neg.get(ck) is True for ck in cli_neg_keys)
        req_bool(cid + ":raw:cli_neg", cli_neg, "all_passed", expected=rebuilt_cli_neg_all)
        req_bool(cid + ":raw", raw, "broker_direct_cli_negative_controls_passed", expected=rebuilt_cli_neg_all)
        req_int(cid, obs, "broker_child_writes", expected=0)
        req_int(cid, obs, "broker_child_registrations", expected=0)
        req_int(cid + ":raw", raw, "broker_child_writes", expected=0)
        req_int(cid + ":raw", raw, "broker_child_registrations", expected=0)
        if h in ("claude", "codex", "agy"):
            req_int(cid + ":raw", raw, "rc", expected=0)
            req_int(cid + ":raw", raw, "incoming_turn_rc", expected=0)
            req_bool(cid + ":raw", raw, "child_rejected_by_guard", True)
            req_int(cid + ":raw", raw, "sanitized_event_trace_count", min_val=1)
            tr = raw.get("sanitized_event_trace")
            if type(tr) is not list or len(tr) == 0 or len(tr) > raw["sanitized_event_trace_count"] or not all(isinstance(e, dict) for e in tr):
                fail_m1b(f"case '{cid}' raw sanitized_event_trace missing/invalid")
            if h in ("claude", "codex"):
                has_blocked_child = any(e.get("has_agent_id") is True and e.get("blocked") is True for e in tr)
                has_root_tool = any(e.get("has_agent_id") is False and e.get("has_tool_use_id") is True and e.get("blocked") is False for e in tr)
            else:
                has_blocked_child = any(e.get("is_root") is False and e.get("blocked") is True for e in tr)
                has_root_tool = any(e.get("is_root") is True and e.get("has_tc_id") is True and e.get("blocked") is False for e in tr)
            if not (has_blocked_child and has_root_tool):
                fail_m1b(f"case '{cid}' raw sanitized_event_trace missing required blocked-child or root-tool entry")
        if h == "claude":
            exp_keys |= {"custom_root_rc", "sub_shares_root_session_id", "sub_agent_id_nonempty", "custom_agent_root_hook_observed", "narrow_bash_matcher_only", "claude_purge_ok", "claude_json_verified_clean", "claude_settings_unchanged"}
            req_int(cid, obs, "custom_root_rc", expected=0)
            req_int(cid + ":raw", raw, "custom_root_rc", expected=0)
            req_int(cid + ":raw", raw, "claude_purge_rc", expected=0)
            req_bool(cid + ":raw", raw, "claude_purge_ok", expected=(raw["claude_purge_rc"] == 0))
            req_bool(cid + ":raw", raw, "claude_json_verified_clean", True)
            req_bool(cid + ":raw", raw, "claude_settings_sha_unchanged", True)
            check_claude_config_guard(cid, raw)
            for k in ("sub_shares_root_session_id", "sub_agent_id_nonempty", "custom_agent_root_hook_observed", "narrow_bash_matcher_only", "claude_purge_ok", "claude_json_verified_clean", "claude_settings_unchanged"):
                req_bool(cid, obs, k, True)
        elif h == "codex":
            exp_keys |= {"turn_id_linked", "sub_shares_root_session_id", "sub_agent_id_nonempty", "rollout_parent_matches_root", "narrow_bash_matcher_only"}
            req_eq(cid + ":raw", raw, "hook_trust_override", "dangerously-bypass-hook-trust")
            for k in ("turn_id_linked", "sub_shares_root_session_id", "sub_agent_id_nonempty", "rollout_parent_matches_root", "narrow_bash_matcher_only"):
                req_bool(cid, obs, k, True)
                req_bool(cid + ":raw", raw, k, True)
        elif h == "agy":
            exp_keys |= {"conv_id_differs_root_matches", "sub_source_metadata_shows_child", "narrow_run_command_matcher_only", "cleanup_all_zero", "agy_settings_guard_clean"}
            check_int_zero_list(cid + ":raw", raw, "cleanup_rcs")
            for k in ("conv_id_differs_root_matches", "sub_source_metadata_shows_child", "narrow_run_command_matcher_only", "cleanup_all_zero", "agy_settings_guard_clean"):
                req_bool(cid, obs, k, True)
                req_bool(cid + ":raw", raw, k, True)
        elif h == "pi":
            exp_keys |= {"tool_inventory_checked_dynamically"}
            req_bool(cid, obs, "tool_inventory_checked_dynamically", True)
            req_bool(cid + ":raw", raw, "root_spawned_child_rejected", True)
            ti = raw.get("tool_inventory")
            if not isinstance(ti, dict) or ti.get("inventory_resolved") is not True or ti.get("has_native_subagent_tool") is not False:
                fail_m1b(f"case '{cid}' raw tool_inventory invalid: {ti!r}")
        elif h == "omp":
            exp_keys |= {"in_process_task_subagent_detected"}
            req_bool(cid, obs, "in_process_task_subagent_detected", True)
            req_bool(cid + ":raw", raw, "in_process_task_subagent_detected", True)
            req_bool(cid + ":raw", raw, "child_rejected_by_guard", True)
        elif h == "opencode":
            exp_keys |= {"fail_closed_parent_lookup_enforced", "subagent_parent_vs_fork_distinguished", "call_id_session_msg_tool_matched", "unauth_rejected_401", "listener_closed_on_cleanup"}
            req_bool(cid + ":raw", raw, "child_rejected_by_guard", True)
            for k in ("fail_closed_parent_lookup_enforced", "subagent_parent_vs_fork_distinguished", "call_id_session_msg_tool_matched", "unauth_rejected_401", "listener_closed_on_cleanup"):
                req_bool(cid, obs, k, True)
                req_bool(cid + ":raw", raw, k, True)
            fc_ctrl = raw.get("fail_closed_parent_lookup_controls")
            fc_keys = ("empty", "mismatch", "unavailable", "rejected")
            if not isinstance(fc_ctrl, dict):
                fail_m1b(f"case '{cid}' raw fail_closed_parent_lookup_controls missing or not dict")
            for fk in fc_keys:
                req_bool(cid + ":raw:fc_ctrl", fc_ctrl, fk, True)
            rebuilt_fc_pass = all(fc_ctrl.get(fk) is True for fk in fc_keys)
            req_bool(cid + ":raw:fc_ctrl", fc_ctrl, "passed", expected=rebuilt_fc_pass)
            req_bool(cid + ":raw", raw, "fail_closed_parent_lookup_enforced", expected=rebuilt_fc_pass)
        req_exact_keys(cid, obs, exp_keys)

        # Part B
        cid_o = f"m1b-01-{h}-unjoined-cost"
        obs_o = all_recs[cid_o]["observations"]
        raw_o = g1_ovh_raw.get(h)
        if not isinstance(raw_o, dict):
            fail_m1b(f"01 raw Part B missing harness '{h}'")
        check_raw_meta(cid_o, raw_o)
        exp_keys_o = {
            "probe_script_sha256", "common_lib_sha256", "command_surface_kind",
            "command_surface_installed", "command_surface_loaded", "api_prompt_digest_observable",
            "mcp_tools_added", "idle_ready_observed", "zero_startup_model_turns",
            "operator_profiles_unchanged",
        }
        for k in ("command_surface_installed", "command_surface_loaded", "idle_ready_observed", "zero_startup_model_turns", "operator_profiles_unchanged"):
            req_bool(cid_o, obs_o, k, True)
            if k != "operator_profiles_unchanged":
                req_bool(cid_o + ":raw", raw_o, k, True)
        req_int(cid_o, obs_o, "mcp_tools_added", expected=0)
        req_int(cid_o + ":raw", raw_o, "mcp_tools_added", expected=0)
        if h in ("pi", "omp", "opencode"):
            exp_keys_o |= {"system_chars_delta", "system_prompt_sha256_equal", "tools_sha256_equal", "system_sha256_baseline", "system_sha256_installed", "startup_api_calls"}
            req_nonempty_str(cid_o, obs_o, "command_surface_kind")
            req_bool(cid_o, obs_o, "api_prompt_digest_observable", True)
            req_int(cid_o + ":raw", raw_o, "system_chars_baseline", min_val=1)
            req_int(cid_o + ":raw", raw_o, "system_chars_installed", min_val=1)
            req_int(cid_o + ":raw", raw_o, "system_chars_delta", expected=(raw_o["system_chars_installed"] - raw_o["system_chars_baseline"]))
            req_int(cid_o, obs_o, "system_chars_delta", expected=0)
            req_int(cid_o + ":raw", raw_o, "system_chars_delta", expected=0)
            req_int(cid_o, obs_o, "startup_api_calls", expected=0)
            req_int(cid_o + ":raw", raw_o, "startup_api_calls", expected=0)
            req_bool(cid_o, obs_o, "system_prompt_sha256_equal", True)
            req_bool(cid_o, obs_o, "tools_sha256_equal", True)
            req_hex64(cid_o, obs_o, "system_sha256_baseline")
            req_eq(cid_o, obs_o, "system_sha256_installed", obs_o["system_sha256_baseline"])
            req_eq(cid_o + ":raw", raw_o, "system_sha256_baseline", obs_o["system_sha256_baseline"])
            req_eq(cid_o + ":raw", raw_o, "system_sha256_installed", obs_o["system_sha256_installed"])
            req_bool(cid_o + ":raw", raw_o, "system_prompt_sha256_equal", expected=strict_eq(raw_o["system_sha256_baseline"], raw_o["system_sha256_installed"]))
            if h == "opencode":
                exp_keys_o |= {"unauth_rejected_401", "listener_closed_on_cleanup"}
                req_bool(cid_o, obs_o, "unauth_rejected_401", True)
                req_bool(cid_o, obs_o, "listener_closed_on_cleanup", True)
        elif h == "codex":
            exp_keys_o |= {"legacy_prompts_rejection_observed", "legacy_prompts_dir_supported", "system_chars_delta", "same_thread_turn2_verified", "installed_prefix_stable_across_turns", "tools_sha256_equal", "system_sha256_baseline", "system_sha256_installed", "startup_api_calls"}
            req_eq(cid_o, obs_o, "command_surface_kind", "skill_catalog")
            req_bool(cid_o, obs_o, "legacy_prompts_rejection_observed", True)
            req_bool(cid_o + ":raw", raw_o, "legacy_prompts_rejection_observed", True)
            req_nonempty_str(cid_o + ":raw", raw_o, "legacy_prompts_rejection_sample")
            req_bool(cid_o, obs_o, "legacy_prompts_dir_supported", False)
            req_bool(cid_o, obs_o, "api_prompt_digest_observable", True)
            req_int(cid_o + ":raw", raw_o, "system_chars_baseline", min_val=1)
            req_int(cid_o + ":raw", raw_o, "system_chars_installed", min_val=1)
            req_int(cid_o + ":raw", raw_o, "system_chars_delta", expected=(raw_o["system_chars_installed"] - raw_o["system_chars_baseline"]))
            req_int(cid_o, obs_o, "system_chars_delta", min_val=0, max_val=300)
            req_int(cid_o + ":raw", raw_o, "system_chars_delta", expected=obs_o["system_chars_delta"])
            req_bool(cid_o, obs_o, "same_thread_turn2_verified", True)
            req_bool(cid_o + ":raw", raw_o, "same_thread_turn2_verified", True)
            req_bool(cid_o, obs_o, "installed_prefix_stable_across_turns", True)
            req_bool(cid_o, obs_o, "tools_sha256_equal", True)
            req_hex64(cid_o, obs_o, "system_sha256_baseline")
            req_hex64(cid_o, obs_o, "system_sha256_installed")
            req_eq(cid_o + ":raw", raw_o, "system_sha256_installed_turn2", obs_o["system_sha256_installed"])
            req_bool(cid_o + ":raw", raw_o, "installed_prefix_stable_across_turns", expected=strict_eq(raw_o["system_sha256_installed"], raw_o["system_sha256_installed_turn2"]))
            req_bool(cid_o + ":raw", raw_o, "system_prompt_sha256_equal", expected=strict_eq(raw_o["system_sha256_baseline"], raw_o["system_sha256_installed"]))
            req_int(cid_o, obs_o, "startup_api_calls", expected=0)
            req_int(cid_o + ":raw", raw_o, "startup_api_calls", expected=0)
        elif h == "claude":
            exp_keys_o |= {"stream_json_init_verified", "tools_sha256_equal", "tools_delta", "transcript_path_observed", "startup_assistant_turns", "claude_purge_ok", "claude_json_verified_clean", "claude_settings_unchanged"}
            req_eq(cid_o, obs_o, "command_surface_kind", "plugin_slash_command")
            req_bool(cid_o, obs_o, "api_prompt_digest_observable", False)
            for k in ("stream_json_init_verified", "tools_sha256_equal", "transcript_path_observed", "claude_purge_ok", "claude_json_verified_clean", "claude_settings_unchanged"):
                req_bool(cid_o, obs_o, k, True)
            req_bool(cid_o + ":raw", raw_o, "transcript_path_observed", True)
            req_int(cid_o + ":raw", raw_o, "slash_commands_baseline_count", min_val=1)
            req_int(cid_o + ":raw", raw_o, "slash_commands_installed_count", min_val=raw_o["slash_commands_baseline_count"] + 1)
            req_int(cid_o, obs_o, "tools_delta", expected=0)
            req_int(cid_o, obs_o, "startup_assistant_turns", expected=0)
            req_int(cid_o + ":raw", raw_o, "startup_assistant_turns", expected=0)
            req_int(cid_o + ":raw", raw_o, "claude_purge_rc", expected=0)
            req_bool(cid_o + ":raw", raw_o, "claude_purge_ok", expected=(raw_o["claude_purge_rc"] == 0))
        elif h == "agy":
            exp_keys_o |= {"preinv_intercept_rc", "intercept_planner_turns", "startup_planner_turns", "hook_within_150ms", "hook_e2e_roundtrip_ms", "hook_e2e_max_ms", "cleanup_all_zero", "agy_settings_guard_clean"}
            req_eq(cid_o, obs_o, "command_surface_kind", "preinvocation_hook_intercept")
            req_bool(cid_o, obs_o, "api_prompt_digest_observable", False)
            req_int(cid_o, obs_o, "preinv_intercept_rc", expected=3)
            req_int(cid_o, obs_o, "intercept_planner_turns", expected=0)
            req_int(cid_o, obs_o, "startup_planner_turns", expected=0)
            req_bool(cid_o, obs_o, "hook_within_150ms", True)
            req_num_range(cid_o, obs_o, "hook_e2e_roundtrip_ms", 0.0, 150.0)
            req_num_range(cid_o, obs_o, "hook_e2e_max_ms", 0.0, 150.0)
            req_num_range(cid_o + ":raw", raw_o, "hook_e2e_roundtrip_ms", 0.0, 150.0)
            req_num_range(cid_o + ":raw", raw_o, "hook_e2e_max_ms", 0.0, 150.0)
            if float(raw_o["hook_e2e_roundtrip_ms"]) > float(raw_o["hook_e2e_max_ms"]):
                fail_m1b(f"case '{cid_o}' raw hook_e2e_roundtrip_ms > hook_e2e_max_ms")
            req_bool(cid_o + ":raw", raw_o, "hook_within_150ms", expected=(float(raw_o["hook_e2e_max_ms"]) <= 150.0))
            req_bool(cid_o, obs_o, "cleanup_all_zero", True)
            req_bool(cid_o, obs_o, "agy_settings_guard_clean", True)
        req_exact_keys(cid_o, obs_o, exp_keys_o)

        # Part C
        cid_g = f"m1b-01-{h}-guidance-order"
        obs_g = all_recs[cid_g]["observations"]
        raw_g = g1_guid_raw.get(h)
        if not isinstance(raw_g, dict):
            fail_m1b(f"01 raw Part C missing harness '{h}'")
        check_raw_meta(cid_g, raw_g)
        exp_keys_g = {
            "probe_script_sha256", "common_lib_sha256",
            "real_compaction_triggered", "compaction_completed", "true_service_restart",
            "recovered_from_persisted_db", "zero_post_compact_human_stdin",
            "idle_mail_1_acked", "mail_1_answer_not_in_prompt", "mail_1_reply_verified",
            "guidance_delivered_with_or_before_mail_1", "mail_2_delivered",
            "mail_2_reply_verified", "reply_previews_nonempty",
            "guidance_inject_count", "operator_profiles_unchanged",
        }
        for k in (
            "real_compaction_triggered", "compaction_completed", "true_service_restart",
            "recovered_from_persisted_db", "zero_post_compact_human_stdin",
            "idle_mail_1_acked", "mail_1_answer_not_in_prompt", "mail_1_reply_verified",
            "guidance_delivered_with_or_before_mail_1", "mail_2_delivered",
            "mail_2_reply_verified", "reply_previews_nonempty", "operator_profiles_unchanged",
        ):
            req_bool(cid_g, obs_g, k, True)
            if k not in ("reply_previews_nonempty", "operator_profiles_unchanged"):
                req_bool(cid_g + ":raw", raw_g, k, True)
        req_nonempty_str(cid_g + ":raw", raw_g, "first_post_reply_preview")
        req_nonempty_str(cid_g + ":raw", raw_g, "second_post_reply_preview")
        req_int(cid_g, obs_g, "guidance_inject_count", expected=1)
        req_int(cid_g + ":raw", raw_g, "guidance_inject_count", expected=1)
        if h == "claude":
            exp_keys_g |= {"claude_purge_ok", "claude_json_verified_clean", "claude_settings_unchanged"}
            req_int(cid_g + ":raw", raw_g, "claude_purge_rc", expected=0)
            req_bool(cid_g + ":raw", raw_g, "claude_purge_ok", expected=(raw_g["claude_purge_rc"] == 0))
            for k in ("claude_purge_ok", "claude_json_verified_clean", "claude_settings_unchanged"):
                req_bool(cid_g, obs_g, k, True)
        elif h == "codex":
            exp_keys_g |= {"rollout_has_compacted", "notif_has_compacted", "idle_poll_timed_out"}
            req_bool(cid_g, obs_g, "rollout_has_compacted", True)
            req_bool(cid_g, obs_g, "notif_has_compacted", True)
            req_bool(cid_g, obs_g, "idle_poll_timed_out", False)
            req_bool(cid_g + ":raw", raw_g, "rollout_has_compacted", True)
            req_bool(cid_g + ":raw", raw_g, "notif_has_compacted", True)
            req_bool(cid_g + ":raw", raw_g, "idle_poll_timed_out", False)
        elif h == "agy":
            exp_keys_g |= {"checkpoint_count_before", "checkpoint_count_after", "inv_is_explicit_int", "guidance_ack_committed_after_stop", "monotonic_clock_source", "ordering_timestamps_valid", "stop_counts_strict", "send_message_1_rc", "send_message_2_rc", "cleanup_rc", "agy_settings_guard_clean"}
            req_int(cid_g, obs_g, "checkpoint_count_before", min_val=0)
            req_int(cid_g, obs_g, "checkpoint_count_after", min_val=obs_g["checkpoint_count_before"] + 1)
            req_eq(cid_g, obs_g, "monotonic_clock_source", "broker_monotonic_ns")
            req_eq(cid_g + ":raw", raw_g, "monotonic_clock_source", "broker_monotonic_ns")
            deltas = raw_g.get("monotonic_ordering_deltas_ms")
            if not isinstance(deltas, dict) or not all(
                type(deltas.get(dk)) in (int, float) and float(deltas[dk]) > 0.0
                for dk in ("ack_after_inject_ms", "mail2_preinv_after_ack_ms", "mail2_stop_after_preinv_ms")
            ):
                fail_m1b(f"case '{cid_g}' raw monotonic_ordering_deltas_ms invalid: {deltas!r}")
            for k in ("inv_is_explicit_int", "guidance_ack_committed_after_stop", "ordering_timestamps_valid", "stop_counts_strict", "agy_settings_guard_clean"):
                req_bool(cid_g, obs_g, k, True)
            req_bool(cid_g + ":raw", raw_g, "guidance_ack_committed_after_stop", True)
            req_bool(cid_g + ":raw", raw_g, "ordering_timestamps_valid", True)
            req_int(cid_g, obs_g, "send_message_1_rc", expected=0)
            req_int(cid_g, obs_g, "send_message_2_rc", expected=0)
            req_int(cid_g, obs_g, "cleanup_rc", expected=0)
            req_int(cid_g + ":raw", raw_g, "send_message_1_rc", expected=0)
            req_int(cid_g + ":raw", raw_g, "send_message_2_rc", expected=0)
            req_int(cid_g + ":raw", raw_g, "cleanup_rc", expected=0)
            check_int_zero_list(cid_g + ":raw", raw_g, "cleanup_rcs")
        elif h in ("pi", "omp"):
            exp_keys_g |= {"compaction_on_complete", "jsonl_compaction_entry_present", "compaction_err_none", "guidance_ack_after_context_splice"}
            for k in ("compaction_on_complete", "jsonl_compaction_entry_present", "compaction_err_none", "guidance_ack_after_context_splice"):
                req_bool(cid_g, obs_g, k, True)
            req_bool(cid_g + ":raw", raw_g, "compaction_on_complete", True)
            req_bool(cid_g + ":raw", raw_g, "jsonl_compaction_entry_present", True)
            if raw_g.get("compaction_err") is not None:
                fail_m1b(f"case '{cid_g}' raw compaction_err must be None (got {raw_g.get('compaction_err')!r})")
            req_bool(cid_g + ":raw", raw_g, "guidance_ack_after_context_splice", True)
        elif h == "opencode":
            exp_keys_g |= {"compaction_status_completed", "compaction_idle_observed", "mail_1_id_matched", "mail_2_id_matched", "guidance_marked_post_submit", "first_response_bound_to_mail_1", "system_sha256_unchanged", "unauth_rejected_401", "listener_closed_on_cleanup"}
            for k in ("compaction_status_completed", "compaction_idle_observed", "mail_1_id_matched", "mail_2_id_matched", "guidance_marked_post_submit", "first_response_bound_to_mail_1", "system_sha256_unchanged", "unauth_rejected_401", "listener_closed_on_cleanup"):
                req_bool(cid_g, obs_g, k, True)
                req_bool(cid_g + ":raw", raw_g, k, True)
            req_hex64(cid_g + ":raw", raw_g, "system_sha256_before")
            req_hex64(cid_g + ":raw", raw_g, "system_sha256_after")
            req_bool(cid_g + ":raw", raw_g, "system_sha256_unchanged", expected=strict_eq(raw_g["system_sha256_before"], raw_g["system_sha256_after"]))
        req_exact_keys(cid_g, obs_g, exp_keys_g)

    # 4b. Group 02: clear-lineage (6) + independent raw event/derived-from/queue re-derivation
    cc2_cid = "m1b-02-claude-clear-lineage"
    cc2 = all_recs[cc2_cid]["observations"]
    cc2_r = g2_raw["claude"]
    check_raw_meta(cc2_cid, cc2_r)
    req_int(cc2_cid, cc2, "session_end_clear_count", expected=1)
    req_int(cc2_cid, cc2, "session_start_clear_count", expected=1)
    for k in ("event_order_valid", "same_process_paired", "paired_old_sid_matches_startup", "pid_still_alive_after_clear", "derived_from_via_clear_verified", "live_second_window_attached", "live_second_window_blocked_reclaim", "win2_session_end_observed", "reclaim_allowed_after_detach_with_live_pid", "plugin_control_delivery_verified", "reset_while_queued_no_bleed", "claude_purge_ok", "claude_json_verified_clean", "claude_settings_unchanged", "operator_profiles_unchanged"):
        req_bool(cc2_cid, cc2, k, True)
    req_exact_keys(cc2_cid, cc2, {"probe_script_sha256", "common_lib_sha256", "session_end_clear_count", "session_start_clear_count", "event_order_valid", "same_process_paired", "paired_old_sid_matches_startup", "pid_still_alive_after_clear", "derived_from_via_clear_verified", "live_second_window_attached", "live_second_window_blocked_reclaim", "win2_session_end_observed", "reclaim_allowed_after_detach_with_live_pid", "plugin_control_delivery_verified", "reset_while_queued_no_bleed", "claude_purge_ok", "claude_json_verified_clean", "claude_settings_unchanged", "operator_profiles_unchanged"})
    req_int(cc2_cid + ":raw", cc2_r, "claude_purge_rc", expected=0)
    req_bool(cc2_cid + ":raw", cc2_r, "claude_purge_ok", expected=(cc2_r["claude_purge_rc"] == 0))
    req_bool(cc2_cid + ":raw", cc2_r, "claude_json_verified_clean", True)
    req_bool(cc2_cid + ":raw", cc2_r, "claude_settings_sha_unchanged", True)
    check_claude_config_guard(cc2_cid, cc2_r)
    req_bool(cc2_cid + ":raw", cc2_r, "plugin_control_delivery_verified", True)
    req_bool(cc2_cid + ":raw", cc2_r, "plugin_ctrl_post_acked", True)
    req_bool(cc2_cid + ":raw", cc2_r, "plugin_acked_queued_mail_on_new_sid", False)
    req_int(cc2_cid + ":raw", cc2_r, "plugin_poll_count_pre", min_val=1)
    req_nonempty_str(cc2_cid + ":raw", cc2_r, "new_sid_assistant_reply_preview")
    ev_list = cc2_r.get("events_recorded")
    if not isinstance(ev_list, list) or len(ev_list) < 4:
        fail_m1b(f"{cc2_cid} raw events_recorded missing/too short")
    for idx_e, ev in enumerate(ev_list):
        if not isinstance(ev, dict) or type(ev.get("ppid")) is not int or ev["ppid"] <= 0:
            fail_m1b(f"{cc2_cid} raw events_recorded[{idx_e}].ppid must be positive strict int (got {ev.get('ppid') if isinstance(ev, dict) else ev!r})")
    st_sid = cc2_r.get("startup_sid")
    new_sid = cc2_r.get("start_clear_sid")
    if not (isinstance(st_sid, str) and st_sid and isinstance(new_sid, str) and new_sid and st_sid != new_sid):
        fail_m1b(f"{cc2_cid} raw startup_sid/start_clear_sid must be distinct non-empty strings")
    end_clears = [(i, e) for i, e in enumerate(ev_list) if isinstance(e, dict) and e.get("event") == "SessionEnd" and e.get("reason") == "clear"]
    start_clears = [(i, e) for i, e in enumerate(ev_list) if isinstance(e, dict) and e.get("event") == "SessionStart" and e.get("source") == "clear"]
    if len(end_clears) != 1 or len(start_clears) != 1:
        fail_m1b(f"{cc2_cid} raw events_recorded clear counts invalid: end={len(end_clears)}, start={len(start_clears)}")
    end_ppid = end_clears[0][1].get("ppid")
    start_ppid = start_clears[0][1].get("ppid")
    req_int(cc2_cid + ":raw", cc2_r, "proc1_pid", min_val=1)
    proc1_pid = cc2_r["proc1_pid"]
    if not (
        end_clears[0][0] < start_clears[0][0]
        and strict_eq(end_clears[0][1].get("session_id"), st_sid)
        and strict_eq(start_clears[0][1].get("session_id"), new_sid)
        and type(end_ppid) is int
        and strict_eq(end_ppid, start_ppid)
        and strict_eq(end_ppid, proc1_pid)
    ):
        fail_m1b(f"{cc2_cid} raw events_recorded clear pairing mismatch")
    df_rec = cc2_r.get("derived_from_record")
    if not (isinstance(df_rec, dict) and df_rec.get("type") == "derived-from" and df_rec.get("sessionId") == new_sid and any(isinstance(s, dict) and s.get("id") == st_sid and s.get("via") == "clear" for s in (df_rec.get("sessions") or []))):
        fail_m1b(f"{cc2_cid} raw derived_from_record does not link {new_sid!r} -> {st_sid!r} via 'clear'")
    for sk in ("event_order_valid", "same_process_paired", "derived_from_valid"):
        req_bool(cc2_cid + ":raw", cc2_r, sk, True)
    req_int(cc2_cid + ":raw", cc2_r, "end_clear_count", expected=1)
    req_int(cc2_cid + ":raw", cc2_r, "start_clear_count", expected=1)

    cx2_cid = "m1b-02-codex-clear-lineage"
    cx2 = all_recs[cx2_cid]["observations"]
    cx2_r = g2_raw["codex"]
    check_raw_meta(cx2_cid, cx2_r)
    req_eq(cx2_cid + ":raw", cx2_r, "hook_trust_override", "dangerously-bypass-hook-trust")
    req_int(cx2_cid, cx2, "session_start_count", expected=3)
    req_int(cx2_cid, cx2, "session_end_count", expected=0)
    req_int(cx2_cid, cx2, "queued_before_reset_count", expected=1)
    req_int(cx2_cid, cx2, "thread_b_queue_count", expected=0)
    req_eq(cx2_cid, cx2, "session_start_sources", ["startup", "clear", "startup"])
    req_bool(cx2_cid, cx2, "clear_or_new_has_previous_id_field", False)
    for k in ("clear_created_new_sid_with_source_clear", "all_three_sids_distinct", "same_ppid_across_clear_and_new", "fork_rollout_matches_sid_1", "reset_while_queued_distinct_threads", "thread_a_busy_observed", "reset_while_queued_queue_add_ok", "queue_list_a_ok", "queue_list_b_ok", "queued_envelope_id_matched", "reset_while_queued_thread_b_clean", "reset_while_queued_no_bleed", "operator_profiles_unchanged"):
        req_bool(cx2_cid, cx2, k, True)
    req_exact_keys(cx2_cid, cx2, {"probe_script_sha256", "common_lib_sha256", "clear_created_new_sid_with_source_clear", "session_start_count", "session_end_count", "all_three_sids_distinct", "same_ppid_across_clear_and_new", "session_start_sources", "clear_or_new_has_previous_id_field", "fork_rollout_matches_sid_1", "reset_while_queued_distinct_threads", "thread_a_busy_observed", "reset_while_queued_queue_add_ok", "queue_list_a_ok", "queue_list_b_ok", "queued_before_reset_count", "queued_envelope_id_matched", "thread_b_queue_count", "reset_while_queued_thread_b_clean", "reset_while_queued_no_bleed", "operator_profiles_unchanged"})
    for sk in ("sid_1", "sid_2_after_clear", "sid_3_after_new"):
        req_nonempty_str(cx2_cid + ":raw", cx2_r, sk)
    if len({cx2_r["sid_1"], cx2_r["sid_2_after_clear"], cx2_r["sid_3_after_new"]}) != 3:
        fail_m1b(f"{cx2_cid} raw sid_1/sid_2_after_clear/sid_3_after_new must be 3 distinct non-empty strings")
    rq_raw = cx2_r.get("reset_while_queued") or {}
    req_bool(cx2_cid + ":raw", rq_raw, "distinct_threads", True)
    req_bool(cx2_cid + ":raw", rq_raw, "thread_a_busy_observed", True)
    req_bool(cx2_cid + ":raw", rq_raw, "queue_add_ok", True)
    req_bool(cx2_cid + ":raw", rq_raw, "queue_list_a_ok", True)
    req_bool(cx2_cid + ":raw", rq_raw, "queue_list_b_ok", True)
    req_bool(cx2_cid + ":raw", rq_raw, "queued_envelope_id_matched", True)
    req_bool(cx2_cid + ":raw", rq_raw, "thread_b_clean_token_observed", True)
    req_bool(cx2_cid + ":raw", rq_raw, "thread_a_queued_token_bled_into_thread_b", False)
    req_bool(cx2_cid + ":raw", rq_raw, "turn_b_started", True)
    req_nonempty_str(cx2_cid + ":raw", rq_raw, "thread_a_id")
    req_nonempty_str(cx2_cid + ":raw", rq_raw, "thread_b_id")
    if rq_raw["thread_a_id"] == rq_raw["thread_b_id"]:
        fail_m1b(f"{cx2_cid} raw reset_while_queued thread_a_id/thread_b_id must be distinct")
    req_int(cx2_cid + ":raw", rq_raw, "queued_before_reset_count", expected=1)
    req_int(cx2_cid + ":raw", rq_raw, "thread_b_queue_count", expected=0)
    req_nonempty_str(cx2_cid + ":raw", rq_raw, "thread_b_assistant_reply_preview")

    ag2_cid = "m1b-02-agy-clear-lineage"
    ag2 = all_recs[ag2_cid]["observations"]
    ag2_r = g2_raw["agy"]
    check_raw_meta(ag2_cid, ag2_r)
    for k in ("distinct_conversation_ids", "cid_2_equals_root", "session_end_hook_configured", "cleanup_all_zero", "operator_profiles_unchanged"):
        req_bool(ag2_cid, ag2, k, True)
    req_int(ag2_cid, ag2, "session_end_events_observed", expected=0)
    req_bool(ag2_cid, ag2, "has_predecessor_lineage", False)
    req_bool(ag2_cid, ag2, "session_end_hook_supported", False)
    req_bool(ag2_cid + ":raw", ag2_r, "agy_settings_guard_clean", True)
    req_int(ag2_cid + ":raw", ag2_r, "cleanup_cids_count", min_val=2)
    check_int_zero_list(ag2_cid + ":raw", ag2_r, "cleanup_rcs")
    req_nonempty_str(ag2_cid + ":raw", ag2_r, "cid_1")
    req_nonempty_str(ag2_cid + ":raw", ag2_r, "cid_2")
    if ag2_r["cid_1"] == ag2_r["cid_2"]:
        fail_m1b(f"{ag2_cid} raw cid_1/cid_2 must be distinct")
    req_exact_keys(ag2_cid, ag2, {"probe_script_sha256", "common_lib_sha256", "distinct_conversation_ids", "cid_2_equals_root", "has_predecessor_lineage", "session_end_hook_configured", "session_end_events_observed", "session_end_hook_supported", "cleanup_all_zero", "operator_profiles_unchanged"})

    pi2_cid = "m1b-02-pi-clear-lineage"
    pi2 = all_recs[pi2_cid]["observations"]
    pi2_r = g2_raw["pi"]
    check_raw_meta(pi2_cid, pi2_r)
    req_eq(pi2_cid, pi2, "new_reason", "new")
    req_bool(pi2_cid, pi2, "new_has_parent_session_in_header", False)
    for k in ("distinct_sids", "prev_file_matches_startup_file", "fork_distinct_from_new", "resume_keeps_same_sid_and_not_new", "switch_back_distinct_from_new", "operator_profiles_unchanged"):
        req_bool(pi2_cid, pi2, k, True)
    req_eq(pi2_cid + ":raw", pi2_r, "switch_reason", "resume")
    req_bool(pi2_cid + ":raw", pi2_r, "fork_header_parent_session_matches", True)
    req_nonempty_str(pi2_cid + ":raw", pi2_r, "startup_sid")
    req_nonempty_str(pi2_cid + ":raw", pi2_r, "new_sid")
    if pi2_r["startup_sid"] == pi2_r["new_sid"]:
        fail_m1b(f"{pi2_cid} raw startup_sid == new_sid")
    req_eq(pi2_cid + ":raw", pi2_r, "resume_sid", pi2_r["startup_sid"])
    req_nonempty_str(pi2_cid + ":raw", pi2_r, "startup_file")
    req_eq(pi2_cid + ":raw", pi2_r, "new_prev_file", pi2_r["startup_file"])
    req_exact_keys(pi2_cid, pi2, {"probe_script_sha256", "common_lib_sha256", "distinct_sids", "new_reason", "prev_file_matches_startup_file", "new_has_parent_session_in_header", "fork_distinct_from_new", "resume_keeps_same_sid_and_not_new", "switch_back_distinct_from_new", "operator_profiles_unchanged"})

    om2_cid = "m1b-02-omp-clear-lineage"
    om2 = all_recs[om2_cid]["observations"]
    om2_r = g2_raw["omp"]
    check_raw_meta(om2_cid, om2_r)
    req_eq(om2_cid, om2, "switch_event_name", "session_switch")
    req_eq(om2_cid, om2, "switch_reason", "new")
    for k in ("distinct_sids", "prev_file_matches_startup_file", "switch_header_fork_trigger_none", "resume_keeps_same_sid_no_switch_new", "operator_profiles_unchanged"):
        req_bool(om2_cid, om2, k, True)
    req_nonempty_str(om2_cid + ":raw", om2_r, "startup_sid")
    req_nonempty_str(om2_cid + ":raw", om2_r, "switch_sid")
    if om2_r["startup_sid"] == om2_r["switch_sid"]:
        fail_m1b(f"{om2_cid} raw startup_sid == switch_sid")
    req_eq(om2_cid + ":raw", om2_r, "resume_sid", om2_r["startup_sid"])
    req_nonempty_str(om2_cid + ":raw", om2_r, "startup_file")
    req_eq(om2_cid + ":raw", om2_r, "switch_prev_file", om2_r["startup_file"])
    req_exact_keys(om2_cid, om2, {"probe_script_sha256", "common_lib_sha256", "distinct_sids", "switch_event_name", "switch_reason", "prev_file_matches_startup_file", "switch_header_fork_trigger_none", "resume_keeps_same_sid_no_switch_new", "operator_profiles_unchanged"})

    oc2_cid = "m1b-02-opencode-clear-lineage"
    oc2 = all_recs[oc2_cid]["observations"]
    oc2_r = g2_raw["opencode"]
    check_raw_meta(oc2_cid, oc2_r)
    req_bool(oc2_cid, oc2, "new_has_predecessor_lineage", False)
    for k in ("distinct_new_sid", "fork_matches_orig_and_not_subagent", "unauth_rejected_401", "listener_closed_on_cleanup", "operator_profiles_unchanged"):
        req_bool(oc2_cid, oc2, k, True)
    req_int(oc2_cid + ":raw", oc2_r, "unauth_http_status", expected=401)
    req_nonempty_str(oc2_cid + ":raw", oc2_r, "orig_sid")
    req_nonempty_str(oc2_cid + ":raw", oc2_r, "new_sid")
    if oc2_r["orig_sid"] == oc2_r["new_sid"]:
        fail_m1b(f"{oc2_cid} raw orig_sid == new_sid")
    req_eq(oc2_cid + ":raw", oc2_r, "fork_source_session_id", oc2_r["orig_sid"])
    for nk in ("new_parent_id", "new_fork", "fork_parent_id"):
        if nk not in oc2_r or oc2_r[nk] is not None:
            fail_m1b(f"{oc2_cid} raw '{nk}' must be present and None (got {oc2_r.get(nk)!r})")
    req_exact_keys(oc2_cid, oc2, {"probe_script_sha256", "common_lib_sha256", "distinct_new_sid", "new_has_predecessor_lineage", "fork_matches_orig_and_not_subagent", "unauth_rejected_401", "listener_closed_on_cleanup", "operator_profiles_unchanged"})

    # 4c. Group 03: focus-alerts (6) — full per-phase bindings, chronology, post integrity, & request-bound daemon logs (R3-H6, R3-M1)
    f_cids = [
        "m1b-03-macos-codesign-status",
        "m1b-03-macos-entitlements-plist",
        "m1b-03-macos-notification-permission",
        "m1b-03-macos-focus-allowed",
        "m1b-03-macos-focus-denied",
        "m1b-03-macos-sosumi-audio",
    ]
    ref_bind = {}
    for k in ("run_id", "macos_build", "bundle_id", "binary_sha256"):
        req_nonempty_str(f_cids[0], all_recs[f_cids[0]]["observations"], k)
        ref_bind[k] = all_recs[f_cids[0]]["observations"][k]
    req_hex64(f_cids[0], all_recs[f_cids[0]]["observations"], "binary_sha256", forbid_all_zero=True)
    req_eq("m1b-03:raw", g3_st, "run_id", ref_bind["run_id"])
    req_eq("m1b-03:raw", g3_st, "macos_build", ref_bind["macos_build"])
    req_eq("m1b-03:raw", g3_st, "probe_script_sha256", probe_shas["03-focus-alerts"])
    req_eq("m1b-03:raw", g3_st, "common_lib_sha256", common_sha)
    req_eq("m1b-03:raw", g3_st.get("main_app") or {}, "binary_sha256", ref_bind["binary_sha256"])
    req_eq("m1b-03:raw", g3_st.get("main_app") or {}, "bundle_id", ref_bind["bundle_id"])
    req_eq("m1b-03:raw", g3_st.get("main_app") or {}, "bundle_id", "dev.callyard.notifier.probe")
    for fc in f_cids:
        check_raw_meta(fc, g3_st, is_focus=True)
        fobs = all_recs[fc]["observations"]
        for k, v in ref_bind.items():
            req_eq(fc, fobs, k, v)

    def check_focus_raw_post(phase_name, ph):
        if not isinstance(ph, dict):
            fail_m1b(f"03 raw state missing '{phase_name}'")
        for k in ("run_id", "macos_build", "bundle_id", "binary_sha256"):
            req_eq(f"03:{phase_name}", ph, k, ref_bind[k])
        req_eq(f"03:{phase_name}", ph, "probe_script_sha256", probe_shas["03-focus-alerts"])
        req_eq(f"03:{phase_name}", ph, "common_lib_sha256", common_sha)
        req_id = ph.get("request_id")
        post = ph.get("post_result") or {}
        logs = ph.get("daemon_logs") or {}
        lines = logs.get("matched_log_lines")
        dc = post.get("deliveredCount")
        mdc = post.get("matchedDeliveredCount")
        if not (
            isinstance(req_id, str)
            and req_id
            and post.get("mode") == "post"
            and post.get("authorizationStatus") == "authorized"
            and post.get("bundleIdentifier") == "dev.callyard.notifier.probe"
            and post.get("requestedId") == req_id
            and post.get("requestedLevel") == "timeSensitive"
            and post.get("requestedSound") == "Sosumi.aiff"
            and post.get("addError") == "none"
            and type(dc) is int
            and type(mdc) is int
            and mdc == 1
            and dc >= mdc
            and isinstance(lines, list)
            and len(lines) >= 3
            and all(isinstance(ln, str) for ln in lines)
        ):
            fail_m1b(f"03 raw '{phase_name}' failed post/count/bundle/level/auth integrity check")
        supp = logs.get("interruption_suppression")
        reason = logs.get("resolution_reason")
        bid = "dev.callyard.notifier.probe"
        has_reduce = any("Reducing interruption level from .timeSensitive" in ln and bid in ln for ln in lines)
        has_dnd = any(
            "DNDClientEventBehavior" in ln
            and f"identifier: '{req_id}'" in ln
            and f"bundleIdentifier: {bid}" in ln
            and isinstance(supp, str)
            and f"interruptionSuppression: {supp}" in ln
            and isinstance(reason, str)
            and f"resolutionReason: {reason}" in ln
            for ln in lines
        )
        has_deliver = any(
            "Delivering <NotificationRecord" in ln
            and f'app:"{bid}"' in ln
            and f'req:"{req_id}"' in ln
            and "effectiveStyle: banner" in ln
            and "hasSound: true" in ln
            and "shouldPresent: true" in ln
            for ln in lines
        )
        if not (has_reduce and has_dnd and has_deliver):
            fail_m1b(f"03 raw '{phase_name}' daemon_logs.matched_log_lines missing request-bound reduce/DND/Delivering entries")
        req_int(f"03:{phase_name}", ph, "open_rc", expected=0)
        for lk in ("request_id_matched", "reduced_from_time_sensitive", "should_present", "has_sound"):
            req_bool(f"03:{phase_name}:logs", logs, lk, True)
        if phase_name == "focus_denied":
            has_muted = any(
                "Not playing sound" in ln
                and f'app:"{bid}"' in ln
                and f'req:"{req_id}"' in ln
                and "isMuted: true" in ln
                for ln in lines
            )
            if not has_muted:
                fail_m1b(f"03 raw 'focus_denied' daemon_logs.matched_log_lines missing request-bound 'Not playing sound ... isMuted: true'")
            pfb = ph.get("paired_fallback_nssound")
            if not isinstance(pfb, dict):
                fail_m1b("03 raw 'focus_denied' missing paired_fallback_nssound object")
            for pfk in ("nsSoundLoaded", "pathExists", "playRequested", "nsSoundPlayStarted", "nsSoundDidFinishPlaying", "nsSoundFinishFlag"):
                req_bool("03:focus_denied:fallback", pfb, pfk, True)
            req_int("03:focus_denied:fallback", pfb, "open_rc", expected=0)
        return req_id

    off_req_id = check_focus_raw_post("focus_off", g3_state.get("focus_off"))
    deny_req_id = check_focus_raw_post("focus_denied", g3_state.get("focus_denied"))
    allow_req_id = check_focus_raw_post("focus_allowed", g3_state.get("focus_allowed"))
    if len({off_req_id, deny_req_id, allow_req_id}) != 3:
        fail_m1b(f"03 raw Focus phases must have 3 distinct request_ids (got {[off_req_id, deny_req_id, allow_req_id]!r})")
    g3_md_txt = md_text_by_group["03-focus-alerts"]
    gen_m = re.search(r"^\s*-\s*\*\*Generated \(UTC\):\*\*\s*`([^`]+)`", g3_md_txt, re.M)
    gen_dt = parse_utc(gen_m.group(1)) if gen_m else None
    if gen_dt is None:
        fail_m1b("03-focus-alerts.md missing valid '- **Generated (UTC):** `<iso>`' header timestamp")
    now_utc_bound = datetime.now(timezone.utc) + timedelta(minutes=5)
    if gen_dt > now_utc_bound:
        fail_m1b(f"03-focus-alerts.md Generated (UTC) {gen_dt.isoformat()} is in the future")
    aud_conf = g3_state.get("operator_audible_confirmation") or {}
    st_dt = parse_utc(g3_st.get("captured_utc"))
    off_dt = parse_utc((g3_state.get("focus_off") or {}).get("captured_utc"))
    deny_dt = parse_utc((g3_state.get("focus_denied") or {}).get("captured_utc"))
    allow_dt = parse_utc((g3_state.get("focus_allowed") or {}).get("captured_utc"))
    aud_dt = parse_utc(aud_conf.get("confirmed_utc"))
    if not (
        st_dt and off_dt and deny_dt and allow_dt and aud_dt
        and st_dt <= off_dt <= gen_dt
        and st_dt <= deny_dt <= gen_dt
        and st_dt <= allow_dt <= gen_dt
        and allow_dt <= aud_dt <= gen_dt
    ):
        fail_m1b("03 raw Focus phase / operator_audible_confirmation timestamps missing, out of order, or exceed Generated (UTC)")
    if not (aud_conf.get("confirmed") is True and aud_conf.get("run_id") == ref_bind["run_id"] and aud_conf.get("request_id") == allow_req_id):
        fail_m1b(f"03 raw operator_audible_confirmation missing or unbound: {aud_conf!r}")

    f_base_keys = {"run_id", "probe_script_sha256", "common_lib_sha256", "macos_build", "bundle_id", "binary_sha256"}

    cs_id_raw = g3_st.get("codesigning_identities") or {}
    req_int("m1b-03:raw:cs", cs_id_raw, "valid_identities_count", min_val=0)
    req_int("m1b-03:raw:cs", cs_id_raw, "security_rc", expected=0)
    if type(cs_id_raw.get("has_developer_id_application")) is not bool:
        fail_m1b("03 raw codesigning_identities.has_developer_id_application must be bool")
    if type(cs_id_raw.get("has_apple_development")) is not bool:
        fail_m1b("03 raw codesigning_identities.has_apple_development must be bool")
    if cs_id_raw["valid_identities_count"] == 0:
        req_bool("m1b-03:raw:cs", cs_id_raw, "has_developer_id_application", False)
        req_bool("m1b-03:raw:cs", cs_id_raw, "has_apple_development", False)

    main_app_raw = g3_st.get("main_app") or {}
    req_bool("m1b-03:raw:main_app", main_app_raw, "has_time_sensitive_entitlement", False)
    req_bool("m1b-03:raw:main_app", main_app_raw, "with_restricted_ts_entitlement", False)
    req_int("m1b-03:raw:main_app", main_app_raw, "embedded_entitlements_bytes", expected=0)
    info_plist_raw = main_app_raw.get("info_plist")
    if not isinstance(info_plist_raw, dict):
        fail_m1b("03 raw static.main_app missing info_plist object")
    req_eq("m1b-03:raw:plist", info_plist_raw, "CFBundleIdentifier", ref_bind["bundle_id"])
    req_bool("m1b-03:raw:plist", info_plist_raw, "LSUIElement", True)
    req_in("m1b-03:raw:plist", info_plist_raw, "NSUserNotificationAlertStyle", {"alert", "banner"})
    cdet = main_app_raw.get("codesign_details")
    if type(cdet) is not list or not any(isinstance(x, str) and f"Identifier={ref_bind['bundle_id']}" in x for x in cdet) or not any(isinstance(x, str) and "Signature=adhoc" in x for x in cdet):
        fail_m1b(f"03 raw static.main_app.codesign_details missing Identifier/adhoc entries: {cdet!r}")

    f_sig = all_recs["m1b-03-macos-codesign-status"]["observations"]
    req_int("m1b-03-macos-codesign-status", f_sig, "valid_identities_count", min_val=0)
    if type(f_sig.get("has_developer_id_application")) is not bool:
        fail_m1b("m1b-03-macos-codesign-status has_developer_id_application must be bool")
    req_int("m1b-03-macos-codesign-status", f_sig, "codesign_rc", expected=0)
    req_int("m1b-03-macos-codesign-status", f_sig, "codesign_verify_rc", expected=0)
    req_bool("m1b-03-macos-codesign-status", f_sig, "adhoc_signature", True)
    req_exact_keys("m1b-03-macos-codesign-status", f_sig, f_base_keys | {"valid_identities_count", "has_developer_id_application", "codesign_rc", "codesign_verify_rc", "adhoc_signature"})

    f_ent = all_recs["m1b-03-macos-entitlements-plist"]["observations"]
    req_int("m1b-03-macos-entitlements-plist", f_ent, "restricted_codesign_rc", expected=0)
    req_int("m1b-03-macos-entitlements-plist", f_ent, "restricted_direct_launch_rc", expected=-9)
    req_eq("m1b-03-macos-entitlements-plist", f_ent, "same_bundle_ab_tmp_dir_class", "/tmp")
    restr_raw = g3_st.get("restricted_entitlement_adhoc_test") or {}
    req_int("m1b-03:raw:restr", restr_raw, "codesign_rc", expected=0)
    req_int("m1b-03:raw:restr", restr_raw, "codesign_verify_rc", expected=0)
    req_int("m1b-03:raw:restr", restr_raw, "direct_launch_rc", expected=-9)
    req_bool("m1b-03:raw:restr", restr_raw, "exit_signal_sigkill", expected=(restr_raw["direct_launch_rc"] == -9))
    amfi_sample = restr_raw.get("amfi_diagnostic_sample")
    amfi_has_diag = (
        type(amfi_sample) is list
        and len(amfi_sample) >= 1
        and all(isinstance(ln, str) and ln.strip() for ln in amfi_sample)
        and any(("Unsatisfied Entitlements" in ln or "code signature error" in ln or "AppleSystemPolicy" in ln) for ln in amfi_sample)
    )
    if not amfi_has_diag:
        fail_m1b(f"03 raw restricted_entitlement_adhoc_test.amfi_diagnostic_sample missing AMFI/ASP diagnostic evidence: {amfi_sample!r}")
    req_bool("m1b-03:raw:restr", restr_raw, "amfi_diagnostic_observed", expected=amfi_has_diag)

    loc_ab_raw = g3_st.get("same_bundle_location_ab") or {}
    req_eq("m1b-03:raw", loc_ab_raw, "tmp_dir_class", "/tmp")
    req_hex64("m1b-03:raw:locab", loc_ab_raw, "tmp_binary_sha256", forbid_all_zero=True)
    req_hex64("m1b-03:raw:locab", loc_ab_raw, "nontmp_binary_sha256", forbid_all_zero=True)
    rebuilt_locab_sha_eq = strict_eq(loc_ab_raw["tmp_binary_sha256"], loc_ab_raw["nontmp_binary_sha256"])
    if not rebuilt_locab_sha_eq:
        fail_m1b("03 raw same_bundle_location_ab tmp_binary_sha256 != nontmp_binary_sha256")
    req_bool("m1b-03:raw", loc_ab_raw, "binary_sha256_identical", expected=rebuilt_locab_sha_eq)
    req_bool("m1b-03:raw", loc_ab_raw, "tmp_request_granted", False)
    req_bool("m1b-03:raw", loc_ab_raw, "nontmp_request_granted", True)
    for k in ("restricted_has_entitlement", "restricted_exit_sigkill", "amfi_diagnostic_observed", "main_app_no_restricted_entitlement", "same_bundle_ab_binary_sha_identical", "same_bundle_tmp_rejected", "same_bundle_nontmp_authorized"):
        req_bool("m1b-03-macos-entitlements-plist", f_ent, k, True)
    req_exact_keys("m1b-03-macos-entitlements-plist", f_ent, f_base_keys | {"restricted_codesign_rc", "restricted_has_entitlement", "restricted_exit_sigkill", "restricted_direct_launch_rc", "amfi_diagnostic_observed", "main_app_no_restricted_entitlement", "same_bundle_ab_tmp_dir_class", "same_bundle_ab_binary_sha_identical", "same_bundle_tmp_rejected", "same_bundle_nontmp_authorized"})

    f_perm = all_recs["m1b-03-macos-notification-permission"]["observations"]
    for k in ("phase_binding_matches", "post_integrity_ok", "usernoted_reduced_from_time_sensitive"):
        req_bool("m1b-03-macos-notification-permission", f_perm, k, True)
    req_eq("m1b-03-macos-notification-permission", f_perm, "authorization_status", "authorized")
    req_eq("m1b-03-macos-notification-permission", f_perm, "alert_setting", "enabled")
    req_eq("m1b-03-macos-notification-permission", f_perm, "sound_setting", "enabled")
    req_in("m1b-03-macos-notification-permission", f_perm, "alert_style", {"banner", "alert"})
    req_eq("m1b-03-macos-notification-permission", f_perm, "time_sensitive_setting", "notSupported")
    if not isinstance(f_perm.get("delivered_levels"), list) or "active" not in f_perm["delivered_levels"]:
        fail_m1b(f"m1b-03-macos-notification-permission delivered_levels invalid: {f_perm.get('delivered_levels')!r}")
    req_exact_keys("m1b-03-macos-notification-permission", f_perm, f_base_keys | {"phase_binding_matches", "post_integrity_ok", "authorization_status", "alert_setting", "sound_setting", "alert_style", "time_sensitive_setting", "delivered_levels", "usernoted_reduced_from_time_sensitive"})

    f_allow = all_recs["m1b-03-macos-focus-allowed"]["observations"]
    f_deny = all_recs["m1b-03-macos-focus-denied"]["observations"]
    for k in ("focus_off_binding_matches", "focus_allowed_binding_matches", "focus_off_post_integrity_ok", "focus_allowed_post_integrity_ok", "focus_off_request_id_matched", "focus_off_should_present", "focus_off_has_sound", "focus_allowed_request_id_matched", "focus_allowed_should_present", "focus_allowed_has_sound", "focus_mode_matches_denied", "operator_audible_confirmed_post_delivery"):
        req_bool("m1b-03-macos-focus-allowed", f_allow, k, True)
    for k in ("focus_off_sound_suppressed", "focus_allowed_sound_suppressed"):
        req_bool("m1b-03-macos-focus-allowed", f_allow, k, False)
    raw_allow_muted = ((g3_state.get("focus_allowed") or {}).get("daemon_logs") or {}).get("is_muted")
    allow_muted_val = f_allow.get("focus_allowed_is_muted")
    if not ((allow_muted_val is None or allow_muted_val is False) and allow_muted_val is raw_allow_muted):
        fail_m1b(
            f"m1b-03-macos-focus-allowed focus_allowed_is_muted={allow_muted_val!r} ({type(allow_muted_val).__name__}) "
            f"must match raw daemon_logs.is_muted={raw_allow_muted!r} by identity and be None or False"
        )
    req_eq("m1b-03-macos-focus-allowed", f_allow, "focus_off_add_error", "none")
    req_eq("m1b-03-macos-focus-allowed", f_allow, "focus_off_alert_setting", "enabled")
    req_eq("m1b-03-macos-focus-allowed", f_allow, "focus_off_sound_setting", "enabled")
    req_eq("m1b-03-macos-focus-allowed", f_allow, "focus_off_interruption_suppression", "none")
    req_eq("m1b-03-macos-focus-allowed", f_allow, "focus_off_resolution_reason", "disabled")
    req_eq("m1b-03-macos-focus-allowed", f_allow, "focus_allowed_add_error", "none")
    req_eq("m1b-03-macos-focus-allowed", f_allow, "focus_allowed_alert_setting", "enabled")
    req_eq("m1b-03-macos-focus-allowed", f_allow, "focus_allowed_sound_setting", "enabled")
    req_in("m1b-03-macos-focus-allowed", f_allow, "focus_allowed_effective_style", {"banner", "alert"})
    req_eq("m1b-03-macos-focus-allowed", f_allow, "focus_allowed_interruption_suppression", "none")
    req_eq("m1b-03-macos-focus-allowed", f_allow, "focus_allowed_resolution_reason", "mode configuration for application")
    req_nonempty_str("m1b-03-macos-focus-allowed", f_allow, "focus_allowed_mode_uuid")
    req_exact_keys("m1b-03-macos-focus-allowed", f_allow, f_base_keys | {"focus_off_binding_matches", "focus_allowed_binding_matches", "focus_off_post_integrity_ok", "focus_allowed_post_integrity_ok", "focus_off_add_error", "focus_off_alert_setting", "focus_off_sound_setting", "focus_off_request_id_matched", "focus_off_should_present", "focus_off_interruption_suppression", "focus_off_resolution_reason", "focus_off_has_sound", "focus_off_sound_suppressed", "focus_allowed_add_error", "focus_allowed_alert_setting", "focus_allowed_sound_setting", "focus_allowed_request_id_matched", "focus_allowed_should_present", "focus_allowed_effective_style", "focus_allowed_interruption_suppression", "focus_allowed_resolution_reason", "focus_allowed_is_muted", "focus_allowed_has_sound", "focus_allowed_sound_suppressed", "focus_allowed_mode_uuid", "focus_mode_matches_denied", "operator_audible_confirmed_post_delivery"})

    for k in ("focus_denied_binding_matches", "post_integrity_ok", "request_id_matched", "is_muted", "sound_suppressed", "paired_fallback_nssound_started", "paired_fallback_nssound_finished"):
        req_bool("m1b-03-macos-focus-denied", f_deny, k, True)
    req_eq("m1b-03-macos-focus-denied", f_deny, "add_error", "none")
    req_eq("m1b-03-macos-focus-denied", f_deny, "interruption_suppression", "delay delivery")
    req_eq("m1b-03-macos-focus-denied", f_deny, "resolution_reason", "mode configuration type")
    req_nonempty_str("m1b-03-macos-focus-denied", f_deny, "active_mode_uuid")
    req_eq("m1b-03-macos-focus-allowed", f_allow, "focus_allowed_mode_uuid", f_deny["active_mode_uuid"])
    req_exact_keys("m1b-03-macos-focus-denied", f_deny, f_base_keys | {"focus_denied_binding_matches", "post_integrity_ok", "add_error", "request_id_matched", "active_mode_uuid", "interruption_suppression", "resolution_reason", "is_muted", "sound_suppressed", "paired_fallback_nssound_started", "paired_fallback_nssound_finished"})

    f_aud = all_recs["m1b-03-macos-sosumi-audio"]["observations"]
    sosumi_ns = ((g3_st.get("sosumi_audio") or {}).get("ns_sound_play_check")) or {}
    req_bool("m1b-03:raw:sosumi", sosumi_ns, "pathExists", True)
    for k in ("sosumi_exists", "nssound_loaded", "nssound_play_requested", "nssound_play_started", "nssound_did_finish"):
        req_bool("m1b-03-macos-sosumi-audio", f_aud, k, True)
    req_int("m1b-03-macos-sosumi-audio", f_aud, "afplay_rc", expected=0)
    req_bool("m1b-03-macos-sosumi-audio", f_aud, "cmux_notify_has_sound_or_urgency", False)
    req_exact_keys("m1b-03-macos-sosumi-audio", f_aud, f_base_keys | {"sosumi_exists", "nssound_loaded", "nssound_play_requested", "nssound_play_started", "nssound_did_finish", "afplay_rc", "cmux_notify_has_sound_or_urgency"})

    # 4d. Group 04: ts-harness-smoke (3) — strict int checks, sentinel positive control, exact == 1 dedup & raw checks!
    for h in ("pi", "omp", "opencode"):
        cid = f"m1b-04-{h}-idle-visible-delivery"
        obs = all_recs[cid]["observations"]
        raw = g4_raw[h]
        check_raw_meta(cid, raw)
        req_int(cid, obs, "stdin_bytes_written", expected=0)
        req_int(cid + ":raw", raw, "stdin_bytes_written", expected=0)
        req_int(cid + ":raw", raw, "stdin_before_push", expected=0)
        req_int(cid, obs, "tool_calls_mail_2", expected=0)
        req_int(cid + ":raw", raw, "tool_calls_mail_2_count", expected=0)
        hello_raw = raw.get("hello")
        if not isinstance(hello_raw, dict):
            fail_m1b(f"case '{cid}' raw missing hello object")
        req_bool(cid + ":raw:hello", hello_raw, "sentinelRegistered", True)
        for k in ("ack_1_ok", "ack_2_ok", "active_viewport_visible", "non_user_attribution", "assistant_only_verified", "sentinel_registered", "sentinel_positive_control_fired", "operator_profiles_unchanged"):
            req_bool(cid, obs, k, True)
        req_bool(cid + ":raw", raw, "active_viewport_visible_attribution_and_reply", True)
        req_bool(cid + ":raw", raw, "sentinel_registered", True)
        req_bool(cid + ":raw", raw, "sentinel_positive_control_fired", True)
        req_bool(cid + ":raw", raw, "sentinel_command_invoked", False)
        req_bool(cid + ":raw", raw, "inert_pwn_created", False)
        for k in ("sentinel_command_invoked", "marker_file_created"):
            req_bool(cid, obs, k, False)
        exp_keys_4 = {
            "probe_script_sha256", "common_lib_sha256", "stdin_bytes_written",
            "ack_1_ok", "ack_2_ok", "active_viewport_visible", "non_user_attribution",
            "assistant_only_verified", "sentinel_registered", "sentinel_positive_control_fired",
            "sentinel_command_invoked", "tool_calls_mail_2", "marker_file_created",
            "operator_profiles_unchanged",
        }
        if h in ("pi", "omp"):
            exp_keys_4 |= {"pre_idle", "lifecycle_observed_distinct_from_ack", "custom_message_start_role_custom", "session_bound_transcript_verified", "isolated_agent_dir"}
            req_bool(cid + ":raw:hello", hello_raw, "isIdle", True)
            req_bool(cid + ":raw:hello", hello_raw, "hasUI", True)
            req_eq(cid + ":raw:hello", hello_raw, "mode", "tui")
            req_bool(cid + ":raw:cms1", raw.get("lifecycle_custom_message_start_1") or {}, "display", True)
            req_bool(cid + ":raw:ack2", raw.get("submission_ack_2") or {}, "preIdle", True)
            for k in ("pre_idle", "lifecycle_observed_distinct_from_ack", "custom_message_start_role_custom", "session_bound_transcript_verified", "isolated_agent_dir"):
                req_bool(cid, obs, k, True)
            if h == "pi":
                exp_keys_4 |= {"before_agent_start_custom"}
                req_bool(cid, obs, "before_agent_start_custom", True)
                req_bool(cid + ":raw:bas1", raw.get("lifecycle_before_agent_start_1") or {}, "hasPrompt", False)
        else:
            exp_keys_4 |= {"pre_push_message_count", "synthetic_rows_after_duplicate_msg1", "db_synthetic_rows_after_duplicate_msg1", "assistant_turns_after_duplicate_msg1", "native_id_dedup_verified", "id_semantics", "provider_is_openscale", "unauth_rejected_401", "listener_closed_on_cleanup", "mini_tui_observed", "mini_tui_synthetic_badge_visible"}
            req_int(cid, obs, "pre_push_message_count", expected=0)
            req_int(cid, obs, "synthetic_rows_after_duplicate_msg1", expected=1)
            req_int(cid, obs, "db_synthetic_rows_after_duplicate_msg1", expected=1)
            req_int(cid, obs, "assistant_turns_after_duplicate_msg1", expected=1)
            req_int(cid + ":raw", raw, "synthetic_rows_after_duplicate_msg1", expected=1)
            req_int(cid + ":raw", raw, "db_synthetic_rows_after_duplicate_msg1", expected=1)
            req_int(cid + ":raw", raw, "assistant_turns_after_duplicate_msg1", expected=1)
            db_check = raw.get("db_dedup_check") or {}
            req_bool(cid + ":raw:db", db_check, "db_exists", True)
            db_rows = (db_check.get("matching_rows_by_table") or {}).get("session_message")
            if type(db_rows) is not int or db_rows != 1 or db_rows != raw["db_synthetic_rows_after_duplicate_msg1"]:
                fail_m1b(f"case '{cid}' raw db_dedup_check.matching_rows_by_table.session_message={db_rows!r} != db_synthetic_rows_after_duplicate_msg1={raw.get('db_synthetic_rows_after_duplicate_msg1')!r} (expected 1)")
            ack1_idem = (raw.get("submission_ack_1") or {}).get("idempotentReplaySameId")
            req_bool(cid + ":raw:ack1", raw.get("submission_ack_1") or {}, "idempotentReplaySameId", True)
            req_bool(cid + ":raw", raw, "idempotent_replay_same_id", expected=ack1_idem)
            rebuilt_dedup = (
                ack1_idem is True
                and raw["synthetic_rows_after_duplicate_msg1"] == 1
                and raw["db_synthetic_rows_after_duplicate_msg1"] == 1
                and db_rows == 1
                and raw["assistant_turns_after_duplicate_msg1"] == 1
            )
            req_bool(cid + ":raw", raw, "native_id_dedup_verified", expected=rebuilt_dedup)
            req_bool(cid, obs, "native_id_dedup_verified", expected=rebuilt_dedup)
            req_eq(cid, obs, "id_semantics", "native_server_dedup_verified")
            if type(obs.get("mini_tui_synthetic_badge_visible")) is not bool:
                fail_m1b(f"case '{cid}' mini_tui_synthetic_badge_visible must be bool")
            req_bool(cid + ":raw", raw, "mini_tui_reply_visible", True)
            req_int(cid + ":raw", raw, "mini_tui_stdin_bytes", expected=0)
            req_int(cid + ":raw", raw, "unauth_http_status", expected=401)
            for k in ("provider_is_openscale", "unauth_rejected_401", "listener_closed_on_cleanup", "mini_tui_observed"):
                req_bool(cid, obs, k, True)
        req_exact_keys(cid, obs, exp_keys_4)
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
  require_executable_probes "probes/m1b" 01-subagents-hooks-guidance.py 02-clear-lineage.py 03-focus-alerts.py 04-ts-harness-smoke.py
  [[ ! -L "probes/m1b/_common.py" && -f "probes/m1b/_common.py" && -s "probes/m1b/_common.py" ]] \
    || fail "missing or symlinked required shared probe library: probes/m1b/_common.py"
  [[ ! -L "probes/m1b/test_common.py" && -f "probes/m1b/test_common.py" && -s "probes/m1b/test_common.py" ]] \
    || fail "missing or symlinked required probe unit test suite: probes/m1b/test_common.py"
  python3 -B probes/m1b/test_common.py >/dev/null || fail "probes/m1b/test_common.py fault-injection tests failed"
  validate_m1_verdicts "m1b" "docs/evidence/M1b"
  check_evidence_redacted
}

check_m2a() {
  echo "==> [M2a] Minimal core, executed fake-adapter tests, compiled Claude/Codex adapters & live verdicts"
  require_rust_module "crates/callyard-harnesses/src/claude" "Claude harness adapter"
  require_rust_module "crates/callyard-harnesses/src/codex" "Codex harness adapter"
  require_executed_tests callyard-store "" 4 "callyard-store"
  require_executed_tests callyard-harnesses "claude" 3 "callyard-harnesses::claude"
  require_executed_tests callyard-harnesses "codex" 3 "callyard-harnesses::codex"
  require_executed_tests callyard-cli "" 7 "callyard-cli"
  require_executed_tests callyard-daemon "m2a_crash_" 3 "callyard-daemon::m2a_crash_"
  require_executed_tests callyard-daemon "m2a_idempotency_" 1 "callyard-daemon::m2a_idempotency_"
  require_executed_tests callyard-daemon "m2a_yolo_" 1 "callyard-daemon::m2a_yolo_"
  require_executed_tests callyard-daemon "m2a_retention_" 1 "callyard-daemon::m2a_retention_"
  require_executed_tests callyard-daemon "m2a_inbox_" 1 "callyard-daemon::m2a_inbox_"
  require_executed_tests callyard-daemon "m2a_dispatch_barrier_" 1 "callyard-daemon::m2a_dispatch_barrier_"
  require_executed_tests callyard-daemon "m2a_reply_" 1 "callyard-daemon::m2a_reply_"
  require_executed_tests callyard-daemon "m2a_call_ticket_" 1 "callyard-daemon::m2a_call_ticket_"
  require_executed_tests callyard-daemon "m2a_plugin_" 2 "callyard-daemon::m2a_plugin_"
  require_executed_tests callyard-daemon "m2a_security_" 1 "callyard-daemon::m2a_security_"
  require_executed_tests callyard-daemon "m2a_disconnected_" 1 "callyard-daemon::m2a_disconnected_"
  validate_live_results_json "docs/evidence/M2a/live-results.json" "docs/evidence/M2a" 4
  check_evidence_redacted
}

validate_m2b_live_results_json() {
  local json_path="${1:-docs/evidence/M2b/live-results.json}"
  local ev_dir="${2:-docs/evidence/M2b}"
  validate_live_results_json "$json_path" "$ev_dir" 5
  python3 - "$json_path" <<'PY' || fail "M2b typed live-results.json verification failed for $json_path"
import json, sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

by_id = {}
for rec in data:
    by_id[rec["case_id"]] = rec

required_bool_obs = {
    "m2b-live-join-event-onboarding-and-subagent-denial": (
        "three_roots_registered_and_joined",
        "join_event_delivered_to_coordinator",
        "coordinator_onboarding_reply_accepted_by_newcomer",
        "live_subagent_denied",
    ),
    "m2b-live-swift-notifier-and-three-roots-fanout-all": (
        "swift_notifier_built_codesigned_and_tmp_refused",
        "one_to_one_accepted",
        "one_to_many_both_accepted",
        "also_to_rendered_on_wire",
        "all_broadcast_excludes_sender_and_delivers",
        "all_offline_recipient_catches_up_on_reconnect",
    ),
    "m2b-live-acl-three-roots-and-name-transfer": (
        "peer_c_show_denied",
        "peer_c_reply_denied",
        "peer_c_events_denied",
        "live_b_reconnect_stale_attachment_fenced",
        "stale_b_show_reply_events_denied",
        "name_transfer_new_owner_show_denied",
        "name_transfer_new_owner_reply_denied",
        "name_transfer_new_owner_events_denied",
        "name_transfer_new_owner_still_denied",
    ),
    "m2b-live-approval-integrity-peer-text-and-bounded-yolo": (
        "confirmation_replay_rejected",
        "mutated_target_confirmation_invalidated",
        "peer_text_command_inert",
        "yolo_badge_visible",
        "yolo_agent_self_join_and_subscribe_allowed",
        "yolo_agent_pause_and_resume_allowed",
        "yolo_agent_event_cmd_add_and_purge_denied",
    ),
    "m2b-live-safe-execve-operator-stream-stalled-hook-and-kill9": (
        "tmp_event_cmd_rejected",
        "execve_literal_json_captured",
        "shell_punctuation_marker_absent",
        "live_slow_event_cmd_skipped_on_stream",
        "live_stalled_subscriber_observed_gap",
        "operator_event_stream_monotonic",
        "stalled_daemon_hook_fail_closed",
        "real_pre_submit_kill9_recovered",
        "real_mid_delivery_kill9_unknown_zero_dup",
    ),
}

def die(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

missing_cases = sorted(set(required_bool_obs) - set(by_id))
if missing_cases:
    die(f"missing required M2b live cases: {missing_cases}")

for cid, bool_keys in required_bool_obs.items():
    rec = by_id[cid]
    obs = rec.get("observations")
    if not isinstance(obs, dict):
        die(f"case '{cid}' requires non-empty observations object")
    for k in bool_keys:
        if obs.get(k) is not True:
            die(f"case '{cid}' requires observations.{k} === true (got {obs.get(k)!r})")

# Typed non-boolean predicates (`R4-M7`)
c1_obs = by_id["m2b-live-join-event-onboarding-and-subagent-denial"]["observations"]
jid = c1_obs.get("join_event_short_id")
if not isinstance(jid, str) or not jid.strip():
    die(f"case 1 requires non-empty string observations.join_event_short_id (got {jid!r})")
sub_msgs = c1_obs.get("subagent_messages_in_db")
if type(sub_msgs) is not int or sub_msgs != 0:
    die(f"case 1 requires integer observations.subagent_messages_in_db == 0 (got {sub_msgs!r})")

c5_obs = by_id["m2b-live-safe-execve-operator-stream-stalled-hook-and-kill9"]["observations"]
ev_cnt = c5_obs.get("operator_event_stream_count")
if type(ev_cnt) is not int or ev_cnt < 10:
    die(f"case 5 requires integer observations.operator_event_stream_count >= 10 (got {ev_cnt!r})")
for lat_key in ("stalled_daemon_hook_internal_ms", "stalled_daemon_hook_wall_ms"):
    lat = c5_obs.get(lat_key)
    if type(lat) not in (int, float) or not (0.0 < float(lat) <= 150.0):
        die(f"case 5 requires numeric 0 < observations.{lat_key} <= 150.0 (got {lat!r})")
PY
}

check_m2b() {
  echo "==> [M2b] Full core, join events, pause barrier, safe event commands, minimal Swift notifier & live verdicts"
  require_nonempty_file "adapters/swift-notifier/Package.swift"
  if [[ "$(uname -s)" == "Darwin" ]]; then
    (cd adapters/swift-notifier && swift build)
  fi
  require_executed_tests callyard-notify "" 2 "callyard-notify"
  require_executed_tests callyard-cli "" 12 "callyard-cli"
  require_executed_tests callyard-daemon "m2b_join_event_" 1 "callyard-daemon::m2b_join_event_"
  require_executed_tests callyard-daemon "m2b_pause_" 1 "callyard-daemon::m2b_pause_"
  require_executed_tests callyard-daemon "m2b_acl_" 3 "callyard-daemon::m2b_acl_"
  require_executed_tests callyard-daemon "m2b_tombstone_" 1 "callyard-daemon::m2b_tombstone_"
  require_executed_tests callyard-daemon "m2b_execve_" 3 "callyard-daemon::m2b_execve_"
  require_executed_tests callyard-daemon "m2b_round4_" 1 "callyard-daemon::m2b_round4_"
  validate_m2b_live_results_json "docs/evidence/M2b/live-results.json" "docs/evidence/M2b"
  check_evidence_redacted
}

validate_m3_live_results_json() {
  local json_path="${1:-docs/evidence/M3/live-results.json}"
  local ev_dir="${2:-docs/evidence/M3}"
  local enforce_bin_sha="${3:-1}"
  local target_ms="${4:-${MILESTONE:-m3}}"
  validate_live_results_json "$json_path" "$ev_dir" 4
  python3 - "$json_path" "$enforce_bin_sha" "$target_ms" <<'PY' || fail "M3 typed live-results.json verification failed for $json_path"
import hashlib, json, os, sys
from pathlib import Path

path, enforce_bin_sha, target_ms = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

by_id = {rec["case_id"]: rec for rec in data}

required_bool_obs = {
    "m3-live-four-hosts-locate-validate-focus-notify": (
        "cmux2_locate_validate_focus_passed",
        "cmux2_normal_notify_delivered",
        "rex_locate_validate_focus_passed",
        "rex_notify_fallback_required",
        "tmux_locate_validate_focus_passed",
        "tmux_notify_fallback_required",
        "plain_locate_validate_hint_passed",
        "os_window_metadata_captured",
    ),
    "m3-live-host-quit-service-restart-kill9-and-brb": (
        "tmux_host_quit_notified_only_tmux_session",
        "rex_host_quit_notified_only_rex_session",
        "service_only_restart_zero_false_notices",
        "service_restart_post_reregister_zero_notices",
        "daemon_kill9_pre_submit_recovered",
        "daemon_kill9_mid_delivery_unknown_zero_dup",
        "brb_live_countdown_self_reply_accepted",
        "brb_claude_live_self_reply_accepted",
        "brb_codex_live_self_reply_accepted",
        "brb_cross_member_reply_denied",
        "brb_cancel_notified_members",
        "brb_then_at_most_once_executed",
        "isolated_launchd_bootstrap_status_bootout_clean",
        "launchd_non_operator_refused",
    ),
    "m3-live-real-reboot-with-brb": (
        "operator_triggered_real_reboot",
        "boot_id_changed",
        "launchd_autostart_verified",
        "ready_welcome_back_with_separated_resume_note",
        "whatever_zero_welcome_back_notice",
        "operator_summary_notified",
        "launchd_cleanly_removed",
    ),
    "m3-live-real-reboot-without-brb": (
        "operator_triggered_real_reboot",
        "boot_id_changed",
        "launchd_autostart_verified",
        "unplanned_machine_reboot_notices_delivered",
        "service_only_restart_zero_false_notices",
        "launchd_cleanly_removed",
    ),
}

def die(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

missing_cases = sorted(set(required_bool_obs) - set(by_id))
if missing_cases:
    die(f"missing required M3 live cases: {missing_cases}")

for cid, bool_keys in required_bool_obs.items():
    obs = by_id[cid].get("observations")
    if not isinstance(obs, dict):
        die(f"case '{cid}' requires non-empty observations object")
    for k in bool_keys:
        if obs.get(k) is not True:
            die(f"case '{cid}' requires observations.{k} === true (got {obs.get(k)!r})")

c2_obs = by_id["m3-live-host-quit-service-restart-kill9-and-brb"]["observations"]
launch_cnt = c2_obs.get("brb_then_launch_count")
if type(launch_cnt) is not int or launch_cnt != 1:
    die(f"case 2 requires integer observations.brb_then_launch_count == 1 (got {launch_cnt!r})")
false_notices = c2_obs.get("service_restart_false_notices")
if type(false_notices) is not int or false_notices != 0:
    die(f"case 2 requires integer observations.service_restart_false_notices == 0 (got {false_notices!r})")

if os.environ.get("CALLYARD_SKIP_BIN_SHA_MATCH"):
    die("CALLYARD_SKIP_BIN_SHA_MATCH env bypass is forbidden (`R3-M4`)")

built_bin_sha = None
if enforce_bin_sha == "1":
    bin_path = Path("target/debug/callyard")
    if not bin_path.is_file():
        die(f"built binary missing at {bin_path} for M3 binary SHA-256 verification")
    built_bin_sha = hashlib.sha256(bin_path.read_bytes()).hexdigest()

for phase_a_cid in (
    "m3-live-four-hosts-locate-validate-focus-notify",
    "m3-live-host-quit-service-restart-kill9-and-brb",
):
    sha = by_id[phase_a_cid]["observations"].get("callyard_bin_sha256")
    if not isinstance(sha, str) or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        die(f"{phase_a_cid} requires 64-hex observations.callyard_bin_sha256 (got {sha!r})")
    if built_bin_sha is not None and sha != built_bin_sha:
        die(
            f"{phase_a_cid} observations.callyard_bin_sha256 ({sha}) does not match built target/debug/callyard ({built_bin_sha}); re-run Phase A on the final binary"
        )

if built_bin_sha is not None:
    print(f"    M3 live binary SHA-256 verified: {built_bin_sha}")
else:
    print(f"    M3 historical live binary SHA-256 format verified (target={target_ms}; live binary match enforced on m3 only)")

for reboot_cid in ("m3-live-real-reboot-with-brb", "m3-live-real-reboot-without-brb"):
    robs = by_id[reboot_cid]["observations"]
    pre_bid = robs.get("pre_reboot_boot_id")
    post_bid = robs.get("post_reboot_boot_id")
    if not isinstance(pre_bid, str) or not pre_bid.strip() or not isinstance(post_bid, str) or not post_bid.strip():
        die(f"{reboot_cid} requires non-empty pre_reboot_boot_id and post_reboot_boot_id")
    if pre_bid == post_bid:
        die(f"{reboot_cid} pre_reboot_boot_id and post_reboot_boot_id must differ (proving real reboot)")
PY
}

check_m3() {
  echo "==> [M3] Terminal hosts (cmux2, rex, tmux, plain), minimal launchd, restarts & brb"
  require_rust_module "crates/callyard-hosts/src/cmux2" "cmux2 host adapter"
  require_rust_module "crates/callyard-hosts/src/rex" "rex host adapter"
  require_rust_module "crates/callyard-hosts/src/tmux" "tmux host adapter"
  require_rust_module "crates/callyard-hosts/src/plain" "plain host adapter"
  require_executed_tests callyard-hosts "" 7 "callyard-hosts"
  require_executed_tests callyard-daemon "launchd::tests::" 2 "callyard-daemon::launchd"
  require_executed_tests callyard-daemon "plugin_http::tests::" 1 "callyard-daemon::plugin_http"
  require_executed_tests callyard-daemon "m3_brb_" 20 "callyard-daemon::m3_brb_"
  # Enforce exact live binary SHA-256 match on `m3` (`R2-M8`), while keeping `m4`..`m7d`
  # gates unblocked when later milestones evolve the binary (`R3-M4`).
  local enforce_bin_sha="0"
  if [[ "${MILESTONE:-m3}" == "m3" ]]; then
    enforce_bin_sha="1"
    cargo build -q -p callyard-cli
  fi
  validate_m3_live_results_json "docs/evidence/M3/live-results.json" "docs/evidence/M3" "$enforce_bin_sha" "${MILESTONE:-m3}"
  check_evidence_redacted
}

validate_m4_live_results_json() {
  local json_path="${1:-docs/evidence/M4/live-results.json}"
  local ev_dir="${2:-docs/evidence/M4}"
  local enforce_bin_sha="${3:-1}"
  local target_ms="${4:-${MILESTONE:-m4}}"
  local notifier_bin_arg="${5:-$HOME/.local/share/callyard/CallyardNotifier.app/Contents/MacOS/CallyardNotifier}"
  local manifest_override="${6:-}"
  validate_live_results_json "$json_path" "$ev_dir" 4
  python3 - "$json_path" "$ev_dir" "$enforce_bin_sha" "$target_ms" "$notifier_bin_arg" "$manifest_override" <<'PY' || fail "M4 typed live-results.json verification failed for $json_path"
import hashlib, json, math, os, platform, re, sys
from pathlib import Path

path, ev_dir_str, enforce_bin_sha, target_ms, notifier_bin_str, manifest_override = sys.argv[1:7]
ev_dir = Path(ev_dir_str)
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

by_id = {rec["case_id"]: rec for rec in data}

required_bool_obs = {
    "m4-live-swift-notifier-and-focus-policy": (
        "adhoc_codesign_verified",
        "entitlement_zero_restricted_bytes",
        "separated_qualification_fields",
        "configurable_sound_non_sosumi_verified",
        "focus_off_delivered",
        "focus_on_allowed_delivered",
        "focus_on_denied_banner_suppressed",
        "focus_on_denied_paired_audio_verified",
        "focus_on_denied_policy_verified",
    ),
    "m4-live-alerts-routing-controls-and-stale-click-safety": (
        "configurable_sound_set_non_sosumi",
        "cmux2_normal_alert_bypassed_pause_and_dnd",
        "urgent_acl_oob_confirmed_in_standard",
        "per_conversation_10s_coalescing_verified",
        "mute_suppressed_and_restored",
        "quiet_hours_silenced_urgent",
        "live_click_to_focus_verified",
        "offline_click_refused_with_resume_cmd",
        "reused_same_surface_click_refused_zero_wrong_focus",
        "notifier_callback_exec_verified",
    ),
    "m4-live-dnd-four-way-and-owed-single-reminder": (
        "resume_preserved_dnd_held_mail",
        "paused_only_released_while_dnd_remained_held",
        "dnd_off_released_held_mail",
        "resume_drop_held_and_include_dnd_verified",
        "owed_single_reminder_fired_once_for_accepted_only",
        "owed_reminder_delivered_to_recipient",
    ),
    "m4-live-watch-cmux2-dock-plain-tty-and-peer-acl": (
        "cmux2_narrow_dock_watch_rendered_yolo_and_state",
        "narrow_stacked_layout_rendered",
        "live_event_updated_watch_frame",
        "plain_wide_terminal_watch_rendered",
        "joined_peer_watch_denied",
    ),
}

def die(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

def is_sha256(val):
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdef" for c in val)

missing_cases = sorted(set(required_bool_obs) - set(by_id))
if missing_cases:
    die(f"missing required M4 live cases: {missing_cases}")

for cid, bool_keys in required_bool_obs.items():
    obs = by_id[cid].get("observations")
    if not isinstance(obs, dict):
        die(f"case '{cid}' requires non-empty observations object")
    for k in bool_keys:
        if obs.get(k) is not True:
            die(f"case '{cid}' requires observations.{k} === true (got {obs.get(k)!r})")

# Case 3 strict integer invariants (`M6`): reminder count == 1 & fresh non-vacuous drop-held counts!
c3_obs = by_id["m4-live-dnd-four-way-and-owed-single-reminder"]["observations"]
rem_cnt = c3_obs.get("owed_reminder_rows_count")
if type(rem_cnt) is not int or rem_cnt != 1:
    die(f"case 3 requires strict integer observations.owed_reminder_rows_count == 1 (got {rem_cnt!r})")
for k, min_val, exact_zero in (
    ("drop_held_dropped_count", 1, False),
    ("drop_held_dnd_preserved_count", 1, False),
    ("drop_include_dnd_dropped_count", 1, False),
    ("drop_include_dnd_dnd_preserved_count", 0, True),
):
    val = c3_obs.get(k)
    if type(val) is not int or (exact_zero and val != 0) or (not exact_zero and val < min_val):
        die(f"case 3 requires valid integer observations.{k} (got {val!r})")

# Case 4 strict narrow cmux 2 Dock column bounds (`M5`: 36..=48 cols, never wide 124-col capture)!
c4_obs = by_id["m4-live-watch-cmux2-dock-plain-tty-and-peer-acl"]["observations"]
dock_cols = c4_obs.get("cmux2_dock_cols")
if type(dock_cols) is not int or not (36 <= dock_cols <= 48):
    die(f"case 4 requires strict integer observations.cmux2_dock_cols in 36..=48 (got {dock_cols!r})")

if os.environ.get("CALLYARD_SKIP_BIN_SHA_MATCH"):
    die("CALLYARD_SKIP_BIN_SHA_MATCH env bypass is forbidden")

# Require consistent triple SHA-256 provenance across ALL 4 cases (`H8`)!
ref_callyard_sha = by_id["m4-live-swift-notifier-and-focus-policy"]["observations"].get("callyard_bin_sha256")
ref_notifier_sha = by_id["m4-live-swift-notifier-and-focus-policy"]["observations"].get("notifier_bin_sha256")
ref_probe_sha = by_id["m4-live-swift-notifier-and-focus-policy"]["observations"].get("probe_script_sha256")
for name, sha in (
    ("callyard_bin_sha256", ref_callyard_sha),
    ("notifier_bin_sha256", ref_notifier_sha),
    ("probe_script_sha256", ref_probe_sha),
):
    if not is_sha256(sha):
        die(f"case 1 requires 64-hex observations.{name} (got {sha!r})")

for cid in required_bool_obs:
    obs = by_id[cid]["observations"]
    for name, expected in (
        ("callyard_bin_sha256", ref_callyard_sha),
        ("notifier_bin_sha256", ref_notifier_sha),
        ("probe_script_sha256", ref_probe_sha),
    ):
        val = obs.get(name)
        if not is_sha256(val):
            die(f"{cid} requires 64-hex observations.{name} (got {val!r})")
        if val != expected:
            die(f"{cid} observations.{name} ({val}) disagrees with case 1 ({expected}); mixed-build evidence forbidden (H8)")

# Independent phase provenance & trace preservation checks (`H8`)!
auto_phase_path = ev_dir / "automated-phase.json"
focus_phase_path = ev_dir / "focus-phase.json"
for pname, ppath in (("automated-phase.json", auto_phase_path), ("focus-phase.json", focus_phase_path)):
    if not ppath.is_file():
        die(f"missing required M4 phase provenance file: {ppath} (H8)")
    pdoc = json.loads(ppath.read_text(encoding="utf-8"))
    prov = pdoc.get("provenance") if isinstance(pdoc, dict) else None
    if not isinstance(prov, dict):
        die(f"{pname} missing provenance object (H8)")
    for key, expected in (
        ("callyard_bin_sha256", ref_callyard_sha),
        ("notifier_bin_sha256", ref_notifier_sha),
        ("probe_script_sha256", ref_probe_sha),
    ):
        if prov.get(key) != expected:
            die(f"{pname} provenance.{key} ({prov.get(key)}) does not match live-results.json ({expected}); mixed-build phases forbidden (H8)")

auto_doc = json.loads(auto_phase_path.read_text(encoding="utf-8"))
c1_auto = auto_doc.get("case1_automated")
if not isinstance(c1_auto, dict) or c1_auto.get("all_passed") is not True:
    die("automated-phase.json case1_automated.all_passed must be true (H8)")
for k in (
    "signing_ok",
    "codesign_adhoc_present",
    "entitlement_zero_restricted_bytes",
    "separated_qualification_fields",
    "configurable_sound_non_sosumi_verified",
):
    if c1_auto.get(k) is not True:
        die(f"automated-phase.json case1_automated.{k} must be true (got {c1_auto.get(k)!r}) (H8)")
if c1_auto.get("codesign_entitlements_rc") != 0:
    die(f"automated-phase.json case1_automated.codesign_entitlements_rc must be 0 (got {c1_auto.get('codesign_entitlements_rc')!r}) (H8)")
if c1_auto.get("notifier_bin_sha256") != ref_notifier_sha:
    die("automated-phase.json case1_automated.notifier_bin_sha256 diverges from live-results.json (H8)")

# Complete structured equality between recorded automated Cases 2-4 and merged live-results.json (`H8`)!
auto_cases_234 = auto_doc.get("cases_2_3_4")
if not isinstance(auto_cases_234, list) or len(auto_cases_234) != 3:
    die("automated-phase.json must contain exact 3 recorded cases in cases_2_3_4 (H8)")
auto_by_id = {c.get("case_id"): c for c in auto_cases_234 if isinstance(c, dict)}
for cid_234 in (
    "m4-live-alerts-routing-controls-and-stale-click-safety",
    "m4-live-dnd-four-way-and-owed-single-reminder",
    "m4-live-watch-cmux2-dock-plain-tty-and-peer-acl",
):
    if auto_by_id.get(cid_234) != by_id.get(cid_234):
        die(f"automated-phase.json case '{cid_234}' diverges from merged live-results.json (H8)")

auto_trace = auto_doc.get("trace")
if not isinstance(auto_trace, dict) or not auto_trace:
    die("automated-phase.json missing non-empty automated trace (H8)")

# Require verified `ClaudeConfigGuard` restoration in automated trace (`L2`)!
cg = auto_trace.get("claude_config_guard")
if not isinstance(cg, dict) or cg.get("claude_json_verified_clean") is not True or cg.get("settings_json_unchanged") is not True:
    die(f"automated-phase.json trace.claude_config_guard must verify clean restoration (got {cg!r}) (L2)")

# Unconditional narrow cmux 2 Dock before/after frame & explicit PTY width validation (`M5`)!
pty_cols = auto_trace.get("watch_dock_pty_measured_cols")
cmux_cols = auto_trace.get("watch_dock_cmux_reported_cols")
if type(pty_cols) is not int or not (36 <= pty_cols <= 48) or pty_cols != dock_cols:
    die(f"automated-phase.json trace requires explicit integer watch_dock_pty_measured_cols matching observations.cmux2_dock_cols ({dock_cols}), got {pty_cols!r} (M5)")
if type(cmux_cols) is not int or cmux_cols != pty_cols:
    die(f"automated-phase.json trace watch_dock_cmux_reported_cols ({cmux_cols!r}) must match watch_dock_pty_measured_cols ({pty_cols}) (M5)")
dock_screen_before = auto_trace.get("watch_dock_screen")
dock_screen_after = auto_trace.get("watch_dock_screen_after_mute_off")
if not isinstance(dock_screen_before, str) or not dock_screen_before.strip():
    die("automated-phase.json missing required non-empty trace.watch_dock_screen (M5)")
if (
    "Owed Requests (" in dock_screen_before
    or not re.search(r"Owed\(\d+\)\s*/\s*Alerts\(\d+\)", dock_screen_before)
    or "[GUARDRAILS: YOLO]" not in dock_screen_before
    or "[PAUSED]" not in dock_screen_before
    or "[MUTED]" not in dock_screen_before
):
    die("automated-phase.json trace.watch_dock_screen must show narrow stacked `Owed(n) / Alerts(n)` layout with [GUARDRAILS: YOLO], [PAUSED], and [MUTED], not wide `Owed Requests (` (M5)")
if not isinstance(dock_screen_after, str) or not dock_screen_after.strip():
    die("automated-phase.json missing required non-empty trace.watch_dock_screen_after_mute_off (M5)")
if (
    "Owed Requests (" in dock_screen_after
    or not re.search(r"Owed\(\d+\)\s*/\s*Alerts\(\d+\)", dock_screen_after)
    or "[GUARDRAILS: YOLO]" not in dock_screen_after
    or "[PAUSED]" not in dock_screen_after
    or "[MUTED]" in dock_screen_after
):
    die("automated-phase.json trace.watch_dock_screen_after_mute_off must prove live [MUTED] removal in narrow stacked layout (M5)")
m_seq_before = re.search(r"seq:(\d+)", dock_screen_before)
m_seq_after = re.search(r"seq:(\d+)", dock_screen_after)
if not (m_seq_before and m_seq_after and int(m_seq_after.group(1)) > int(m_seq_before.group(1))):
    die("automated-phase.json narrow Dock before/after frames must prove strictly advancing live seq counter (M5)")

focus_doc = json.loads(focus_phase_path.read_text(encoding="utf-8"))
fman = focus_doc.get("focus_manual")
focus_bool_keys = (
    "focus_off_delivered",
    "focus_on_allowed_delivered",
    "focus_on_denied_banner_suppressed",
    "focus_on_denied_paired_audio_verified",
    "focus_on_denied_policy_verified",
)
if not isinstance(fman, dict) or not all(fman.get(k) is True for k in focus_bool_keys):
    die("focus-phase.json missing confirmed manual Focus observations (H8)")
c1_obs = by_id["m4-live-swift-notifier-and-focus-policy"]["observations"]
for k in focus_bool_keys:
    if c1_obs.get(k) != fman.get(k):
        die(f"focus-phase.json focus_manual.{k} diverges from live-results.json case 1 (H8)")
# Cross-check raw Focus telemetry sub-records so contradictory `addError` or paired-audio failures
# cannot pass alongside spoofed `true` booleans (`M6`, `H8`)!
for raw_k in ("focus_off_raw", "focus_on_allowed_raw", "focus_on_denied_raw"):
    sub = fman.get(raw_k)
    if not isinstance(sub, dict) or sub.get("addError") != "none":
        die(f"focus-phase.json focus_manual.{raw_k} must record addError == 'none' (got {sub!r}) (H8)")
deny_audio = fman["focus_on_denied_raw"].get("audio")
if (
    not isinstance(deny_audio, dict)
    or deny_audio.get("pairedFallbackStarted") is not True
    or deny_audio.get("pairedFallbackClean") is not True
):
    die(f"focus-phase.json focus_manual.focus_on_denied_raw.audio must verify pairedFallbackStarted and pairedFallbackClean === true (got {deny_audio!r}) (H8)")

md_path = ev_dir / "live-alerts-watch-dnd-owed.md"
if not md_path.is_file():
    die(f"missing M4 evidence report: {md_path}")
md_text = md_path.read_text(encoding="utf-8", errors="replace")
# Parse the embedded fenced JSON telemetry block in Markdown and assert structured equality (`H8`)!
md_json_blocks = re.findall(r"```json\s*\n(.*?)\n```", md_text, flags=re.DOTALL)
if not md_json_blocks:
    die("live-alerts-watch-dnd-owed.md missing fenced JSON telemetry block (H8)")
try:
    md_details = json.loads(md_json_blocks[-1])
except Exception as exc:
    die(f"live-alerts-watch-dnd-owed.md fenced JSON telemetry block is invalid JSON: {exc} (H8)")
if not isinstance(md_details, dict):
    die("live-alerts-watch-dnd-owed.md telemetry block must be a JSON object (H8)")
if md_details.get("operator_configs_untouched") is not True:
    die("live-alerts-watch-dnd-owed.md must record operator_configs_untouched === true (L2)")
if md_details.get("claude_config_guard_restored") is not True:
    die("live-alerts-watch-dnd-owed.md must record claude_config_guard_restored === true (L2)")
if md_details.get("automated_trace") != auto_trace:
    die("live-alerts-watch-dnd-owed.md automated_trace does not match automated-phase.json trace (H8)")
if md_details.get("focus_manual") != fman:
    die("live-alerts-watch-dnd-owed.md focus_manual does not match focus-phase.json focus_manual (H8)")

if enforce_bin_sha == "1":
    bin_path = Path("target/debug/callyard")
    if not bin_path.is_file():
        die(f"built binary missing at {bin_path} for M4 binary SHA-256 verification")
    built_bin_sha = hashlib.sha256(bin_path.read_bytes()).hexdigest()
    if ref_callyard_sha != built_bin_sha:
        die(
            f"observations.callyard_bin_sha256 ({ref_callyard_sha}) does not match built target/debug/callyard ({built_bin_sha}); re-run M4 live verification on the final binary"
        )

    probe_path = Path("probes/m4/live-alerts-watch-dnd-owed.py")
    if not probe_path.is_file():
        die(f"missing M4 live probe script at {probe_path}; cannot verify probe provenance (H8)")
    cur_probe_sha = hashlib.sha256(probe_path.read_bytes()).hexdigest()
    if ref_probe_sha != cur_probe_sha:
        die(
            f"observations.probe_script_sha256 ({ref_probe_sha}) does not match probes/m4/live-alerts-watch-dnd-owed.py ({cur_probe_sha}); re-run M4 live verification (H8)"
        )

    if platform.system() == "Darwin":
        notif_path = Path(notifier_bin_str)
        if not notif_path.is_file():
            die(f"installed CallyardNotifier binary missing at {notif_path} (H8)")
        installed_notif_sha = hashlib.sha256(notif_path.read_bytes()).hexdigest()
        if ref_notifier_sha != installed_notif_sha:
            die(
                f"observations.notifier_bin_sha256 ({ref_notifier_sha}) does not match installed CallyardNotifier ({installed_notif_sha}); re-run bundle-app.sh and M4 verification (H8)"
            )

        # Verify bundle build manifest linking pre-signing raw release executable to the
        # ad-hoc signed installed executable (`bundle-app.sh` ad-hoc re-signs on copy, so raw != signed, `H8`)!
        if manifest_override:
            manifest_path = Path(manifest_override)
        elif len(notif_path.parents) >= 3 and notif_path.parents[2].name.endswith(".app"):
            manifest_path = Path(str(notif_path.parents[2]) + ".manifest.json")
        else:
            manifest_path = notif_path.parent / "CallyardNotifier.app.manifest.json"
        if not manifest_path.is_file():
            die(f"missing CallyardNotifier build manifest at {manifest_path}; re-run bundle-app.sh (H8)")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("bundle_identifier") != "dev.callyard.notifier":
            die(f"notifier manifest unexpected bundle_identifier: {manifest.get('bundle_identifier')!r} (H8)")
        if manifest.get("entitlements_bytes") != 0:
            die(f"notifier manifest entitlements_bytes must be 0, got {manifest.get('entitlements_bytes')!r} (H8)")
        if manifest.get("signed_installed_bin_sha256") != installed_notif_sha:
            die(
                f"notifier manifest signed_installed_bin_sha256 ({manifest.get('signed_installed_bin_sha256')}) does not match installed executable ({installed_notif_sha}); re-run bundle-app.sh (H8)"
            )
        rel_built = Path("adapters/swift-notifier/.build/release/CallyardNotifier")
        if not rel_built.is_file():
            die(f"missing raw Swift release executable at {rel_built}; build swift-notifier release first (H8)")
        rel_sha = hashlib.sha256(rel_built.read_bytes()).hexdigest()
        if manifest.get("raw_release_bin_sha256") != rel_sha:
            die(
                f"notifier manifest raw_release_bin_sha256 ({manifest.get('raw_release_bin_sha256')}) diverges from built release binary ({rel_sha}); re-run bundle-app.sh and M4 verification (H8)"
            )

    print(f"    M4 live triple provenance verified: callyard={built_bin_sha[:12]}.. notifier={ref_notifier_sha[:12]}.. probe={ref_probe_sha[:12]}..")
else:
    print(f"    M4 historical live triple provenance verified (target={target_ms}; disk binary match enforced on m4 only)")
PY
}

check_m4() {
  echo "==> [M4] Full Swift notifier, watch panel, DND overlap & request_obligations (owed)"
  require_nonempty_file "adapters/swift-notifier/Package.swift"
  if [[ "$(uname -s)" == "Darwin" ]]; then
    (cd adapters/swift-notifier && swift build -c release)
  fi
  require_executed_tests callyard-notify "" 5 "callyard-notify"
  require_executed_tests callyard-watch "" 4 "callyard-watch"
  require_executed_tests callyard-daemon "m4_dnd_" 6 "callyard-daemon::m4_dnd_"
  require_executed_tests callyard-daemon "m4_owed_" 7 "callyard-daemon::m4_owed_"
  require_executed_tests callyard-daemon "m4_owed_observe_prompt_before_ack_starts_reminder_clock_while_unknown_suppresses" 1 "callyard-daemon::m4_owed_observe_prompt_before_ack"
  require_executed_tests callyard-daemon "m4_owed_atomic_commit_vs_reply_and_inbox_stale_reminder_suppression" 1 "callyard-daemon::m4_owed_atomic_commit_vs_reply"
  require_executed_tests callyard-daemon "m4_owed_production_approval_hook_arms_after_clear_and_keeps_unknown_excluded" 1 "callyard-daemon::m4_owed_production_approval_hook"
  require_executed_tests callyard-daemon "m4_owed_claimed_stale_reminder_dropped_in_inbox_late_unknown_disarms_and_held_preview_hidden" 1 "callyard-daemon::m4_owed_claimed_stale_reminder"
  require_executed_tests callyard-daemon "m4_alert_" 4 "callyard-daemon::m4_alert_"
  require_executed_tests callyard-daemon "m4_watch_" 1 "callyard-daemon::m4_watch_"
  local enforce_bin_sha="0"
  if [[ "${MILESTONE:-m4}" == "m4" ]]; then
    enforce_bin_sha="1"
    cargo build -q -p callyard-cli
  fi
  validate_m4_live_results_json "docs/evidence/M4/live-results.json" "docs/evidence/M4" "$enforce_bin_sha" "${MILESTONE:-m4}"
  check_evidence_redacted
}

validate_m45a_live_results_json() {
  local json_path="${1:-docs/evidence/M4.5a/live-results.json}"
  local ev_dir="${2:-docs/evidence/M4.5a}"
  local enforce_bin_sha="${3:-1}"
  local target_ms="${4:-${MILESTONE:-m4.5a}}"
  local companion_bin_arg="${5:-$HOME/.local/share/callyard/CallyardCompanion.app/Contents/MacOS/callyard-companion}"
  local manifest_override="${6:-}"
  validate_live_results_json "$json_path" "$ev_dir" 3
  python3 - "$json_path" "$ev_dir" "$enforce_bin_sha" "$target_ms" "$companion_bin_arg" "$manifest_override" <<'PY' || fail "M4.5a typed live-results.json verification failed for $json_path"
import hashlib, json, math, os, platform, re, sys
from pathlib import Path

path, ev_dir_str, enforce_bin_sha, target_ms, companion_bin_str, manifest_override = sys.argv[1:7]
ev_dir = Path(ev_dir_str)
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

by_id = {rec["case_id"]: rec for rec in data}

required_bool_obs = {
    "m45a-live-release-bundle-isolation-and-signing": (
        "headless_workspace_zero_gui_deps",
        "codesign_strict_verified",
        "distinct_bundle_identifier_verified",
        "lsuielement_accessory_verified",
        "zero_url_schemes_verified",
        "entitlement_zero_restricted_bytes",
        "hardened_runtime_verified",
        "manifest_provenance_verified",
        "cargo_json_zero_driver_or_test_support",
    ),
    "m45a-live-finder-launch-enrollment-auth-revocation-and-negatives": (
        "initial_unenrolled_verified",
        "initial_unenrolled_rejected_by_daemon",
        "launchservices_ppid1_notty_clean_env",
        "enrollment_oob_required_in_standard",
        "enrollment_binding_ceremony_verified",
        "enrollment_committed_matching_cdhash",
        "group_cli_create_and_list_verified",
        "group_move_root_and_delete_verified",
        "send_preview_verified",
        "live_release_companion_stream_revoked_immediately",
        "post_revoke_denial_verified",
        "copied_tmp_bundle_refused",
        "daemon_restart_trust_persisted",
        "release_live_accessory_policy_verified",
        "release_sliver_panel_configured_verified",
        "release_native_should_close_verified",
        "release_close_reopen_tray_preserved_verified",
    ),
    "m45a-live-driver-accesskit-and-rendered-screenshots": (
        "driver_narrow_obsidian_screenshot_verified",
        "driver_wide_vellum_screenshot_verified",
        "driver_compact_amber_screenshot_verified",
        "driver_live_untrusted_recovery_verified",
        "untrusted_no_false_all_clear_verified",
        "composer_in_viewport_verified",
        "review_armed_in_screenshot_verified",
        "disarm_transition_before_and_after_verified",
        "modal_approve_deny_disarm_verified",
        "ui_font_picker_verified",
    ),
}

def die(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

def is_sha256(val):
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdef" for c in val)

if os.environ.get("CALLYARD_SKIP_BIN_SHA_MATCH"):
    die("CALLYARD_SKIP_BIN_SHA_MATCH env bypass is forbidden")

missing_cases = sorted(set(required_bool_obs) - set(by_id))
if missing_cases:
    die(f"missing required M4.5a live cases: {missing_cases}")

for cid, bool_keys in required_bool_obs.items():
    obs = by_id[cid].get("observations")
    if not isinstance(obs, dict):
        die(f"case '{cid}' requires non-empty observations object")
    for k in bool_keys:
        if obs.get(k) is not True:
            die(f"case '{cid}' requires observations.{k} === true (got {obs.get(k)!r})")

# Strict integer invariants
c2_obs = by_id["m45a-live-finder-launch-enrollment-auth-revocation-and-negatives"]["observations"]
disc = c2_obs.get("disconnected_streams_on_revoke")
if type(disc) is not int or disc < 1:
    die(f"case 2 requires strict integer observations.disconnected_streams_on_revoke >= 1 (got {disc!r})")

c3_obs = by_id["m45a-live-driver-accesskit-and-rendered-screenshots"]["observations"]
for key, minimum in (
    ("accesskit_narrow_button_count", 8),
    ("accesskit_wide_button_count", 10),
    ("accesskit_compact_button_count", 8),
):
    v = c3_obs.get(key)
    if type(v) is not int or v < minimum:
        die(f"case 3 requires strict integer observations.{key} >= {minimum} (got {v!r})")

# Require consistent 6-way SHA-256 provenance across ALL 3 cases (`M12`)!
prov_keys = (
    "callyard_bin_sha256",
    "companion_raw_release_sha256",
    "companion_signed_installed_sha256",
    "companion_driver_bin_sha256",
    "companion_sources_sha256",
    "probe_script_sha256",
)
c1_obs = by_id["m45a-live-release-bundle-isolation-and-signing"]["observations"]
ref_prov = {}
for k in prov_keys:
    val = c1_obs.get(k)
    if not is_sha256(val):
        die(f"case 1 requires 64-hex observations.{k} (got {val!r})")
    ref_prov[k] = val

for cid in required_bool_obs:
    obs = by_id[cid]["observations"]
    for k, expected in ref_prov.items():
        val = obs.get(k)
        if not is_sha256(val):
            die(f"{cid} requires 64-hex observations.{k} (got {val!r})")
        if val != expected:
            die(f"{cid} observations.{k} ({val}) disagrees with case 1 ({expected}); mixed-build evidence forbidden")

# Verify Markdown report fenced JSON telemetry & rendered PNG screenshots!
md_path = ev_dir / "live-companion-phase-a.md"
if not md_path.is_file() or md_path.is_symlink():
    die(f"missing or symlinked M4.5a evidence report: {md_path}")
md_text = md_path.read_text(encoding="utf-8", errors="replace")
md_json_blocks = re.findall(r"```json\s*\n(.*?)\n```", md_text, flags=re.DOTALL)
if not md_json_blocks:
    die("live-companion-phase-a.md missing fenced JSON telemetry block")
try:
    md_doc = json.loads(md_json_blocks[-1])
except Exception as exc:
    die(f"live-companion-phase-a.md fenced JSON telemetry block is invalid JSON: {exc}")
if not isinstance(md_doc, dict):
    die("live-companion-phase-a.md telemetry block must be a JSON object")
if md_doc.get("provenance") != ref_prov:
    die("live-companion-phase-a.md provenance diverges from live-results.json")

c1_trace = md_doc.get("case1_trace") or {}
if c1_trace.get("gui_hits_in_root_workspace") != []:
    die(f"case1_trace.gui_hits_in_root_workspace must be empty list (got {c1_trace.get('gui_hits_in_root_workspace')!r})")
if c1_trace.get("signing_id") != "dev.callyard.companion":
    die(f"case1_trace.signing_id must be 'dev.callyard.companion' (got {c1_trace.get('signing_id')!r})")

forbidden_feats = {"driver", "driver-in-release", "test-support"}
t_feats = c1_trace.get("release_artifact_features")
if not isinstance(t_feats, dict) or "callyard-companion" not in t_feats or "gpui-kit" not in t_feats:
    die(f"case1_trace.release_artifact_features must include callyard-companion and gpui-kit (got {t_feats!r})")
for crate_name, flist in t_feats.items():
    if not isinstance(flist, list) or (set(flist) & forbidden_feats):
        die(f"case1_trace.release_artifact_features['{crate_name}'] contains forbidden features: {flist!r}")

c2_trace = md_doc.get("case2_trace") or {}
if c2_trace.get("launchservices_ppid") != 1 or c2_trace.get("launchservices_tty") != "??" or c2_trace.get("leaked_agent_vars") != []:
    die(f"case2_trace failed LaunchServices provenance invariants: {c2_trace!r}")
if c2_trace.get("disconnected_streams_on_revoke") != disc:
    die(f"case2_trace.disconnected_streams_on_revoke ({c2_trace.get('disconnected_streams_on_revoke')!r}) disagrees with live-results.json ({disc})")
for rkey in ("unenrolled_reject_count", "post_revoke_reject_count"):
    rv = c2_trace.get(rkey)
    if type(rv) is not int or rv < 1:
        die(f"case2_trace.{rkey} must be strict integer >= 1 proving real daemon rejection (got {rv!r})")
if (
    type(c2_trace.get("sidebar_open_count")) is not int
    or c2_trace.get("sidebar_open_count", 0) < 2
    or type(c2_trace.get("sidebar_close_count")) is not int
    or c2_trace.get("sidebar_close_count", 0) < 1
    or type(c2_trace.get("app_reopen_count")) is not int
    or c2_trace.get("app_reopen_count", 0) < 1
):
    die(f"case2_trace failed release close/reopen lifecycle counts (M12): {c2_trace!r}")
if c2_trace.get("accessory_policy_observed") != "accessory" or c2_trace.get("tray_alive_after_close_and_reopen") is not True:
    die(f"case2_trace failed live accessory policy / tray survival invariants (M12): {c2_trace!r}")
sliver_cfg = str(c2_trace.get("sliver_panel_configured") or "")
if "class=GPUIPanel" not in sliver_cfg or "nonactivating=true" not in sliver_cfg:
    die(f"case2_trace.sliver_panel_configured missing GPUIPanel nonactivating proof (M12): {sliver_cfg!r}")
lc_seq = c2_trace.get("lifecycle_sequence")
if not isinstance(lc_seq, list):
    die(f"case2_trace.lifecycle_sequence must be an ordered list of lifecycle transitions (M10): {lc_seq!r}")
try:
    i_open1 = lc_seq.index("sidebar_opened")
    i_close = lc_seq.index("sidebar_closed:native_should_close", i_open1 + 1)
    i_reopen = lc_seq.index("app_reopen", i_close + 1)
    _i_open2 = lc_seq.index("sidebar_opened", i_reopen + 1)
except ValueError:
    die(
        "case2_trace.lifecycle_sequence must prove ordered transition "
        f"sidebar_opened -> sidebar_closed:native_should_close -> app_reopen -> sidebar_opened (M10), got: {lc_seq!r}"
    )

# Verify all 4 rendered PNG screenshots exist inside ev_dir with valid PNG header, size, AND exact SHA-256!
c3_trace = md_doc.get("case3_trace") or {}
disarm_t = c3_trace.get("disarm_transition")
if (
    not isinstance(disarm_t, dict)
    or disarm_t.get("before_disabled") is not True
    or disarm_t.get("mid_200ms_still_disabled") is not True
    or disarm_t.get("after_enabled") is not True
):
    die(f"case3_trace.disarm_transition must prove before, mid-200ms, and after 400ms disarm (M10/M12): {disarm_t!r}")
modal_disarm_t = c3_trace.get("modal_disarm_transition")
if (
    not isinstance(modal_disarm_t, dict)
    or modal_disarm_t.get("approve_before_disabled") is not True
    or modal_disarm_t.get("deny_before_disabled") is not True
    or modal_disarm_t.get("approve_mid_200ms_still_disabled") is not True
    or modal_disarm_t.get("deny_mid_200ms_still_disabled") is not True
    or modal_disarm_t.get("approve_after_enabled") is not True
    or modal_disarm_t.get("deny_after_enabled") is not True
):
    die(f"case3_trace.modal_disarm_transition must prove before, mid-200ms, and after 400ms disarm on Approve & Deny (M10): {modal_disarm_t!r}")
font_picker_t = c3_trace.get("ui_font_picker")
if (
    not isinstance(font_picker_t, dict)
    or not isinstance(font_picker_t.get("discovered_font_count"), int)
    or isinstance(font_picker_t.get("discovered_font_count"), bool)
    or font_picker_t.get("discovered_font_count", 0) < 10
    or font_picker_t.get("prefs_130_bounds_verified") is not True
    or font_picker_t.get("browser_scrolled") is not True
    or font_picker_t.get("browser_filtered_and_picked") is not True
    or font_picker_t.get("picked_font_family") != "Menlo"
    or font_picker_t.get("restored_label_observed") is not True
    or font_picker_t.get("reset_cleared") is not True
    or font_picker_t.get("reset_label_observed") is not True
):
    die(f"case3_trace.ui_font_picker must prove enumeration, 130%/310x640 bounds, browser scroll, filter+pick, restored label, and reset (Astra M3): {font_picker_t!r}")
shot_shas = c3_trace.get("screenshot_sha256")
if not isinstance(shot_shas, dict):
    die("case3_trace.screenshot_sha256 missing or non-object")
for shot_name in (
    "shot-narrow-obsidian.png",
    "shot-wide-vellum.png",
    "shot-compact-amber.png",
    "shot-untrusted-live.png",
):
    shot_p = ev_dir / shot_name
    if not shot_p.is_file() or shot_p.is_symlink():
        die(f"missing or symlinked M4.5a screenshot: {shot_p}")
    raw_bytes = shot_p.read_bytes()
    if len(raw_bytes) <= 10_000 or not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        die(f"invalid or truncated PNG screenshot: {shot_p} (bytes={len(raw_bytes)})")
    expected_shot_sha = shot_shas.get(shot_name)
    actual_shot_sha = hashlib.sha256(raw_bytes).hexdigest()
    if not is_sha256(expected_shot_sha) or expected_shot_sha != actual_shot_sha:
        die(f"case3_trace.screenshot_sha256['{shot_name}'] ({expected_shot_sha!r}) disagrees with on-disk PNG ({actual_shot_sha})")

if enforce_bin_sha == "1":
    def compute_companion_sources_sha256(comp_dir: Path) -> str:
        h = hashlib.sha256()
        repo_root = comp_dir.resolve().parent.parent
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
        return h.hexdigest()

    bin_path = Path("target/debug/callyard")
    if not bin_path.is_file():
        die(f"built binary missing at {bin_path} for M4.5a provenance verification")
    built_bin_sha = hashlib.sha256(bin_path.read_bytes()).hexdigest()
    if ref_prov["callyard_bin_sha256"] != built_bin_sha:
        die(f"observations.callyard_bin_sha256 ({ref_prov['callyard_bin_sha256']}) disagrees with built {bin_path} ({built_bin_sha})")

    probe_path = Path("probes/m45a/live-companion-phase-a.py")
    if not probe_path.is_file():
        die(f"missing M4.5a live probe script at {probe_path}")
    cur_probe_sha = hashlib.sha256(probe_path.read_bytes()).hexdigest()
    if ref_prov["probe_script_sha256"] != cur_probe_sha:
        die(f"observations.probe_script_sha256 ({ref_prov['probe_script_sha256']}) disagrees with {probe_path} ({cur_probe_sha})")

    cur_sources_sha = compute_companion_sources_sha256(Path("apps/callyard-companion"))
    if ref_prov["companion_sources_sha256"] != cur_sources_sha:
        die(f"observations.companion_sources_sha256 ({ref_prov['companion_sources_sha256']}) disagrees with live apps/callyard-companion sources ({cur_sources_sha}); re-bundle & re-probe required")

    driver_bin = Path("apps/callyard-companion/target/debug/callyard-companion")
    if not driver_bin.is_file():
        die(f"missing debug driver Companion executable at {driver_bin}")
    cur_driver_sha = hashlib.sha256(driver_bin.read_bytes()).hexdigest()
    if ref_prov["companion_driver_bin_sha256"] != cur_driver_sha:
        die(f"observations.companion_driver_bin_sha256 ({ref_prov['companion_driver_bin_sha256']}) disagrees with built {driver_bin} ({cur_driver_sha})")
    driver_manifest = driver_bin.with_suffix(".driver-manifest.json")
    if not driver_manifest.is_file() or driver_manifest.is_symlink():
        die(f"missing debug driver build manifest tying driver binary to sources (R3-Low6): {driver_manifest}")
    dm_doc = json.loads(driver_manifest.read_text(encoding="utf-8"))
    if (
        dm_doc.get("built_by") != "build-driver.sh"
        or dm_doc.get("driver_bin_sha256") != cur_driver_sha
        or dm_doc.get("companion_sources_sha256") != cur_sources_sha
    ):
        die(f"driver build manifest disagrees with build-driver.sh / current driver binary / sources (M9): {dm_doc!r}")

    if platform.system() == "Darwin":
        comp_path = Path(companion_bin_str)
        if not comp_path.is_file() or comp_path.is_symlink():
            die(f"installed CallyardCompanion executable missing or symlinked at {comp_path}")
        installed_sha = hashlib.sha256(comp_path.read_bytes()).hexdigest()
        if ref_prov["companion_signed_installed_sha256"] != installed_sha:
            die(f"observations.companion_signed_installed_sha256 ({ref_prov['companion_signed_installed_sha256']}) disagrees with installed binary ({installed_sha})")

        if manifest_override:
            manifest_path = Path(manifest_override)
        elif len(comp_path.parents) >= 3 and comp_path.parents[2].name.endswith(".app"):
            manifest_path = Path(str(comp_path.parents[2]) + ".manifest.json")
        else:
            manifest_path = comp_path.parent / "CallyardCompanion.app.manifest.json"
        if not manifest_path.is_file() or manifest_path.is_symlink():
            die(f"missing CallyardCompanion build manifest at {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("bundle_identifier") != "dev.callyard.companion":
            die(f"companion manifest unexpected bundle_identifier: {manifest.get('bundle_identifier')!r}")
        if manifest.get("entitlement_bytes") != 0:
            die(f"companion manifest entitlement_bytes must be 0, got {manifest.get('entitlement_bytes')!r}")
        if manifest.get("hardened_runtime") is not True:
            die(f"companion manifest hardened_runtime must be true, got {manifest.get('hardened_runtime')!r}")
        if manifest.get("companion_sources_sha256") != cur_sources_sha:
            die("companion manifest companion_sources_sha256 disagrees with live apps/callyard-companion sources")
        if manifest.get("signed_installed_bin_sha256") != installed_sha:
            die("companion manifest signed_installed_bin_sha256 disagrees with installed executable")
        m_feats = manifest.get("release_artifact_features")
        if not isinstance(m_feats, dict) or "callyard-companion" not in m_feats or "gpui-kit" not in m_feats:
            die(f"companion manifest release_artifact_features missing callyard-companion/gpui-kit: {m_feats!r}")
        for crate_name, flist in m_feats.items():
            if not isinstance(flist, list) or (set(flist) & forbidden_feats):
                die(f"companion manifest release_artifact_features['{crate_name}'] contains forbidden features: {flist!r}")

        raw_rel = Path("apps/callyard-companion/target/release/callyard-companion")
        if not raw_rel.is_file():
            die(f"missing raw Companion release executable at {raw_rel}")
        raw_sha = hashlib.sha256(raw_rel.read_bytes()).hexdigest()
        if manifest.get("raw_release_bin_sha256") != raw_sha or ref_prov["companion_raw_release_sha256"] != raw_sha:
            die("companion raw_release_bin_sha256 diverges from built release executable")

    print(
        f"    M4.5a live 6-way provenance verified: callyard={built_bin_sha[:12]}.. "
        f"companion_signed={ref_prov['companion_signed_installed_sha256'][:12]}.. "
        f"sources={cur_sources_sha[:12]}.. driver={cur_driver_sha[:12]}.. "
        f"probe={cur_probe_sha[:12]}.."
    )
else:
    print(f"    M4.5a historical live 6-way provenance verified (target={target_ms}; disk binary match enforced on m4.5a only)")
PY
}

check_m45a() {
  echo "==> [M4.5a] Hierarchical groups (V5), operator mailbox, Companion auth & Phase A gpui-kit UI"
  require_accepted_adr "0012"
  require_nonempty_file "docs/SIDEBAR_DESIGN_SPEC.md"
  require_nonempty_file "docs/milestones/M4.5a-companion-core-ui-and-groups.md"
  require_nonempty_file "docs/milestones/M4.5b-magnetic-docking-and-layouts.md"
  require_nonempty_file "apps/callyard-companion/Cargo.toml"
  require_nonempty_file "apps/callyard-companion/Cargo.lock"
  require_nonempty_file "apps/callyard-companion/scripts/bundle-app.sh"
  require_nonempty_file "apps/callyard-companion/scripts/build-driver.sh"
  require_executable_probes "probes/m45a" live-companion-phase-a.py

  echo "==> [M4.5a] Root workspace zero-GUI isolation check (cargo tree)"
  local tree_out
  tree_out="$(cargo tree --workspace)" || fail "cargo tree --workspace failed"
  if printf '%s\n' "$tree_out" | grep -Eq 'gpui-kit|gpui |gpui-pre|tray-icon'; then
    fail "root headless Cargo workspace unexpectedly depends on GUI crate (gpui/gpui-kit/tray-icon)"
  fi

  require_executed_tests callyard-protocol "" 23 "callyard-protocol"
  require_executed_tests callyard-store "" 8 "callyard-store"
  require_executed_tests callyard-hosts "" 9 "callyard-hosts"
  require_executed_tests callyard-daemon "m45a_groups_" 10 "callyard-daemon::m45a_groups_"
  require_executed_tests callyard-cli "" 13 "callyard-cli"

  echo "==> [M4.5a] Excluded child workspace apps/callyard-companion fmt, clippy & gpui_kit tests"
  (cd apps/callyard-companion && cargo fmt --all -- --check)
  (cd apps/callyard-companion && cargo clippy --all-targets -- -D warnings)
  (cd apps/callyard-companion && cargo clippy --all-targets --features test-support -- -D warnings)
  (cd apps/callyard-companion && cargo clippy --all-targets --features driver -- -D warnings)

  local comp_test_cfg
  comp_test_cfg="$(mktemp "${TMPDIR:-/tmp}/callyard-companion-test-cfg.XXXXXX.json")"
  rm -f "$comp_test_cfg"
  local comp_out
  comp_out="$(cd apps/callyard-companion && CALLYARD_COMPANION_CONFIG="$comp_test_cfg" cargo test -q --features test-support 2>&1)" || {
    rm -f "$comp_test_cfg"
    echo "$comp_out" >&2
    fail "apps/callyard-companion cargo test --features test-support failed"
  }
  rm -f "$comp_test_cfg"
  TEST_OUT="$comp_out" python3 - <<'PY' || fail "apps/callyard-companion executed test check failed"
import os, re, sys
text = os.environ["TEST_OUT"]
matches = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", text)
if not matches:
    print("FAIL: no cargo test summary found for apps/callyard-companion", file=sys.stderr)
    sys.exit(1)
passed = sum(int(p) for p, _, _ in matches)
failed = sum(int(f) for _, f, _ in matches)
ignored = sum(int(i) for _, _, i in matches)
if failed > 0 or ignored > 0 or passed < 20:
    print(f"FAIL: apps/callyard-companion tests had passed={passed}, failed={failed}, ignored={ignored} (expected >=20 passed, 0 failed, 0 ignored)", file=sys.stderr)
    sys.exit(1)
PY

  local enforce_bin_sha="0"
  if [[ "${MILESTONE:-m4.5a}" == "m4.5a" ]]; then
    enforce_bin_sha="1"
    cargo build -q -p callyard-cli
    if [[ "$(uname -s)" == "Darwin" ]]; then
      local comp_app="${HOME}/.local/share/callyard/CallyardCompanion.app"
      [[ -d "$comp_app" && ! -L "$comp_app" ]] || fail "missing or symlinked installed CallyardCompanion.app: $comp_app"
      codesign --verify --deep --strict "$comp_app" || fail "CallyardCompanion.app strict deep codesign failed"
      local ent_out
      ent_out="$(codesign -d --entitlements - "$comp_app" 2>/dev/null)" || fail "codesign -d --entitlements failed for $comp_app"
      [[ -z "$ent_out" ]] || fail "CallyardCompanion.app must have zero entitlements"
    fi
  fi
  validate_m45a_live_results_json "docs/evidence/M4.5a/live-results.json" "docs/evidence/M4.5a" "$enforce_bin_sha" "${MILESTONE:-m4.5a}"
  check_evidence_redacted
}

validate_m45b_live_results_json() {
  local json_path="${1:-docs/evidence/M4.5b/live-results.json}"
  local ev_dir="${2:-docs/evidence/M4.5b}"
  local enforce_bin_sha="${3:-1}"
  local target_ms="${4:-${MILESTONE:-m4.5b}}"
  local companion_bin_arg="${5:-$HOME/.local/share/callyard/CallyardCompanion.app/Contents/MacOS/callyard-companion}"
  local manifest_override="${6:-}"
  validate_live_results_json "$json_path" "$ev_dir" 3
  python3 - "$json_path" "$ev_dir" "$enforce_bin_sha" "$target_ms" "$companion_bin_arg" "$manifest_override" <<'PY' || fail "M4.5b typed live-results.json verification failed for $json_path"
import hashlib, json, math, os, platform, re, sys
from pathlib import Path

path, ev_dir_str, enforce_bin_sha, target_ms, companion_bin_str, manifest_override = sys.argv[1:7]
ev_dir = Path(ev_dir_str)
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

by_id = {rec["case_id"]: rec for rec in data}

required_bool_obs = {
    "m45b-live-release-bundle-ax-fallback-hotkey-and-enumeration": (
        "zero_gui_leak",
        "zero_entitlements",
        "zero_driver_in_release",
        "driver_manifest_matches",
        "lsui_element",
        "release_live_ax_write_verified",
        "sliver_nonactivating_accessory_verified",
        "sidebar_accessory_verified",
        "accessibility_denied_fallback_verified",
    ),
    "m45b-live-driver-dock-modal-split-divider-and-sliver-ui": (
        "stale_grant_modal_verified",
        "recovery_banner_verified",
        "docked_rail_controls_verified",
    ),
    "m45b-live-macos-ax-hosts-docking-resize-layout-and-deep-focus": (
        "ax_trusted",
        "all_three_hosts_verified",
        "config_private_mode_0600_verified",
        "sliver_nonactivating_focus_preserved",
        "sliver_click_reexpand_verified",
        "vorssaint_layout_applied",
        "operator_preexisting_terminal_windows_untouched",
        "crash_recovery_auto_restored",
        "crash_recovery_manual_preserved",
        "deep_focus_hint_verified",
        "deep_focus_stale_refused_null_hint",
        "deep_focus_os_window_raise_verified",
    ),
}

def die(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

def is_sha256(val):
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdef" for c in val)

def is_num(val):
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))

if os.environ.get("CALLYARD_SKIP_BIN_SHA_MATCH"):
    die("CALLYARD_SKIP_BIN_SHA_MATCH env bypass is forbidden")

missing_cases = sorted(set(required_bool_obs) - set(by_id))
if missing_cases:
    die(f"missing required M4.5b live cases: {missing_cases}")

for cid, bool_keys in required_bool_obs.items():
    obs = by_id[cid].get("observations")
    if not isinstance(obs, dict):
        die(f"case '{cid}' requires non-empty observations object")
    for k in bool_keys:
        if obs.get(k) is not True:
            die(f"case '{cid}' requires observations.{k} === true (got {obs.get(k)!r})")

c1_obs = by_id["m45b-live-release-bundle-ax-fallback-hotkey-and-enumeration"]["observations"]
if c1_obs.get("bundle_id") != "dev.callyard.companion":
    die(f"case 1 bundle_id must be 'dev.callyard.companion' (got {c1_obs.get('bundle_id')!r})")
if type(c1_obs.get("launchservices_ppid")) is not int or c1_obs.get("launchservices_ppid") != 1:
    die(f"case 1 launchservices_ppid must be strict int 1 (got {c1_obs.get('launchservices_ppid')!r})")
for int_k in ("displays_detected", "attachable_windows_detected", "hotkey_registered_count"):
    v = c1_obs.get(int_k)
    if type(v) is not int or v < 1:
        die(f"case 1 requires strict integer observations.{int_k} >= 1 (got {v!r})")
if c1_obs.get("hotkey_label") != "⌃⌥Space":
    die(f"case 1 hotkey_label must be '⌃⌥Space' (got {c1_obs.get('hotkey_label')!r})")
if c1_obs.get("release_trust_observed") != "trusted":
    die(f"case 1 release_trust_observed must be 'trusted' (got {c1_obs.get('release_trust_observed')!r})")

c2_obs = by_id["m45b-live-driver-dock-modal-split-divider-and-sliver-ui"]["observations"]
sc = c2_obs.get("screenshots_count")
if type(sc) is not int or sc < 2:
    die(f"case 2 requires strict integer observations.screenshots_count >= 2 (got {sc!r})")

c3_obs = by_id["m45b-live-macos-ax-hosts-docking-resize-layout-and-deep-focus"]["observations"]
if c3_obs.get("hosts_verified") != ["cmux2", "rex", "terminal"]:
    die(f"case 3 hosts_verified must be ['cmux2', 'rex', 'terminal'] (got {c3_obs.get('hosts_verified')!r})")
sw_init = c3_obs.get("split_divider_initial_width")
sw = c3_obs.get("split_divider_persisted_width")
if not is_num(sw_init) or not (300.0 <= float(sw_init) <= 560.0):
    die(f"case 3 split_divider_initial_width must be in [300.0, 560.0] (got {sw_init!r})")
# Astra M3: Require signed narrowing of Companion (`sw <= sw_init - 60.0`), matching host widening!
if not is_num(sw) or not (300.0 <= float(sw) <= 560.0) or (float(sw_init) - float(sw)) < 60.0:
    die(f"case 3 split_divider_persisted_width ({sw!r}) must narrow >= 60px from initial ({sw_init!r})")
rdelta = c3_obs.get("host_restore_width_delta_px")
if not is_num(rdelta) or not (0.0 <= float(rdelta) <= 32.0):
    die(f"case 3 host_restore_width_delta_px must be in [0.0, 32.0] (got {rdelta!r})")

prov_keys = (
    "callyard_bin_sha256",
    "companion_raw_release_sha256",
    "companion_signed_installed_sha256",
    "companion_driver_bin_sha256",
    "companion_sources_sha256",
    "probe_script_sha256",
)
ref_prov = {}
for k in prov_keys:
    val = c1_obs.get(k)
    if not is_sha256(val):
        die(f"case 1 requires 64-hex observations.{k} (got {val!r})")
    ref_prov[k] = val

for cid in required_bool_obs:
    obs = by_id[cid]["observations"]
    for k, expected in ref_prov.items():
        val = obs.get(k)
        if not is_sha256(val):
            die(f"{cid} requires 64-hex observations.{k} (got {val!r})")
        if val != expected:
            die(f"{cid} observations.{k} ({val}) disagrees with case 1 ({expected}); mixed-build evidence forbidden")

md_path = ev_dir / "live-docking-phase-b.md"
if not md_path.is_file() or md_path.is_symlink():
    die(f"missing or symlinked M4.5b evidence report: {md_path}")
md_text = md_path.read_text(encoding="utf-8", errors="replace")
md_json_blocks = re.findall(r"```json\s*\n(.*?)\n```", md_text, flags=re.DOTALL)
if not md_json_blocks:
    die("live-docking-phase-b.md missing fenced JSON telemetry block")
try:
    md_doc = json.loads(md_json_blocks[-1])
except Exception as exc:
    die(f"live-docking-phase-b.md fenced JSON telemetry block is invalid JSON: {exc}")
if not isinstance(md_doc, dict):
    die("live-docking-phase-b.md telemetry block must be a JSON object")
if md_doc.get("operator_home_config_untouched") is not True:
    die("live-docking-phase-b.md must verify operator_home_config_untouched === true")
if md_doc.get("provenance") != ref_prov:
    die("live-docking-phase-b.md provenance diverges from live-results.json")

forbidden_feats = {"driver", "driver-in-release", "test-support"}
c1_trace = md_doc.get("case1_trace") or {}
if c1_trace.get("gui_hits_in_root_workspace") != []:
    die(f"case1_trace.gui_hits_in_root_workspace must be empty list (got {c1_trace.get('gui_hits_in_root_workspace')!r})")
if c1_trace.get("signing_id") != "dev.callyard.companion":
    die(f"case1_trace.signing_id must be 'dev.callyard.companion' (got {c1_trace.get('signing_id')!r})")
if c1_trace.get("launchservices_ppid") != 1:
    die(f"case1_trace.launchservices_ppid must be 1 (got {c1_trace.get('launchservices_ppid')!r})")
t_feats = c1_trace.get("release_artifact_features")
if not isinstance(t_feats, dict) or "callyard-companion" not in t_feats or "gpui-kit" not in t_feats:
    die(f"case1_trace.release_artifact_features must include callyard-companion and gpui-kit (got {t_feats!r})")
for crate_name, flist in t_feats.items():
    if not isinstance(flist, list) or (set(flist) & forbidden_feats):
        die(f"case1_trace.release_artifact_features['{crate_name}'] contains forbidden features: {flist!r}")
di = c1_trace.get("release_dock_init") or {}
if (
    di.get("trust") != "trusted"
    or type(di.get("displays")) is not int
    or di.get("displays", 0) < 1
    or type(di.get("attachable_windows")) is not int
    or di.get("attachable_windows", 0) < 1
    or type(di.get("hotkey_registered")) is not int
    or di.get("hotkey_registered", 0) < 1
    or di.get("hotkey_label") != "⌃⌥Space"
):
    die(f"case1_trace.release_dock_init failed invariants: {di!r}")
if c1_trace.get("sliver_nonactivating_panel_verified") is not True or c1_trace.get("accessibility_denied_fallback_verified") is not True:
    die(f"case1_trace failed sliver/fallback invariants: {c1_trace!r}")
if c1_trace.get("denied_fallback_mode") not in ("simulated_force_floating_dock", "live_os_denied"):
    die(f"case1_trace.denied_fallback_mode must declare honest simulation/live mode (got {c1_trace.get('denied_fallback_mode')!r})")

c2_trace = md_doc.get("case2_trace") or {}
sim_states = c2_trace.get("simulated_dock_states")
if not isinstance(sim_states, list) or not {"stale_grant", "docked_left"}.issubset(set(sim_states)):
    die(f"case2_trace.simulated_dock_states must explicitly list simulated states ['stale_grant', 'docked_left'] (got {sim_states!r})")
shot_shas = c2_trace.get("screenshot_sha256")
if not isinstance(shot_shas, dict):
    die("case2_trace.screenshot_sha256 missing or non-object")
for shot_name in (
    "shot-m45b-dock-modal-stale-grant.png",
    "shot-m45b-docked-rail-divider.png",
):
    shot_p = ev_dir / shot_name
    if not shot_p.is_file() or shot_p.is_symlink():
        die(f"missing or symlinked M4.5b screenshot: {shot_p}")
    raw_bytes = shot_p.read_bytes()
    if len(raw_bytes) <= 4_000 or not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        die(f"invalid or truncated PNG screenshot: {shot_p} (bytes={len(raw_bytes)})")
    expected_shot_sha = shot_shas.get(shot_name)
    actual_shot_sha = hashlib.sha256(raw_bytes).hexdigest()
    if not is_sha256(expected_shot_sha) or expected_shot_sha != actual_shot_sha:
        die(f"case2_trace.screenshot_sha256['{shot_name}'] ({expected_shot_sha!r}) disagrees with on-disk PNG ({actual_shot_sha})")

def check_frame(label, obj):
    if not isinstance(obj, dict):
        die(f"{label} must be a frame dict (got {obj!r})")
    for k in ("x", "y", "width", "height"):
        if not is_num(obj.get(k)):
            die(f"{label}.{k} must be numeric (got {obj.get(k)!r})")
    if float(obj["width"]) <= 0.0 or float(obj["height"]) <= 0.0:
        die(f"{label} must have positive width and height (got {obj!r})")
    return {k: float(obj[k]) for k in ("x", "y", "width", "height")}

rel_ax = c1_trace.get("release_live_ax_restore") or {}
if rel_ax.get("crash_recovery_source") not in ("seeded_managed_dock_record", "live_killed_companion"):
    die(f"case1_trace.release_live_ax_restore.crash_recovery_source must declare honest recovery source (got {rel_ax.get('crash_recovery_source')!r})")
if rel_ax.get("managed_dock_cleared") is not True:
    die(f"case1_trace.release_live_ax_restore.managed_dock_cleared must be true (got {rel_ax!r})")
rel_target = check_frame("case1_trace.release_live_ax_restore.target_original_frame", rel_ax.get("target_original_frame"))
rel_before = check_frame("case1_trace.release_live_ax_restore.before_frame", rel_ax.get("before_frame"))
rel_after = check_frame("case1_trace.release_live_ax_restore.after_frame", rel_ax.get("after_frame"))
if rel_after["width"] - rel_before["width"] < 180.0:
    die(f"case1_trace.release_live_ax_restore did not restore width >= 180px (before={rel_before['width']}, after={rel_after['width']})")
for axis in ("x", "y", "width", "height"):
    if abs(rel_after[axis] - rel_target[axis]) > 32.0:
        die(f"case1_trace.release_live_ax_restore did not match target {axis} within 32px (target={rel_target}, after={rel_after})")

c3_trace = md_doc.get("case3_trace") or {}
hv = c3_trace.get("hosts_verified") or {}
seen_host_wids = set()
for host_k in ("cmux2", "rex", "terminal"):
    entry = hv.get(host_k)
    if (
        not isinstance(entry, dict)
        or entry.get("attached_and_detached_ok") is not True
        or type(entry.get("disposable_window_id")) is not int
        or entry.get("disposable_window_id", 0) < 1
        or entry.get("managed_dock_present_while_docked") is not True
        or entry.get("managed_dock_cleared_after_detach") is not True
    ):
        die(f"case3_trace.hosts_verified['{host_k}'] failed invariant: {entry!r}")
    seen_host_wids.add(entry["disposable_window_id"])
    f_before = check_frame(f"case3_trace.hosts_verified['{host_k}'].before_attach_frame", entry.get("before_attach_frame"))
    f_docked = check_frame(f"case3_trace.hosts_verified['{host_k}'].while_docked_frame", entry.get("while_docked_frame"))
    f_after = check_frame(f"case3_trace.hosts_verified['{host_k}'].after_detach_frame", entry.get("after_detach_frame"))
    # H10 + Astra M3: Independently recompute host shrink while docked & COMPLETE 4-axis restore!
    recomp_shrink = f_before["width"] - f_docked["width"]
    if recomp_shrink < 180.0:
        die(f"case3_trace.hosts_verified['{host_k}'] did not shrink >= 180px while docked (recomputed={recomp_shrink:.2f}px)")
    for axis in ("x", "y", "width", "height"):
        if abs(f_after[axis] - f_before[axis]) > 32.0:
            die(f"case3_trace.hosts_verified['{host_k}'] did not restore axis '{axis}' within 32px after detach (before={f_before}, after={f_after})")
if len(seen_host_wids) != 3:
    die(f"case3_trace.hosts_verified must use 3 distinct disposable_window_id values (got {seen_host_wids!r})")

if c3_trace.get("split_divider_persisted_width") != sw or c3_trace.get("split_divider_initial_width") != sw_init:
    die(f"case3_trace split divider widths disagree with live-results.json")
sd_before = check_frame("case3_trace.split_divider_before_drag_host_frame", c3_trace.get("split_divider_before_drag_host_frame"))
sd_after = check_frame("case3_trace.split_divider_after_drag_host_frame", c3_trace.get("split_divider_after_drag_host_frame"))
# Astra M3: Require signed lockstep widening of host matching Companion narrowing!
if (sd_after["width"] - sd_before["width"]) < 50.0:
    die(f"case3_trace split-divider drag did not widen host window in lockstep >= 50px (before={sd_before['width']}, after={sd_after['width']})")

if c3_trace.get("sliver_panel_nonactivating_verified") is not True:
    die("case3_trace.sliver_panel_nonactivating_verified must be true")
if c3_trace.get("sliver_window_closed_after_click") is not True or c3_trace.get("sliver_click_reexpand_verified") is not True:
    die(f"case3_trace sliver click-to-expand / close check failed: {c3_trace!r}")
sl_fm = c3_trace.get("sliver_frontmost_pid_after")
sl_exp = c3_trace.get("sliver_expected_frontmost_pid")
sl_drv = c3_trace.get("sliver_companion_driver_pid")
if (
    type(sl_fm) is not int
    or type(sl_exp) is not int
    or type(sl_drv) is not int
    or sl_fm <= 0
    or sl_exp <= 0
    or sl_drv <= 0
    or sl_fm != sl_exp
    or sl_fm == sl_drv
):
    die(f"case3_trace sliver focus preservation failed (frontmost_after={sl_fm!r}, expected={sl_exp!r}, driver_pid={sl_drv!r})")
sl_before = check_frame("case3_trace.sliver_before_collapse_host_frame", c3_trace.get("sliver_before_collapse_host_frame"))
sl_docked = check_frame("case3_trace.sliver_while_docked_host_frame", c3_trace.get("sliver_while_docked_host_frame"))
sl_after = check_frame("case3_trace.sliver_after_collapse_host_frame", c3_trace.get("sliver_after_collapse_host_frame"))
sl_reexp = check_frame("case3_trace.sliver_reexpanded_host_frame", c3_trace.get("sliver_reexpanded_host_frame"))
if (sl_before["width"] - sl_docked["width"]) < 180.0:
    die(f"case3_trace sliver_while_docked_host_frame did not shrink >= 180px before collapse (before={sl_before}, docked={sl_docked})")
for axis in ("x", "y", "width", "height"):
    if abs(sl_after[axis] - sl_before[axis]) > 32.0:
        die(f"case3_trace sliver collapse did not restore host {axis} within 32px (before={sl_before}, after={sl_after})")
if (sl_before["width"] - sl_reexp["width"]) < 180.0:
    die(f"case3_trace sliver_reexpanded_host_frame did not re-shrink >= 180px after clicking sliver (before={sl_before}, reexpanded={sl_reexp})")

vl_hint = c3_trace.get("vorssaint_layout_title_hint")
if not isinstance(vl_hint, str) or not vl_hint.startswith("CALLYARD-M45B-DISP-"):
    die(f"case3_trace.vorssaint_layout_title_hint must target disposable unique token (got {vl_hint!r})")
if c3_trace.get("operator_preexisting_terminal_windows_untouched") is not True:
    die("case3_trace.operator_preexisting_terminal_windows_untouched must be true")
pre_b = c3_trace.get("operator_preexisting_terminal_frames_before")
pre_a = c3_trace.get("operator_preexisting_terminal_frames_after")
if not isinstance(pre_b, list) or not isinstance(pre_a, list) or len(pre_b) != len(pre_a):
    die(f"case3_trace preexisting terminal frames before/after missing or length mismatch (before={pre_b!r}, after={pre_a!r})")
for idx, (eb, ea) in enumerate(zip(pre_b, pre_a)):
    if not isinstance(eb, dict) or not isinstance(ea, dict) or eb.get("slot") != idx or ea.get("slot") != idx:
        die(f"case3_trace preexisting terminal slot {idx} malformed: before={eb!r}, after={ea!r}")
    fb = check_frame(f"operator_preexisting_terminal_frames_before[{idx}]", eb.get("frame"))
    fa = check_frame(f"operator_preexisting_terminal_frames_after[{idx}]", ea.get("frame"))
    for axis in ("x", "y", "width", "height"):
        if abs(fa[axis] - fb[axis]) > 2.0:
            die(f"case3_trace preexisting terminal window slot {idx} moved on axis '{axis}' (before={fb}, after={fa})")
vl_before = check_frame("case3_trace.vorssaint_layout_before", c3_trace.get("vorssaint_layout_before"))
vl_after = check_frame("case3_trace.vorssaint_layout_after", c3_trace.get("vorssaint_layout_after"))
if abs(vl_after["x"] - vl_before["x"]) <= 40.0 and abs(vl_after["width"] - vl_before["width"]) <= 40.0:
    die(f"case3_trace Vorssaint layout did not move disposable window > 40px (before={vl_before}, after={vl_after})")

if c3_trace.get("crash_recovery_auto_restored") is not True or c3_trace.get("crash_recovery_manual_preserved") is not True:
    die(f"case3_trace crash recovery invariants failed: {c3_trace!r}")
cr_frames = c3_trace.get("crash_recovery_frames") or {}
if cr_frames.get("crash_recovery_source") not in ("seeded_managed_dock_record", "live_killed_companion"):
    die(f"case3_trace.crash_recovery_frames.crash_recovery_source must declare honest recovery source (got {cr_frames.get('crash_recovery_source')!r})")
cr_saved = check_frame("crash_recovery_frames.saved_frame", cr_frames.get("saved_frame"))
cr_shrunk = check_frame("crash_recovery_frames.shrunk_frame", cr_frames.get("shrunk_frame"))
cr_auto = check_frame("crash_recovery_frames.auto_recovered_frame", cr_frames.get("auto_recovered_frame"))
cr_manual = check_frame("crash_recovery_frames.manual_frame", cr_frames.get("manual_frame"))
cr_after_manual = check_frame("crash_recovery_frames.after_manual_guard_frame", cr_frames.get("after_manual_guard_frame"))
if abs(cr_shrunk["width"] - cr_saved["width"]) < 40.0:
    die(f"crash_recovery_frames.shrunk_frame must actually differ from saved_frame (saved={cr_saved}, shrunk={cr_shrunk})")
for axis in ("x", "y", "width", "height"):
    if abs(cr_auto[axis] - cr_saved[axis]) > 32.0:
        die(f"crash_recovery_frames.auto_recovered_frame did not match saved_frame on '{axis}' (saved={cr_saved}, auto={cr_auto})")
for axis in ("x", "y", "width", "height"):
    if abs(cr_after_manual[axis] - cr_manual[axis]) > 12.0:
        die(f"crash_recovery_frames.after_manual_guard_frame moved manually rearranged window on '{axis}' (manual={cr_manual}, after={cr_after_manual})")

dfh = c3_trace.get("deep_focus_hint") or {}
dfh_before = dfh.get("frontmost_before_raise_pid")
dfh_away = dfh.get("expected_focus_away_pid")
dfh_after = dfh.get("frontmost_after_raise_pid")
dfh_exp = dfh.get("expected_raise_pid")
if (
    dfh.get("outcome") != "unsupported_with_hint"
    or dfh.get("focus_result_source") not in ("live_daemon_replayed_via_driver_hook", "live_daemon_companion_uds")
    or dfh.get("bundle_id") != "com.apple.Terminal"
    or dfh.get("root_pid_matched") is not True
    or dfh.get("resolved_gui_pid_matched_terminal") is not True
    or dfh.get("companion_raise_event_verified") is not True
    or dfh.get("companion_raise_os_outcome") not in ("activated_app_only", "raised_app_and_window")
    or type(dfh_before) is not int
    or type(dfh_away) is not int
    or type(dfh_after) is not int
    or type(dfh_exp) is not int
    or dfh_before <= 0
    or dfh_away <= 0
    or dfh_after <= 0
    or dfh_exp <= 0
    or dfh_before != dfh_away
    or dfh_before == dfh_exp
    or dfh_after != dfh_exp
    or dfh.get("os_window_raise_frontmost_matched") is not True
    or dfh.get("stale_outcome") != "stale_member_identity"
    or dfh.get("stale_os_window_hint_key_present") is not True
    or "stale_os_window_hint" not in dfh
    or dfh.get("stale_os_window_hint") is not None
):
    die(f"case3_trace.deep_focus_hint failed positive/raise/stale-negative invariants: {dfh!r}")

if enforce_bin_sha == "1":
    def compute_companion_sources_sha256(comp_dir: Path) -> str:
        h = hashlib.sha256()
        repo_root = comp_dir.resolve().parent.parent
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
        return h.hexdigest()

    bin_path = Path("target/debug/callyard")
    if not bin_path.is_file():
        die(f"built binary missing at {bin_path} for M4.5b provenance verification")
    built_bin_sha = hashlib.sha256(bin_path.read_bytes()).hexdigest()
    if ref_prov["callyard_bin_sha256"] != built_bin_sha:
        die(f"observations.callyard_bin_sha256 ({ref_prov['callyard_bin_sha256']}) disagrees with built {bin_path} ({built_bin_sha})")

    probe_path = Path("probes/m45b/live-docking-phase-b.py")
    if not probe_path.is_file():
        die(f"missing M4.5b live probe script at {probe_path}")
    cur_probe_sha = hashlib.sha256(probe_path.read_bytes()).hexdigest()
    if ref_prov["probe_script_sha256"] != cur_probe_sha:
        die(f"observations.probe_script_sha256 ({ref_prov['probe_script_sha256']}) disagrees with {probe_path} ({cur_probe_sha})")

    cur_sources_sha = compute_companion_sources_sha256(Path("apps/callyard-companion"))
    if ref_prov["companion_sources_sha256"] != cur_sources_sha:
        die(f"observations.companion_sources_sha256 ({ref_prov['companion_sources_sha256']}) disagrees with live apps/callyard-companion sources ({cur_sources_sha}); re-bundle & re-probe required")

    driver_bin = Path("apps/callyard-companion/target/debug/callyard-companion")
    if not driver_bin.is_file():
        die(f"missing debug driver Companion executable at {driver_bin}")
    cur_driver_sha = hashlib.sha256(driver_bin.read_bytes()).hexdigest()
    if ref_prov["companion_driver_bin_sha256"] != cur_driver_sha:
        die(f"observations.companion_driver_bin_sha256 ({ref_prov['companion_driver_bin_sha256']}) disagrees with built {driver_bin} ({cur_driver_sha})")
    driver_manifest = driver_bin.with_suffix(".driver-manifest.json")
    if not driver_manifest.is_file() or driver_manifest.is_symlink():
        die(f"missing debug driver build manifest: {driver_manifest}")
    dm_doc = json.loads(driver_manifest.read_text(encoding="utf-8"))
    if (
        dm_doc.get("built_by") != "build-driver.sh"
        or dm_doc.get("driver_bin_sha256") != cur_driver_sha
        or dm_doc.get("companion_sources_sha256") != cur_sources_sha
    ):
        die(f"driver build manifest disagrees with build-driver.sh / current driver binary / sources: {dm_doc!r}")

    if platform.system() == "Darwin":
        comp_path = Path(companion_bin_str)
        if not comp_path.is_file() or comp_path.is_symlink():
            die(f"installed CallyardCompanion executable missing or symlinked at {comp_path}")
        installed_sha = hashlib.sha256(comp_path.read_bytes()).hexdigest()
        if ref_prov["companion_signed_installed_sha256"] != installed_sha:
            die(f"observations.companion_signed_installed_sha256 ({ref_prov['companion_signed_installed_sha256']}) disagrees with installed binary ({installed_sha})")

        if manifest_override:
            manifest_path = Path(manifest_override)
        elif len(comp_path.parents) >= 3 and comp_path.parents[2].name.endswith(".app"):
            manifest_path = Path(str(comp_path.parents[2]) + ".manifest.json")
        else:
            manifest_path = comp_path.parent / "CallyardCompanion.app.manifest.json"
        if not manifest_path.is_file() or manifest_path.is_symlink():
            die(f"missing CallyardCompanion build manifest at {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("bundle_identifier") != "dev.callyard.companion":
            die(f"companion manifest unexpected bundle_identifier: {manifest.get('bundle_identifier')!r}")
        if manifest.get("entitlement_bytes") != 0:
            die(f"companion manifest entitlement_bytes must be 0, got {manifest.get('entitlement_bytes')!r}")
        if manifest.get("hardened_runtime") is not True:
            die(f"companion manifest hardened_runtime must be true, got {manifest.get('hardened_runtime')!r}")
        if manifest.get("companion_sources_sha256") != cur_sources_sha:
            die("companion manifest companion_sources_sha256 disagrees with live apps/callyard-companion sources")
        if manifest.get("signed_installed_bin_sha256") != installed_sha:
            die("companion manifest signed_installed_bin_sha256 disagrees with installed executable")
        m_feats = manifest.get("release_artifact_features")
        if not isinstance(m_feats, dict) or "callyard-companion" not in m_feats or "gpui-kit" not in m_feats:
            die(f"companion manifest release_artifact_features missing callyard-companion/gpui-kit: {m_feats!r}")
        for crate_name, flist in m_feats.items():
            if not isinstance(flist, list) or (set(flist) & forbidden_feats):
                die(f"companion manifest release_artifact_features['{crate_name}'] contains forbidden features: {flist!r}")

        raw_rel = Path("apps/callyard-companion/target/release/callyard-companion")
        if not raw_rel.is_file():
            die(f"missing raw Companion release executable at {raw_rel}")
        raw_sha = hashlib.sha256(raw_rel.read_bytes()).hexdigest()
        if manifest.get("raw_release_bin_sha256") != raw_sha or ref_prov["companion_raw_release_sha256"] != raw_sha:
            die("companion raw_release_bin_sha256 diverges from built release executable")

    print(
        f"    M4.5b live 6-way provenance verified: callyard={built_bin_sha[:12]}.. "
        f"companion_signed={ref_prov['companion_signed_installed_sha256'][:12]}.. "
        f"sources={cur_sources_sha[:12]}.. driver={cur_driver_sha[:12]}.. "
        f"probe={cur_probe_sha[:12]}.."
    )
else:
    print(f"    M4.5b historical live 6-way provenance verified (target={target_ms}; disk binary match enforced on m4.5b only)")
PY
}

check_m45b() {
  echo "==> [M4.5b] Magnetic host docking, ambient edge sliver, split-divider & Vorssaint-plus layouts"
  require_nonempty_file "docs/milestones/M4.5b-magnetic-docking-and-layouts.md"
  require_nonempty_file "apps/callyard-companion/src/docking.rs"
  require_nonempty_file "apps/callyard-companion/src/docking_macos.rs"
  require_nonempty_file "apps/callyard-companion/src/hotkey_macos.rs"
  require_executable_probes "probes/m45b" live-docking-phase-b.py

  require_executed_tests callyard-hosts "" 10 "callyard-hosts"

  local comp_test_cfg
  comp_test_cfg="$(mktemp "${TMPDIR:-/tmp}/callyard-m45b-test-cfg.XXXXXX.json")"
  rm -f "$comp_test_cfg"
  local comp_out
  comp_out="$(cd apps/callyard-companion && CALLYARD_COMPANION_CONFIG="$comp_test_cfg" cargo test -q --features test-support m45b_docking_ 2>&1)" || {
    rm -f "$comp_test_cfg"
    echo "$comp_out" >&2
    fail "apps/callyard-companion cargo test --features test-support m45b_docking_ failed"
  }
  rm -f "$comp_test_cfg"
  TEST_OUT="$comp_out" python3 - <<'PY' || fail "apps/callyard-companion m45b_docking_ executed test check failed"
import os, re, sys
text = os.environ["TEST_OUT"]
matches = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", text)
if not matches:
    print("FAIL: no cargo test summary found for m45b_docking_ tests", file=sys.stderr)
    sys.exit(1)
passed = sum(int(p) for p, _, _ in matches)
failed = sum(int(f) for _, f, _ in matches)
ignored = sum(int(i) for _, _, i in matches)
if failed > 0 or ignored > 0 or passed < 14:
    print(f"FAIL: m45b_docking_ tests had passed={passed}, failed={failed}, ignored={ignored} (expected >=14 passed, 0 failed, 0 ignored)", file=sys.stderr)
    sys.exit(1)
PY

  local enforce_bin_sha="0"
  if [[ "${MILESTONE:-m4.5b}" == "m4.5b" ]]; then
    enforce_bin_sha="1"
    cargo build -q -p callyard-cli
    if [[ "$(uname -s)" == "Darwin" ]]; then
      local comp_app="${HOME}/.local/share/callyard/CallyardCompanion.app"
      [[ -d "$comp_app" && ! -L "$comp_app" ]] || fail "missing or symlinked installed CallyardCompanion.app: $comp_app"
      codesign --verify --deep --strict "$comp_app" || fail "CallyardCompanion.app strict deep codesign failed"
      local ent_out
      ent_out="$(codesign -d --entitlements - "$comp_app" 2>/dev/null)" || fail "codesign -d --entitlements failed for $comp_app"
      [[ -z "$ent_out" ]] || fail "CallyardCompanion.app must have zero entitlements"
    fi
  fi
  validate_m45b_live_results_json "docs/evidence/M4.5b/live-results.json" "docs/evidence/M4.5b" "$enforce_bin_sha" "${MILESTONE:-m4.5b}"
  check_evidence_redacted
}

validate_m5_live_results_json() {
  local json_path="$1"
  local ev_dir="$2"
  local enforce_bin_sha="${3:-0}"
  local target_ms="${4:-m5}"

  validate_live_results_json "$json_path" "$ev_dir" 5

  python3 - "$json_path" "$ev_dir" "$enforce_bin_sha" "$target_ms" <<'PY' || fail "M5 live evidence validation failed"
import hashlib, json, math, os, re, sys
from pathlib import Path

json_path, ev_dir, enforce_bin_sha, target_ms = sys.argv[1:5]
def die(msg: str) -> None:
    print(f"FAIL: M5 {msg}", file=sys.stderr)
    sys.exit(1)

for env_key in ("CALLYARD_SKIP_BIN_SHA_MATCH", "CALLYARD_SKIP_M5_PROVENANCE"):
    if os.environ.get(env_key):
        die(f"forbidden provenance bypass env var set: {env_key}")

def _strict_no_dup_pairs_hook(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            die(f"duplicate JSON object key rejected: {k!r}")
        obj[k] = v
    return obj

try:
    data = json.loads(
        Path(json_path).read_text(encoding="utf-8"),
        object_pairs_hook=_strict_no_dup_pairs_hook,
    )
except SystemExit:
    raise
except Exception as exc:
    die(f"failed to parse M5 live-results.json cleanly: {exc}")
if not isinstance(data, list) or len(data) != 5:
    die(f"expected exactly 5 M5 live cases, got {len(data) if isinstance(data, list) else type(data).__name__}")

expected_cases = {
    "m5-live-pi-full-matrix": "pi",
    "m5-live-omp-full-matrix": "omp",
    "m5-live-opencode-full-matrix": "opencode",
    "m5-live-agy-full-matrix": "agy",
    "m5-live-six-harness-cross-delivery-and-requalification": "all-6",
}
by_id = {}
for rec in data:
    cid = rec.get("case_id")
    if cid not in expected_cases:
        die(f"unexpected M5 case_id: {cid!r}")
    if cid in by_id:
        die(f"duplicate M5 case_id: {cid!r}")
    if rec.get("harness") != expected_cases[cid]:
        die(f"case '{cid}' harness={rec.get('harness')!r}, expected {expected_cases[cid]!r}")
    if rec.get("status") != "pass":
        die(f"case '{cid}' status={rec.get('status')!r}, expected 'pass'")
    if rec.get("evidence_file") != "docs/evidence/M5/live-6-harness-matrix.md":
        die(f"case '{cid}' unexpected evidence_file={rec.get('evidence_file')!r}")
    by_id[cid] = rec

if set(by_id.keys()) != set(expected_cases.keys()):
    die(f"missing M5 cases: {sorted(set(expected_cases.keys()) - set(by_id.keys()))}")

def req_bool(cid: str, obs: dict, key: str) -> None:
    v = obs.get(key)
    if type(v) is not bool or v is not True:
        die(f"case '{cid}' observation '{key}'={v!r} (expected strict bool True)")

def req_int_eq(cid: str, obs: dict, key: str, expected: int) -> None:
    v = obs.get(key)
    if type(v) is not int or v != expected:
        die(f"case '{cid}' observation '{key}'={v!r} (expected strict int {expected})")

def req_ms_budget(cid: str, obs: dict, key: str, limit: float = 150.0) -> None:
    v = obs.get(key)
    if type(v) not in (int, float) or not math.isfinite(float(v)) or not (0.0 < float(v) <= limit):
        die(f"case '{cid}' observation '{key}'={v!r} (expected finite number in (0, {limit}])")

prov_keys = (
    "callyard_bin_sha256",
    "rust_sources_sha256",
    "probe_script_sha256",
    "m5_common_sha256",
    "pi_extension_index_sha256",
    "pi_extension_core_sha256",
    "omp_extension_index_sha256",
    "omp_extension_core_sha256",
    "opencode_plugin_index_sha256",
    "opencode_plugin_core_sha256",
    "agy_plugin_json_sha256",
    "agy_hooks_json_sha256",
    "agy_skill_md_sha256",
    "agy_sidecar_json_sha256",
)
hex64 = re.compile(r"^[0-9a-f]{64}$")
run_id_re = re.compile(r"^[A-Za-z0-9._-]+$")
utc_ts_re = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
ref_prov = {}
ref_run_id = None
ref_timestamp_utc = None
for cid, rec in by_id.items():
    obs = rec.get("observations")
    if not isinstance(obs, dict):
        die(f"case '{cid}' missing observations object")
    req_bool(cid, obs, "operator_profiles_unchanged")
    rid = obs.get("run_id")
    if not isinstance(rid, str) or not run_id_re.match(rid):
        die(f"case '{cid}' invalid structured run_id={rid!r}")
    if ref_run_id is not None and ref_run_id != rid:
        die(f"case '{cid}' run_id={rid!r} disagrees with {ref_run_id!r}")
    ref_run_id = rid
    ts = obs.get("timestamp_utc")
    if not isinstance(ts, str) or not utc_ts_re.match(ts):
        die(f"case '{cid}' invalid structured timestamp_utc={ts!r}")
    if ref_timestamp_utc is not None and ref_timestamp_utc != ts:
        die(f"case '{cid}' timestamp_utc={ts!r} disagrees with {ref_timestamp_utc!r}")
    ref_timestamp_utc = ts
    for pk in prov_keys:
        val = obs.get(pk)
        if not isinstance(val, str) or not hex64.match(val) or val == ("0" * 64):
            die(f"case '{cid}' invalid provenance digest '{pk}'={val!r}")
        if pk in ref_prov and ref_prov[pk] != val:
            die(f"case '{cid}' provenance '{pk}' disagrees across cases")
        ref_prov[pk] = val

# Per-case strict typed assertions
pi_obs = by_id["m5-live-pi-full-matrix"]["observations"]
for k in (
    "pi_node_executable_verified_live",
    "pi_tmux_host_captured",
    "joined_ok",
    "idle_delivery_accepted",
    "ticketed_reply_verified",
    "incoming_hook_correlated",
    "outgoing_tool_call_correlated",
    "live_slash_command_verified",
    "operator_gating_denied_live",
    "busy_delivery_verified",
    "pause_held_verified",
    "resume_released_and_delivered",
    "click_to_focus_verified",
    "service_restart_recovery_verified",
    "two_window_single_receiver_fence",
    "two_window_reclaim_blocked_while_second_window_open",
    "two_window_live_observer_switch_detach_unblocks_reclaim",
    "subagent_worker_rejected_affirmatively",
    "brb_planned_restart_resume_note_handback",
    "post_compaction_guidance_restored_and_acked",
    "clear_new_reclaim_verified",
    "offline_resume_cmd_fallback",
):
    req_bool("m5-live-pi-full-matrix", pi_obs, k)

omp_obs = by_id["m5-live-omp-full-matrix"]["observations"]
for k in (
    "omp_registered_and_tmux_host_captured",
    "joined_ok",
    "idle_delivery_and_ticketed_reply",
    "incoming_hook_correlated",
    "outgoing_tool_call_correlated",
    "in_process_task_subagent_blocked_affirmatively",
    "live_slash_command_verified",
    "operator_gating_denied_live",
    "busy_delivery_verified",
    "pause_held_verified",
    "resume_released_and_delivered",
    "click_to_focus_verified",
    "service_restart_recovery_verified",
    "two_window_single_receiver_fence",
    "omp_second_window_autofork_stays_unjoined",
    "brb_planned_restart_resume_note_handback",
    "post_compaction_guidance_restored_and_acked",
    "clear_new_reclaim_verified",
    "offline_resume_cmd_fallback",
):
    req_bool("m5-live-omp-full-matrix", omp_obs, k)

oc_obs = by_id["m5-live-opencode-full-matrix"]["observations"]
for k in (
    "third_party_serve_unauth_401",
    "opencode_registered_and_tmux_host_captured",
    "slash_command_registered_zero_mcp",
    "joined_ok",
    "live_slash_command_verified",
    "operator_gating_denied_live",
    "live_slash_error_visible_verified",
    "synthetic_delivery_and_ticketed_reply",
    "deterministic_synthetic_id_and_correlation",
    "outgoing_tool_call_correlated",
    "opencode_broker_state_idle_after_turn",
    "busy_delivery_verified",
    "subagent_parent_id_blocked_affirmatively",
    "fork_excluded_and_unjoined",
    "opencode_new_session_isolated_unjoined",
    "pause_held_verified",
    "resume_released_and_delivered",
    "service_restart_recovery_verified",
    "click_to_focus_verified",
    "two_window_single_receiver_fence",
    "all_opencode_servers_unauth_401",
    "brb_planned_restart_resume_note_handback",
    "serve_1_port_closed",
    "restart_recovery_and_compaction_guidance_on_mail_1",
    "opencode_guidance_debounced_mail_2",
    "serve_2_port_closed",
    "offline_resume_cmd_fallback",
):
    req_bool("m5-live-opencode-full-matrix", oc_obs, k)

agy_obs = by_id["m5-live-agy-full-matrix"]["observations"]
for k in (
    "agy_plugin_validate_strict_passed",
    "agy_shipped_plugin_loaded_verbatim",
    "preinvocation_slash_unjoined_acl_intercept",
    "agy_session_registered_via_shipped_plugin",
    "agy_tmux_host_captured",
    "agy_joined_ok",
    "pause_held_verified",
    "live_push_failure_kept_visible",
    "durable_single_envelope_fallback_reached_model_and_confirmed",
    "agy_pretool_ticket_minted_live",
    "outgoing_tool_call_correlated",
    "agy_csrf_absent_from_sqlite",
    "agy_live_agentapi_push_accepted",
    "agy_live_reply_verified",
    "agy_stop_system_message_correlated",
    "agy_tui_pane_inspected_after_push",
    "agy_tui_rendered_wake_response",
    "busy_delivery_verified",
    "agy_cross_harness_peer_roundtrip_replied",
    "agy_private_mail_acl_403_verified",
    "preinvocation_slash_joined_zero_token_intercept",
    "operator_gating_denied_live",
    "agy_no_stale_slash_replay_on_agentapi_wakeup",
    "agy_subagent_blocked_affirmatively",
    "agy_compaction_checkpoint_guidance_restored_and_acked",
    "click_to_focus_verified",
    "agy_service_restart_recovery_verified",
    "agy_two_window_single_receiver_fence",
    "agy_brb_planned_restart_resume_note_handback",
    "agy_clear_fresh_session_unjoined",
    "agy_hook_within_150ms",
    "offline_resume_cmd_fallback",
    "daemon_down_within_150ms",
    "agy_db_safe_cleanup_all_zero",
    "agy_preexisting_conversations_intact",
    "agy_settings_guard_clean",
):
    req_bool("m5-live-agy-full-matrix", agy_obs, k)
req_int_eq("m5-live-agy-full-matrix", agy_obs, "preinvocation_slash_rc", 3)
if agy_obs.get("agy_tui_title_banner_behavior") not in (
    "rendered",
    "silent_system_message_wake_no_title_banner",
):
    die(
        f"M5 case 'm5-live-agy-full-matrix' invalid agy_tui_title_banner_behavior="
        f"{agy_obs.get('agy_tui_title_banner_behavior')!r}"
    )
req_ms_budget("m5-live-agy-full-matrix", agy_obs, "agy_hook_max_ms", 150.0)
req_ms_budget("m5-live-agy-full-matrix", agy_obs, "daemon_down_fail_open_ms", 150.0)

all6_obs = by_id["m5-live-six-harness-cross-delivery-and-requalification"]["observations"]
for k in (
    "daemon_zero_tcp_listening_ports",
    "daemon_down_used_real_callyard_command",
    "all_hooks_daemon_down_within_150ms",
    "ts_adapter_stalled_hook_within_150ms",
    "unjoined_static_cost_measured",
    "claude_upgraded_live_idle_push_and_reply",
    "claude_upgraded_live_requalified",
    "claude_config_guard_clean",
    "codex_upgraded_live_idle_push_and_reply",
    "codex_upgraded_live_requalified",
    "codex_profile_guard_clean",
    "live_cross_harness_pi_to_omp_roundtrip_replied",
    "live_cross_harness_omp_to_opencode_roundtrip_replied",
    "private_mail_acl_403_verified",
    "omp_private_mail_acl_403_verified",
    "opencode_private_mail_acl_403_verified",
    "opencode_cross_server_auth_401_and_port_closed",
    "operator_watch_snapshot_works",
):
    req_bool("m5-live-six-harness-cross-delivery-and-requalification", all6_obs, k)

dd_map = all6_obs.get("daemon_down_fail_open_ms")
if not isinstance(dd_map, dict) or set(dd_map.keys()) != {"claude", "codex", "agy"}:
    die(f"all-6 daemon_down_fail_open_ms must have exact keys claude/codex/agy, got {dd_map!r}")
for hk, hv in dd_map.items():
    if type(hv) not in (int, float) or not math.isfinite(float(hv)) or not (0.0 < float(hv) <= 150.0):
        die(f"all-6 daemon_down_fail_open_ms['{hk}']={hv!r} out of (0, 150] ms budget")

ts_map = all6_obs.get("ts_adapter_stalled_hook_ms")
req_ts_hooks = {
    "pi": {"session_start_20mb_stalled", "context_stalled", "tool_call_stalled", "tool_result_stalled"},
    "omp": {"session_start_20mb_stalled", "context_stalled", "tool_call_unrelated_20mb", "tool_call_stalled", "tool_result_stalled"},
    "opencode": {"hello_stalled", "record_compaction_stalled", "context_stalled", "execute_before_stalled", "execute_after_stalled"},
}
if not isinstance(ts_map, dict) or set(ts_map.keys()) != set(req_ts_hooks.keys()):
    die(f"all-6 ts_adapter_stalled_hook_ms must have exact keys pi/omp/opencode, got {ts_map!r}")
for hk, req_sub in req_ts_hooks.items():
    hmap = ts_map.get(hk)
    if not isinstance(hmap, dict) or not req_sub.issubset(set(hmap.keys())):
        die(f"all-6 ts_adapter_stalled_hook_ms['{hk}'] missing required hook timings {sorted(req_sub)}: got {hmap!r}")
    for subk, hv in hmap.items():
        if type(hv) not in (int, float) or not math.isfinite(float(hv)) or not (0.0 <= float(hv) <= 150.0):
            die(f"all-6 ts_adapter_stalled_hook_ms['{hk}']['{subk}']={hv!r} out of [0, 150] ms budget")

ts_hits_map = all6_obs.get("ts_adapter_stalled_hook_hits")
req_ts_hits = {
    "pi": {"session_start_20mb_stalled", "context_stalled", "tool_call_stalled", "tool_result_stalled"},
    "omp": {"session_start_20mb_stalled", "context_stalled", "tool_call_stalled", "tool_result_stalled"},
    "opencode": {"hello_stalled", "record_compaction_stalled", "context_stalled", "execute_before_stalled", "execute_after_stalled"},
}
if not isinstance(ts_hits_map, dict) or set(ts_hits_map.keys()) != set(req_ts_hits.keys()):
    die(f"all-6 ts_adapter_stalled_hook_hits must have exact keys pi/omp/opencode, got {ts_hits_map!r}")
for hk, req_sub in req_ts_hits.items():
    cmap = ts_hits_map.get(hk)
    if not isinstance(cmap, dict) or not req_sub.issubset(set(cmap.keys())):
        die(f"all-6 ts_adapter_stalled_hook_hits['{hk}'] missing required stalled hit counts {sorted(req_sub)}: got {cmap!r}")
    for subk in req_sub:
        cnt = cmap.get(subk)
        if type(cnt) is not int or cnt < 1:
            die(f"all-6 ts_adapter_stalled_hook_hits['{hk}']['{subk}']={cnt!r} must be int >= 1 (disconnected early return forbidden!)")

# Substantively validate `unjoined_static_cost` + Claude/Codex requal proofs (`Astra M1`, `Astra B2`)!
usc = all6_obs.get("unjoined_static_cost")
if not isinstance(usc, dict):
    die(f"all-6 unjoined_static_cost must be a structured dict, got {usc!r}")
for zero_k in (
    "claude_mcp_servers",
    "codex_mcp_servers",
    "agy_mcp_servers",
    "pi_mcp_servers",
    "omp_mcp_servers",
    "opencode_mcp_servers",
    "ts_system_prompt_mutations",
    "claude_unjoined_startup_turns",
    "pi_unjoined_startup_turns",
    "omp_unjoined_startup_turns",
):
    if type(usc.get(zero_k)) is not int or usc.get(zero_k) != 0:
        die(f"all-6 unjoined_static_cost['{zero_k}']={usc.get(zero_k)!r} must be strict int 0")
for pos_k in (
    "claude_command_bytes",
    "codex_skill_chars",
    "agy_skill_chars",
    "pi_register_command_count",
    "omp_register_command_count",
):
    if type(usc.get(pos_k)) is not int or usc.get(pos_k) <= 0:
        die(f"all-6 unjoined_static_cost['{pos_k}']={usc.get(pos_k)!r} must be strict int > 0")
if usc.get("opencode_command_registered") is not True:
    die(f"all-6 unjoined_static_cost['opencode_command_registered'] must be strict bool True")

for proof_k, req_bool_keys in (
    (
        "claude_requal_proof",
        ("idle_verified_before_send", "autonomous_computed", "in_reply_to_matched", "native_route_matched", "ticket_consumed_for_reply"),
    ),
    (
        "codex_requal_proof",
        ("idle_verified_before_send", "autonomous_computed", "in_reply_to_matched", "native_route_matched", "relay_matched_reply"),
    ),
):
    pobj = all6_obs.get(proof_k)
    if not isinstance(pobj, dict):
        die(f"all-6 {proof_k} must be a structured dict, got {pobj!r}")
    if type(pobj.get("retries_used")) is not int or pobj.get("retries_used") < 0:
        die(f"all-6 {proof_k}['retries_used'] must be strict non-negative int")
    for bk in req_bool_keys:
        if pobj.get(bk) is not True:
            die(f"all-6 {proof_k}['{bk}']={pobj.get(bk)!r} must be strict bool True")

# Verify report markdown integrity & EXACT 6-row capability table reconciliation (`A-B1`, `A-H11`, `Astra H10`, `Astra R9-M3`)
md_path = Path(ev_dir) / "live-6-harness-matrix.md"
if md_path.is_symlink() or not md_path.is_file() or md_path.stat().st_size < 1500:
    die(f"missing, symlinked, or undersized M5 report: {md_path}")
md_raw_bytes = md_path.read_bytes()
if b"\r" in md_raw_bytes:
    die(f"M5 report '{md_path}' contains non-canonical CR/CRLF line endings")
try:
    md_txt = md_raw_bytes.decode("utf-8")
except UnicodeDecodeError as exc:
    die(f"M5 report '{md_path}' is not valid UTF-8: {exc}")
for required_tok in (
    "Full 6-Harness Capability Table",
    "`accepted`",
    "`approval_pending`",
    "`visible`",
    "`next_turn`",
    "`inbox_only`",
    "[M5-LIVE]",
    ref_prov["callyard_bin_sha256"],
    ref_prov["rust_sources_sha256"],
    ref_prov["probe_script_sha256"],
    *expected_cases.keys(),
):
    if required_tok not in md_txt:
        die(f"M5 report '{md_path}' missing required token: {required_tok!r}")
cap_start = md_txt.find("Full 6-Harness Capability Table")
cap_end = md_txt.find("## Live Case Verdicts", cap_start)
if cap_start == -1 or cap_end == -1:
    die(f"M5 report '{md_path}' missing delimited capability table section")
header_section = md_txt[:cap_start]
for hdr_label, hdr_re in (
    (
        "Operator Profiles Unchanged (`ProfileWatchdog`): `True`",
        r"^\s*-\s*\*\*Operator Profiles Unchanged \(`ProfileWatchdog`\):\*\*\s*`True`\s*$",
    ),
    (
        f"Binary SHA-256 (`target/release/callyard`): `{ref_prov['callyard_bin_sha256']}`",
        rf"^\s*-\s*\*\*Binary SHA-256 \(`target/release/callyard`\):\*\*\s*`{re.escape(ref_prov['callyard_bin_sha256'])}`\s*$",
    ),
    (
        f"Rust Sources SHA-256 (`crates/`): `{ref_prov['rust_sources_sha256']}`",
        rf"^\s*-\s*\*\*Rust Sources SHA-256 \(`crates/`\):\*\*\s*`{re.escape(ref_prov['rust_sources_sha256'])}`\s*$",
    ),
    (
        f"Probe SHA-256 (`probes/m5/live-6-harness-matrix.py`): `{ref_prov['probe_script_sha256']}`",
        rf"^\s*-\s*\*\*Probe SHA-256 \(`probes/m5/live-6-harness-matrix\.py`\):\*\*\s*`{re.escape(ref_prov['probe_script_sha256'])}`\s*$",
    ),
):
    matches = re.findall(hdr_re, header_section, re.M)
    if len(matches) != 1:
        die(f"M5 report '{md_path}' header missing unique canonical line: {hdr_label}")
# Reject duplicate/contradictory digest or ProfileWatchdog header lines (`Astra R7-M5`)
for prefix_label, prefix_re in (
    ("ProfileWatchdog", r"^\s*-\s*\*\*Operator Profiles Unchanged"),
    ("Binary SHA-256", r"^\s*-\s*\*\*Binary SHA-256"),
    ("Rust Sources SHA-256", r"^\s*-\s*\*\*Rust Sources SHA-256"),
    ("Probe SHA-256", r"^\s*-\s*\*\*Probe SHA-256"),
):
    if len(re.findall(prefix_re, header_section, re.M)) != 1:
        die(f"M5 report '{md_path}' header has duplicate/contradictory '{prefix_label}' entries")
cap_section = md_txt[cap_start:cap_end]
if "FAIL (" in cap_section or re.search(r"\bFAIL\b", cap_section):
    die(f"M5 capability table in '{md_path}' contains failing verdict token(s)")
if re.search(r"\bN/A\s*\(\s*skipped\s*\)|\bunregistered\b", cap_section, re.IGNORECASE):
    die(f"M5 capability table in '{md_path}' contains forbidden skipped/unregistered token(s)")

# Parse & cross-reconcile ALL 6 harness versions across per-harness JSON AND aggregate `all-6` JSON (`Astra M3`)
all6_ver_map = {}
for item in str(by_id["m5-live-six-harness-cross-delivery-and-requalification"].get("version") or "").split(";"):
    if "=" in item:
        k, v = item.split("=", 1)
        all6_ver_map[k.strip()] = v.strip()
per_harness_versions = {
    "agy": str(by_id["m5-live-agy-full-matrix"].get("version") or "").strip(),
    "pi": str(by_id["m5-live-pi-full-matrix"].get("version") or "").strip(),
    "omp": str(by_id["m5-live-omp-full-matrix"].get("version") or "").strip(),
    "opencode": str(by_id["m5-live-opencode-full-matrix"].get("version") or "").strip(),
}
expected_versions = {
    "claude": all6_ver_map.get("claude", ""),
    "codex": all6_ver_map.get("codex", ""),
    **per_harness_versions,
}
for hk, hv in expected_versions.items():
    if not hv:
        die(f"missing recorded version for harness '{hk}' in live-results.json")
    agg_v = all6_ver_map.get(hk, "")
    if agg_v != hv:
        die(
            f"aggregate all-6 version mismatch for '{hk}': "
            f"all-6={agg_v!r} != per-harness={hv!r}"
        )

cap_rows = {}
for raw_ln in cap_section.splitlines():
    ln = raw_ln.strip()
    if not ln.startswith("| `"):
        continue
    cells = [c.strip() for c in ln.strip("|").split("|")]
    if len(cells) != 11:
        die(f"M5 capability table row must have exact 11 columns (got {len(cells)}): {ln!r}")
    if any(c == "" for c in cells):
        die(f"M5 capability table row contains empty cell(s): {ln!r}")
    h_name = cells[0].strip("`").strip()
    h_ver = cells[1].strip("`").strip()
    if h_name in cap_rows:
        die(f"duplicate harness row '{h_name}' in M5 capability table")
    cap_rows[h_name] = (h_ver, cells)

expected_harnesses = {"claude", "codex", "agy", "pi", "omp", "opencode"}
if set(cap_rows.keys()) != expected_harnesses:
    die(
        f"M5 capability table must contain exact 6 harness rows {sorted(expected_harnesses)}, "
        f"got {sorted(cap_rows.keys())}"
    )
for hk, exp_ver in expected_versions.items():
    got_ver, cells = cap_rows[hk]
    if got_ver != exp_ver:
        die(
            f"M5 capability table version mismatch for '{hk}': "
            f"table={got_ver!r} != live-results.json={exp_ver!r}"
        )
    row_joined = " | ".join(cells)
    if "[M5-LIVE]" not in row_joined:
        die(f"M5 capability table row for '{hk}' missing [M5-LIVE] evidence marker")
    # Reconcile dynamic PASS cells + Claude/Codex retry counts + OpenCode registered flag
    # against structured `live-results.json` (`Opus F4`, `Astra R7-M5`).
    if hk == "claude":
        cc_retries = all6_obs["claude_requal_proof"]["retries_used"]
        m_cc_r = re.search(r"retries=(\d+)", cells[2])
        if "PASS (" not in cells[2] or not m_cc_r or int(m_cc_r.group(1)) != cc_retries:
            die(
                f"M5 capability table claude idle/retries mismatch: "
                f"cell={cells[2]!r} vs retries_used={cc_retries}"
            )
    elif hk == "codex":
        cdx_retries = all6_obs["codex_requal_proof"]["retries_used"]
        m_cdx_r = re.search(r"retries=(\d+)", cells[2])
        if "PASS (" not in cells[2] or not m_cdx_r or int(m_cdx_r.group(1)) != cdx_retries:
            die(
                f"M5 capability table codex idle/retries mismatch: "
                f"cell={cells[2]!r} vs retries_used={cdx_retries}"
            )
    elif hk == "agy":
        for c_idx in range(2, 11):
            if "PASS (" not in cells[c_idx]:
                die(f"M5 capability table agy column {c_idx} missing PASS verdict: {cells[c_idx]!r}")
    elif hk in ("pi", "omp", "opencode"):
        for c_idx in range(2, 10):
            if "PASS (" not in cells[c_idx]:
                die(f"M5 capability table {hk} column {c_idx} missing PASS verdict: {cells[c_idx]!r}")
        if hk == "opencode" and "PASS (registered)" not in cells[10]:
            die(f"M5 capability table opencode cost cell missing 'PASS (registered)': {cells[10]!r}")
    # Reconcile ALL displayed static-cost numbers inside the capability table cell against
    # `unjoined_static_cost` in `live-results.json` (`Astra R5-M1` / Round 6).
    cost_cell = cells[10]
    m_turns = re.search(r"(\d+)\s+unjoined\s+startup\s+turns", cost_cell)
    if hk in ("claude", "pi", "omp"):
        if not m_turns or int(m_turns.group(1)) != usc[f"{hk}_unjoined_startup_turns"]:
            die(
                f"M5 capability table unjoined startup turns mismatch for '{hk}': "
                f"cell={cost_cell!r} vs live-results.json={usc[f'{hk}_unjoined_startup_turns']!r}"
            )
    elif m_turns and int(m_turns.group(1)) != 0:
        die(f"M5 capability table reports non-zero unjoined startup turns for '{hk}': {cost_cell!r}")
    m_mcp = re.search(r"(\d+)\s+(?:parsed\s+MCP\s+servers|validated\s+MCP\s+servers|MCP/tools)", cost_cell)
    if not m_mcp or int(m_mcp.group(1)) != usc[f"{hk}_mcp_servers"]:
        die(
            f"M5 capability table MCP count mismatch for '{hk}': "
            f"cell={cost_cell!r} vs live-results.json={usc[f'{hk}_mcp_servers']}"
        )
    m_mut = re.search(r"(\d+)\s+prompt\s+mutations", cost_cell)
    if hk in ("pi", "omp", "opencode"):
        if not m_mut or int(m_mut.group(1)) != usc["ts_system_prompt_mutations"]:
            die(
                f"M5 capability table prompt mutation count mismatch for '{hk}': "
                f"cell={cost_cell!r} vs live-results.json={usc['ts_system_prompt_mutations']}"
            )
    elif m_mut and int(m_mut.group(1)) != usc["ts_system_prompt_mutations"]:
        die(
            f"M5 capability table prompt mutation count mismatch for '{hk}': "
            f"table={m_mut.group(1)} != live-results.json={usc['ts_system_prompt_mutations']}"
        )
    if hk == "claude":
        m_bytes = re.search(r"\((\d+)\s+B\)", cost_cell)
        if not m_bytes or int(m_bytes.group(1)) != usc["claude_command_bytes"]:
            die(
                f"M5 capability table claude command bytes mismatch: "
                f"cell={cost_cell!r} vs live-results.json={usc['claude_command_bytes']}"
            )
    elif hk in ("codex", "agy"):
        m_chars = re.search(r"\((\d+)\s+chars\)", cost_cell)
        exp_chars = usc[f"{hk}_skill_chars"]
        if not m_chars or int(m_chars.group(1)) != exp_chars:
            die(
                f"M5 capability table {hk} skill chars mismatch: "
                f"cell={cost_cell!r} vs live-results.json={exp_chars}"
            )
    elif hk in ("pi", "omp"):
        m_reg = re.search(r"`pi\.registerCommand`\s*\((\d+)\)", cost_cell)
        exp_reg = usc[f"{hk}_register_command_count"]
        if not m_reg or int(m_reg.group(1)) != exp_reg:
            die(
                f"M5 capability table {hk} registerCommand count mismatch: "
                f"cell={cost_cell!r} vs live-results.json={exp_reg}"
            )

# FAIL-CLOSED complete canonical Markdown report reconstruction (`Astra R8-M4`, `Opus R8 LOW #1`,
# `Opus R8 NIT #5`): extract `_yn`, `build_dynamic_capability_table`, and `render_m5_markdown_report`
# directly from `probes/m5/live-6-harness-matrix.py` (NEVER silently skip if missing/renamed!),
# validate strict duplicate-key-free JSON fences, reconstruct the COMPLETE canonical report from
# `live-results.json`, and assert exact byte-for-byte equality (`md_txt == canonical_md`)!
probe_file = Path("probes/m5/live-6-harness-matrix.py")
if probe_file.is_symlink() or not probe_file.is_file():
    die(f"missing or symlinked M5 probe script for canonical report verification: {probe_file}")
import ast
probe_src = probe_file.read_text(encoding="utf-8", errors="replace")
try:
    tree = ast.parse(probe_src, filename=str(probe_file))
except SyntaxError as exc:
    die(f"M5 probe script failed AST parse during canonical report verification: {exc}")
fn_ns = {"Any": object, "json": json}
required_fns = ("_yn", "build_dynamic_capability_table", "render_m5_markdown_report")
for node in tree.body:
    if isinstance(node, ast.FunctionDef) and node.name in required_fns:
        mod = ast.Module(body=[node], type_ignores=[])
        ast.fix_missing_locations(mod)
        exec(compile(mod, str(probe_file), "exec"), fn_ns)
missing_fns = [fn for fn in required_fns if fn not in fn_ns]
if missing_fns:
    die(
        f"M5 probe script '{probe_file}' missing required canonical report renderer function(s): {missing_fns}"
    )

# Bind `run_id` and `timestamp_utc` strictly from structured `live-results.json` (NEVER from the
# Markdown report being verified!) and compare RAW UTF-8 BYTES (`Astra R9-M3`)!
md_lines_raw = md_txt.splitlines()
if len(md_lines_raw) < 10:
    die(f"M5 report '{md_path}' truncated ({len(md_lines_raw)} lines)")
# Check EVERY fenced JSON block in `md_txt` with strict duplicate-key rejection before byte comparison
for fm_idx, fm in enumerate(re.finditer(r"```json\s*\n(.*?)\n```", md_txt, flags=re.DOTALL)):
    try:
        json.loads(fm.group(1), object_pairs_hook=_strict_no_dup_pairs_hook)
    except SystemExit:
        raise
    except Exception as exc:
        die(f"M5 report '{md_path}' fenced JSON block #{fm_idx + 1} invalid: {exc}")

canonical_md = fn_ns["render_m5_markdown_report"](
    ref_run_id,
    ref_timestamp_utc,
    True,
    ref_prov,
    expected_versions,
    data,
)
canonical_bytes = canonical_md.encode("utf-8")
if md_raw_bytes != canonical_bytes:
    act_lines = md_txt.splitlines()
    exp_lines = canonical_md.splitlines()
    diff_line = next(
        (
            i + 1
            for i in range(max(len(act_lines), len(exp_lines)))
            if (act_lines[i] if i < len(act_lines) else None)
            != (exp_lines[i] if i < len(exp_lines) else None)
        ),
        1,
    )
    a_snip = act_lines[diff_line - 1] if diff_line <= len(act_lines) else "<EOF>"
    e_snip = exp_lines[diff_line - 1] if diff_line <= len(exp_lines) else "<EOF>"
    die(
        f"M5 report '{md_path}' diverges from canonical UTF-8 byte report at line {diff_line} "
        f"(actual_bytes={len(md_raw_bytes)}, expected_bytes={len(canonical_bytes)}):\n"
        f"  actual:   {a_snip!r}\n"
        f"  expected: {e_snip!r}"
    )

# MANDATORY `## Requalified Harness Versions` table reconciliation (`Astra M1`, `Opus Low`)!
req_ver_start = md_txt.find("## Requalified Harness Versions")
if req_ver_start == -1:
    die(f"M5 report '{md_path}' missing required '## Requalified Harness Versions' section")
req_ver_end = md_txt.find("## ", req_ver_start + 5)
req_ver_sec = md_txt[req_ver_start : req_ver_end if req_ver_end != -1 else len(md_txt)]
req_ver_rows = {}
for raw_ln in req_ver_sec.splitlines():
    ln = raw_ln.strip()
    if not ln.startswith("| `"):
        continue
    rcells = [c.strip() for c in ln.strip("|").split("|")]
    if len(rcells) < 3:
        continue
    rh = rcells[0].strip("`").strip()
    rv = rcells[1].strip("`").strip()
    if rh in req_ver_rows:
        die(f"M5 Requalified Harness Versions duplicate row for '{rh}'")
    req_ver_rows[rh] = rv
if set(req_ver_rows.keys()) != expected_harnesses:
    die(f"M5 Requalified Harness Versions table missing rows: got {sorted(req_ver_rows.keys())}")
for hk, exp_ver in expected_versions.items():
    if req_ver_rows[hk] != exp_ver:
        die(f"M5 Requalified Harness Versions mismatch for '{hk}': {req_ver_rows[hk]!r} != {exp_ver!r}")

def _strict_json_eq(a, b) -> bool:
    """Strict type-preserving JSON equality (`Astra M1`: bool True != int 1, float 1.0 != int 1)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return set(a.keys()) == set(b.keys()) and all(_strict_json_eq(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_strict_json_eq(x, y) for x, y in zip(a, b))
    return a == b

# Parse & reconcile EVERY Markdown `### <case_id>` heading verdict (`PASS`/`FAIL`) AND JSON
# observation block against `live-results.json`, rejecting contradictory heading verdicts,
# stray duplicate headings without JSON fences, stray `FAIL` tokens, AND bool/int type spoofs
# (`Astra M1`, `Astra R5-M1`, `Astra M3`, Round 6)!
verdicts_section = md_txt[cap_end:]
verdicts_prose = re.sub(r"```json\s*\n.*?\n```", "", verdicts_section, flags=re.DOTALL)
if re.search(r"\bFAIL\b", verdicts_prose):
    die(f"M5 Markdown report '{md_path}' contains contradictory uppercase FAIL verdict token in Live Case Verdicts")
raw_h3 = re.findall(r"^###\s+(.+)$", verdicts_prose, re.M)
if len(raw_h3) != len(expected_cases):
    die(
        f"M5 Markdown report '{md_path}' has {len(raw_h3)} level-3 headings in Live Case Verdicts "
        f"(expected exact {len(expected_cases)}; duplicate/emphasized headings forbidden): {raw_h3!r}"
    )
seen_headings = set()
strict_h3_pat = re.compile(r"^`?([a-z0-9-]+)`?\s+[—-]\s+`?PASS`?\s*$")
for h_line in raw_h3:
    hm = strict_h3_pat.match(h_line.strip())
    if not hm:
        die(
            f"M5 Markdown heading in '{md_path}' has disallowed/contradictory format: '### {h_line}'"
        )
    h_cid = hm.group(1)
    if h_cid in seen_headings:
        die(f"M5 Markdown report '{md_path}' contains duplicate heading for '{h_cid}'")
    seen_headings.add(h_cid)
if seen_headings != set(expected_cases.keys()):
    die(
        f"M5 Markdown report '{md_path}' headings mismatch expected cases: "
        f"got {sorted(seen_headings)} vs expected {sorted(expected_cases.keys())}"
    )
block_pat = re.compile(r"###\s+`?([a-z0-9-]+)`?([^\n]*)\n(?:(?!```json)[^\n]*\n)*?```json\s*\n(.*?)\n```", re.DOTALL)
md_obs_blocks = {}
for m in block_pat.finditer(verdicts_section):
    cid = m.group(1).strip()
    heading_rest = m.group(2).strip()
    if cid in md_obs_blocks:
        die(f"M5 Markdown report '{md_path}' contains duplicate observation JSON block for '{cid}'")
    if re.search(r"\bFAIL\b", heading_rest, re.IGNORECASE) or not re.search(r"\bPASS\b", heading_rest):
        die(
            f"M5 Markdown heading for '{cid}' contradicts passing JSON verdict: "
            f"'### {cid} {heading_rest}'"
        )
    try:
        parsed_obs = json.loads(m.group(3), object_pairs_hook=_strict_no_dup_pairs_hook)
    except SystemExit:
        raise
    except Exception as exc:
        die(f"M5 Markdown JSON block for '{cid}' failed to parse: {exc}")
    md_obs_blocks[cid] = parsed_obs
for cid in expected_cases:
    if cid not in md_obs_blocks:
        die(f"M5 Markdown report '{md_path}' missing fenced JSON observation block for '{cid}'")
    if not _strict_json_eq(md_obs_blocks[cid], by_id[cid]["observations"]):
        die(f"M5 Markdown JSON observation block for '{cid}' diverges (or type-mismatches) live-results.json")

def compute_rust_sources_sha256() -> str:
    h = hashlib.sha256()
    files = []
    for top in ("Cargo.toml", "Cargo.lock"):
        p = Path(top)
        if p.is_file():
            files.append(p)
    crates_dir = Path("crates")
    if crates_dir.is_dir():
        for p in sorted(crates_dir.rglob("*")):
            if p.is_file() and (p.suffix == ".rs" or p.name == "Cargo.toml"):
                files.append(p)
    if not files:
        die("no Rust workspace sources found for rust_sources_sha256 provenance")
    for p in sorted(set(files)):
        rel = p.as_posix()
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(p.read_bytes())
        h.update(b"\x00")
    return h.hexdigest()

if enforce_bin_sha == "1":
    actual_rust_sha = compute_rust_sources_sha256()
    if ref_prov["rust_sources_sha256"] != actual_rust_sha:
        die(
            f"M5 provenance mismatch on 'rust_sources_sha256': "
            f"evidence={ref_prov['rust_sources_sha256']} != disk={actual_rust_sha}"
        )
    file_bindings = {
        "callyard_bin_sha256": Path("target/release/callyard"),
        "probe_script_sha256": Path("probes/m5/live-6-harness-matrix.py"),
        "m5_common_sha256": Path("probes/m5/_common.py"),
        "pi_extension_index_sha256": Path("adapters/pi-extension/src/index.ts"),
        "pi_extension_core_sha256": Path("adapters/pi-extension/src/core.ts"),
        "omp_extension_index_sha256": Path("adapters/omp-extension/src/index.ts"),
        "omp_extension_core_sha256": Path("adapters/omp-extension/src/core.ts"),
        "opencode_plugin_index_sha256": Path("adapters/opencode-plugin/src/index.ts"),
        "opencode_plugin_core_sha256": Path("adapters/opencode-plugin/src/core.ts"),
        "agy_plugin_json_sha256": Path("adapters/agy-plugin/plugin.json"),
        "agy_hooks_json_sha256": Path("adapters/agy-plugin/hooks.json"),
        "agy_skill_md_sha256": Path("adapters/agy-plugin/skills/callyard/SKILL.md"),
        "agy_sidecar_json_sha256": Path("adapters/agy-plugin/sidecars/callyard-bridge/sidecar.json"),
    }
    for key, fpath in file_bindings.items():
        if fpath.is_symlink() or not fpath.is_file():
            die(f"missing or symlinked M5 provenance file for '{key}': {fpath}")
        actual = hashlib.sha256(fpath.read_bytes()).hexdigest()
        if ref_prov[key] != actual:
            die(f"M5 provenance mismatch on '{key}': evidence={ref_prov[key]} != disk={actual} ({fpath})")
    print(
        f"    M5 live 14-way provenance verified: callyard={ref_prov['callyard_bin_sha256'][:12]}.. "
        f"rust={ref_prov['rust_sources_sha256'][:12]}.. probe={ref_prov['probe_script_sha256'][:12]}.."
    )
else:
    print(f"    M5 historical live 14-way provenance verified (target={target_ms}; disk match enforced on m5 only)")
PY
}

verify_bun_test_output_zero_skip() {
  local ext="$1"
  local min_pass="$2"
  local test_out="$3"
  python3 - "$ext" "$min_pass" "$test_out" <<'PY'
import re, sys
ext, min_pass_s, out = sys.argv[1], sys.argv[2], sys.argv[3]
min_pass = int(min_pass_s)
def die(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)
m_pass = re.search(r"^\s*(\d+)\s+pass\b", out, re.MULTILINE)
m_fail = re.search(r"^\s*(\d+)\s+fail\b", out, re.MULTILINE)
m_skip = re.search(r"^\s*(\d+)\s+skip\b", out, re.MULTILINE)
m_todo = re.search(r"^\s*(\d+)\s+todo\b", out, re.MULTILINE)
if not m_pass or not m_fail:
    die(f"could not parse bun test summary for {ext}:\n{out}")
n_pass = int(m_pass.group(1))
n_fail = int(m_fail.group(1))
n_skip = int(m_skip.group(1)) if m_skip else 0
n_todo = int(m_todo.group(1)) if m_todo else 0
if n_fail != 0:
    die(f"{ext} bun test reported {n_fail} failing tests")
if n_skip != 0 or n_todo != 0:
    die(f"{ext} bun test reported skipped/todo tests (skip={n_skip}, todo={n_todo}); zero ignored tests allowed")
if n_pass < min_pass:
    die(f"{ext} bun test ran only {n_pass} passing tests (expected >= {min_pass})")
print(f"    {ext}: bun test verified ({n_pass} pass, 0 fail, 0 skip)")
PY
}

check_m5() {
  echo "==> [M5] agy plugin, pi/omp/opencode TS adapters (tsc + zero-skip bun test), .db-safe cleanup & 6-harness matrix"
  require_nonempty_file "docs/milestones/M5-agy-pi-omp-opencode.md"
  require_nonempty_file "adapters/agy-plugin/plugin.json"
  require_nonempty_file "adapters/agy-plugin/hooks.json"
  require_nonempty_file "adapters/agy-plugin/skills/callyard/SKILL.md"
  require_nonempty_file "adapters/agy-plugin/sidecars/callyard-bridge/sidecar.json"
  require_executable_probes "probes/m5" live-6-harness-matrix.py

  python3 -B probes/m5/test_common.py || fail "probes/m5/test_common.py (.db-safe agy cleanup unit tests) failed"
  if command -v agy >/dev/null 2>&1; then
    agy plugin validate --strict adapters/agy-plugin || fail "agy plugin validate --strict adapters/agy-plugin failed"
  else
    fail "agy binary not found in PATH for strict plugin validation"
  fi

  local ext min_pass bun_out
  for spec in "adapters/pi-extension:16" "adapters/omp-extension:17" "adapters/opencode-plugin:14"; do
    ext="${spec%%:*}"
    min_pass="${spec##*:}"
    require_nonempty_file "$ext/package.json"
    require_nonempty_file "$ext/tsconfig.json"
    if grep -En '\b(test|it|describe)\.(skip|todo)\s*\(' "$ext"/test/*.test.ts >/dev/null 2>&1; then
      fail "$ext contains skipped/todo Bun tests; zero ignored tests allowed"
    fi
    (cd "$ext" && bunx tsc --noEmit) || fail "$ext tsc --noEmit failed"
    bun_out="$(cd "$ext" && bun test 2>&1)" || fail "$ext bun test failed:\n$bun_out"
    verify_bun_test_output_zero_skip "$ext" "$min_pass" "$bun_out"
  done
  for mod in agy pi omp opencode; do
    require_rust_module "crates/callyard-harnesses/src/${mod}" "${mod} harness adapter"
    require_executed_tests callyard-harnesses "$mod" 2 "callyard-harnesses::${mod}"
  done
  require_executed_tests callyard-daemon "m5_" 12 "callyard-daemon::m5_"
  require_executed_tests callyard-cli "agy_" 3 "callyard-cli::agy_"
  require_executed_tests callyard-cli "cli_and_plugin_agent_argv_parsers_" 1 "callyard-cli::cli_and_plugin_agent_argv_parsers_"

  local enforce_bin_sha="0"
  if [[ "${MILESTONE:-m5}" == "m5" ]]; then
    enforce_bin_sha="1"
    # Always verify fresh locked release binary from current Rust sources (`Astra H10`).
    cargo build -q --release --locked -p callyard-cli || fail "release --locked build of callyard-cli failed"
  fi
  validate_m5_live_results_json "docs/evidence/M5/live-results.json" "docs/evidence/M5" "$enforce_bin_sha" "${MILESTONE:-m5}"
  check_evidence_redacted
}

validate_m55_live_results_json() {
  local json_path="$1"
  local ev_dir="$2"
  local enforce_bin_sha="${3:-0}"
  local target_ms="${4:-m5.5}"

  python3 - "$json_path" "$ev_dir" "$enforce_bin_sha" "$target_ms" <<'PY' || fail "M5.5 live evidence validation failed"
import hashlib, json, math, os, re, sys
from pathlib import Path

json_path, ev_dir, enforce_bin_sha, target_ms = sys.argv[1:5]

def die(msg: str) -> None:
    print(f"FAIL: M5.5 {msg}", file=sys.stderr)
    sys.exit(1)

for env_key in ("CALLYARD_SKIP_BIN_SHA_MATCH", "CALLYARD_SKIP_M55_PROVENANCE"):
    if os.environ.get(env_key):
        die(f"forbidden provenance bypass env var set: {env_key}")

def _strict_no_dup_pairs_hook(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            die(f"duplicate JSON object key rejected: {k!r}")
        obj[k] = v
    return obj

jp = Path(json_path)
if jp.is_symlink() or not jp.is_file() or jp.stat().st_size == 0:
    die(f"missing, symlinked, or empty M5.5 live-results.json: {json_path}")

try:
    doc = json.loads(jp.read_text(encoding="utf-8"), object_pairs_hook=_strict_no_dup_pairs_hook)
except SystemExit:
    raise
except Exception as exc:
    die(f"failed to parse M5.5 live-results.json: {exc}")

if not isinstance(doc, dict):
    die(f"expected top-level JSON object in {json_path}")
if doc.get("milestone") != "M5.5":
    die(f"unexpected milestone={doc.get('milestone')!r} (expected 'M5.5')")
if doc.get("overall") != "pass":
    die(f"unexpected overall={doc.get('overall')!r} (expected 'pass')")

cases = doc.get("cases")
if not isinstance(cases, list) or len(cases) != 1:
    die(f"expected exact 1 M5.5 live case, got {len(cases) if isinstance(cases, list) else type(cases).__name__}")
rec = cases[0]
if not isinstance(rec, dict):
    die("M5.5 case entry must be a JSON object")
if rec.get("case_id") != "m55-live-devin-full-matrix":
    die(f"unexpected case_id={rec.get('case_id')!r}")
if rec.get("harness") != "devin":
    die(f"unexpected harness={rec.get('harness')!r}")
if rec.get("route") != "devin-daemon-acp":
    die(f"unexpected route={rec.get('route')!r}")
if rec.get("sandbox_mode") != "sandbox" or rec.get("permission_mode") not in ("autonomous", "normal", "default"):
    die(f"unexpected sandbox/permission mode: ({rec.get('sandbox_mode')!r}, {rec.get('permission_mode')!r})")
if rec.get("status") != "pass":
    die(f"unexpected case status={rec.get('status')!r} (expected 'pass')")
if rec.get("evidence_file") != "docs/evidence/M5.5/live-devin-qualification.md":
    die(f"unexpected evidence_file={rec.get('evidence_file')!r}")
devin_ver = str(rec.get("version") or "").strip()
if not re.match(r"^\d+\.\d+\.\d+", devin_ver):
    die(f"invalid devin version string: {devin_ver!r}")

obs = rec.get("observations")
prov = doc.get("provenance")
if not isinstance(obs, dict) or not isinstance(prov, dict):
    die("missing observations or provenance object")

hex64 = re.compile(r"^[0-9a-f]{64}$")
run_id_re = re.compile(r"^[A-Za-z0-9._-]+$")
utc_ts_re = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

run_id = doc.get("run_id")
ts_utc = doc.get("timestamp_utc")
if not isinstance(run_id, str) or not run_id_re.match(run_id):
    die(f"invalid run_id={run_id!r}")
if not isinstance(ts_utc, str) or not utc_ts_re.match(ts_utc):
    die(f"invalid timestamp_utc={ts_utc!r}")
if prov.get("run_id") != run_id or obs.get("run_id") != run_id:
    die("run_id disagrees across top-level, provenance, and observations")
if prov.get("timestamp_utc") != ts_utc or obs.get("timestamp_utc") != ts_utc:
    die("timestamp_utc disagrees across top-level, provenance, and observations")

prov_keys = (
    "callyard_bin_sha256",
    "devin_rs_sha256",
    "devin_plugin_json_sha256",
    "devin_plugin_hooks_sha256",
    "devin_plugin_skill_sha256",
    "probe_script_sha256",
)
for pk in prov_keys:
    pv = prov.get(pk)
    ov = obs.get(pk)
    if not isinstance(pv, str) or not hex64.match(pv) or pv == ("0" * 64):
        die(f"invalid provenance['{pk}']={pv!r}")
    if ov != pv:
        die(f"observations['{pk}'] disagrees with provenance['{pk}']")

required_bools = (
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
)
for k in required_bools:
    v = obs.get(k)
    if type(v) is not bool or v is not True:
        die(f"observation '{k}'={v!r} (expected strict bool True)")

dd_map = obs.get("daemon_down_fail_open_ms")
if not isinstance(dd_map, dict) or set(dd_map.keys()) != {"session-start", "pre-tool-use"}:
    die(f"daemon_down_fail_open_ms must have exact keys session-start/pre-tool-use, got {dd_map!r}")
for hk, hv in dd_map.items():
    if type(hv) not in (int, float) or not math.isfinite(float(hv)) or not (0.0 < float(hv) <= 150.0):
        die(f"daemon_down_fail_open_ms['{hk}']={hv!r} out of (0, 150] ms budget")

ev_real = Path(ev_dir).resolve()
md_path = ev_real / "live-devin-qualification.md"
if md_path.is_symlink() or not md_path.is_file() or md_path.stat().st_size < 400:
    die(f"missing, symlinked, or undersized M5.5 report: {md_path}")
md_txt = md_path.read_text(encoding="utf-8")
if re.search(r"\|\s*`False`\s*\|", md_txt) or re.search(r"Overall Status:\*\*\s*`FAIL`", md_txt):
    die(f"M5.5 report '{md_path}' contains failing status/cell")
for req_line in (
    f"- **Run ID:** `{run_id}`",
    f"- **Timestamp (UTC):** `{ts_utc}`",
    f"- **Devin Version:** `{devin_ver}`",
    "- **Overall Status:** `PASS`",
    "- **Operator Devin Profile Unchanged:** `True`",
    f"- **Binary SHA-256 (`target/release/callyard`):** `{prov['callyard_bin_sha256']}`",
    f"- **Adapter SHA-256 (`crates/callyard-harnesses/src/devin.rs`):** `{prov['devin_rs_sha256']}`",
    f"- **Plugin Hooks SHA-256 (`adapters/devin-plugin/hooks.json`):** `{prov['devin_plugin_hooks_sha256']}`",
    f"- **Probe Script SHA-256 (`probes/m5.5/live-devin-qualification.py`):** `{prov['probe_script_sha256']}`",
):
    if req_line not in md_txt:
        die(f"M5.5 report '{md_path}' missing required canonical line: {req_line!r}")
for k in required_bools:
    row = f"| `{k}` | `True` |"
    if row not in md_txt:
        die(f"M5.5 report '{md_path}' missing verified observation row: {row!r}")

if enforce_bin_sha == "1":
    file_bindings = {
        "callyard_bin_sha256": Path("target/release/callyard"),
        "devin_rs_sha256": Path("crates/callyard-harnesses/src/devin.rs"),
        "devin_plugin_json_sha256": Path("adapters/devin-plugin/.devin-plugin/plugin.json"),
        "devin_plugin_hooks_sha256": Path("adapters/devin-plugin/hooks.json"),
        "devin_plugin_skill_sha256": Path("adapters/devin-plugin/skills/callyard/SKILL.md"),
        "probe_script_sha256": Path("probes/m5.5/live-devin-qualification.py"),
    }
    for key, fpath in file_bindings.items():
        if fpath.is_symlink() or not fpath.is_file():
            die(f"missing or symlinked M5.5 provenance file for '{key}': {fpath}")
        actual = hashlib.sha256(fpath.read_bytes()).hexdigest()
        if prov[key] != actual:
            die(f"M5.5 provenance mismatch on '{key}': evidence={prov[key]} != disk={actual} ({fpath})")
    print(
        f"    M5.5 live 6-way provenance verified: callyard={prov['callyard_bin_sha256'][:12]}.. "
        f"devin_rs={prov['devin_rs_sha256'][:12]}.. probe={prov['probe_script_sha256'][:12]}.."
    )
else:
    print(f"    M5.5 historical live 6-way provenance verified (target={target_ms}; disk match enforced on m5.5 only)")
PY
}

check_m55() {
  echo "==> [M5.5] Devin CLI (devin) qualification, ADR-0013, production adapter & live matrix"
  require_accepted_adr 0013
  require_nonempty_file "docs/milestones/M5.5-devin-cli.md"
  require_nonempty_file "adapters/devin-plugin/.devin-plugin/plugin.json"
  require_nonempty_file "adapters/devin-plugin/hooks.json"
  require_nonempty_file "adapters/devin-plugin/skills/callyard/SKILL.md"
  require_executable_probes "probes/m5.5" live-devin-qualification.py
  require_rust_module "crates/callyard-harnesses/src/devin" "devin harness adapter"
  require_executed_tests callyard-harnesses "devin" 2 "callyard-harnesses::devin"
  require_executed_tests callyard-daemon "m55_" 1 "callyard-daemon::m55_"

  local enforce_bin_sha="0"
  if [[ "${MILESTONE:-m5.5}" == "m5.5" ]]; then
    enforce_bin_sha="1"
    cargo build -q --release --locked -p callyard-cli || fail "release --locked build of callyard-cli failed"
  fi
  validate_m55_live_results_json "docs/evidence/M5.5/live-results.json" "docs/evidence/M5.5" "$enforce_bin_sha" "${MILESTONE:-m5.5}"
  check_evidence_redacted
}

validate_m6_live_results_json() {
  local json_path="$1"
  local ev_dir="$2"
  local enforce_bin_sha="${3:-0}"
  local target_ms="${4:-m6}"
  validate_live_results_json "$json_path" "$ev_dir" 2
  python3 - "$json_path" "$ev_dir" "$enforce_bin_sha" "$target_ms" <<'PY' || fail "M6 live lifecycle verdict check failed for $json_path"
import hashlib, json, os, re, sys
from pathlib import Path

json_path, ev_dir, enforce_bin_sha, target_ms = sys.argv[1:5]

def die(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

for forbidden_env in (
    "CALLYARD_SKIP_BIN_SHA_MATCH",
    "CALLYARD_SKIP_M6_PROVENANCE",
    "CALLYARD_ALLOW_UNVERIFIED_M6",
):
    if os.environ.get(forbidden_env):
        die(f"bypass env var '{forbidden_env}' is forbidden in M6 verification")

ev_real = os.path.realpath(ev_dir)
with open(json_path, "r", encoding="utf-8") as fh:
    cases = json.load(fh)

if not isinstance(cases, list) or len(cases) < 2:
    die(f"M6 {json_path} must be a JSON list with >= 2 structured cases")

by_id = {c.get("case_id"): c for c in cases if isinstance(c, dict)}
expected_cases = {
    "m6-live-install-doctor-selfcheck-uninstall": [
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
    ],
    "m6-live-upgrades-n-minus-1-retention-purge-otel": [
        "interrupted_migration_zero_loss",
        "n_minus_1_binary_compat_verified",
        "otel_default_off_and_oob_gated",
        "otel_synthetic_secrets_stripped",
        "daemon_zero_tcp_listening_ports",
        "retention_and_purge_preserve_tombstones",
        "operator_configs_unchanged",
    ],
}

hex64 = re.compile(r"^[0-9a-f]{64}$")
prov_keys = (
    "callyard_bin_sha256",
    "full_install_rs_sha256",
    "doctor_rs_sha256",
    "selfcheck_rs_sha256",
    "telemetry_rs_sha256",
    "probe_script_sha256",
)

ref_prov = None
ref_run_id = None
md_path = None
for cid, req_bools in expected_cases.items():
    rec = by_id.get(cid)
    if rec is None:
        die(f"M6 {json_path} missing required live case '{cid}'")
    if rec.get("status") != "pass":
        die(f"M6 case '{cid}' status is {rec.get('status')!r} (expected 'pass')")
    run_id = rec.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip():
        die(f"M6 case '{cid}' missing non-empty run_id")
    if ref_run_id is None:
        ref_run_id = run_id
    elif run_id != ref_run_id:
        die(f"M6 case '{cid}' run_id '{run_id}' != '{ref_run_id}'")
    prov = rec.get("provenance")
    if not isinstance(prov, dict):
        die(f"M6 case '{cid}' missing provenance dict")
    for pk in prov_keys:
        v = prov.get(pk)
        if not isinstance(v, str) or not hex64.match(v):
            die(f"M6 case '{cid}' provenance.{pk} must be 64-hex SHA-256")
    if ref_prov is None:
        ref_prov = prov
    elif prov != ref_prov:
        die(f"M6 case '{cid}' provenance disagrees with prior case")

    obs = rec.get("observations")
    if not isinstance(obs, dict):
        die(f"M6 case '{cid}' missing observations dict")
    for bk in req_bools:
        if obs.get(bk) is not True:
            die(f"M6 case '{cid}' requires observations.{bk} == True (got {obs.get(bk)!r})")

    ev_file = rec.get("evidence_file")
    if ev_file != "docs/evidence/M6/live-m6-lifecycle.md":
        die(f"M6 case '{cid}' evidence_file must be 'docs/evidence/M6/live-m6-lifecycle.md', got {ev_file!r}")
    md_path = Path(ev_file)

if md_path is None or md_path.is_symlink() or not md_path.is_file():
    die("M6 canonical markdown report missing or symlinked")
if os.path.commonpath([ev_real, os.path.realpath(md_path)]) != ev_real:
    die("M6 markdown report escapes docs/evidence/M6")

md_txt = md_path.read_text(encoding="utf-8")
for req_line in (
    f"- **Run ID:** `{ref_run_id}`",
    "- **Overall Result:** `PASS`",
    f"- **Binary SHA-256 (`target/release/callyard`):** `{ref_prov['callyard_bin_sha256']}`",
    f"- **Installer SHA-256 (`crates/callyard-cli/src/full_install.rs`):** `{ref_prov['full_install_rs_sha256']}`",
    f"- **Doctor SHA-256 (`crates/callyard-cli/src/doctor.rs`):** `{ref_prov['doctor_rs_sha256']}`",
    f"- **Self-Check SHA-256 (`crates/callyard-daemon/src/selfcheck.rs`):** `{ref_prov['selfcheck_rs_sha256']}`",
    f"- **Telemetry SHA-256 (`crates/callyard-telemetry/src/lib.rs`):** `{ref_prov['telemetry_rs_sha256']}`",
    f"- **Probe Script SHA-256 (`probes/m6/live-packaging-doctor-otel.py`):** `{ref_prov['probe_script_sha256']}`",
):
    if req_line not in md_txt:
        die(f"M6 report '{md_path}' missing required canonical line: {req_line!r}")

for req_bools in expected_cases.values():
    for bk in req_bools:
        row = f"| `{bk}` | `True` |"
        if row not in md_txt:
            die(f"M6 report '{md_path}' missing verified observation row: {row!r}")

if enforce_bin_sha == "1":
    file_bindings = {
        "callyard_bin_sha256": Path("target/release/callyard"),
        "full_install_rs_sha256": Path("crates/callyard-cli/src/full_install.rs"),
        "doctor_rs_sha256": Path("crates/callyard-cli/src/doctor.rs"),
        "selfcheck_rs_sha256": Path("crates/callyard-daemon/src/selfcheck.rs"),
        "telemetry_rs_sha256": Path("crates/callyard-telemetry/src/lib.rs"),
        "probe_script_sha256": Path("probes/m6/live-packaging-doctor-otel.py"),
    }
    for key, fpath in file_bindings.items():
        if fpath.is_symlink() or not fpath.is_file():
            die(f"missing or symlinked M6 provenance file for '{key}': {fpath}")
        actual = hashlib.sha256(fpath.read_bytes()).hexdigest()
        if ref_prov[key] != actual:
            die(f"M6 provenance mismatch on '{key}': evidence={ref_prov[key]} != disk={actual} ({fpath})")
    print(
        f"    M6 live 6-way provenance verified: callyard={ref_prov['callyard_bin_sha256'][:12]}.. "
        f"install={ref_prov['full_install_rs_sha256'][:12]}.. probe={ref_prov['probe_script_sha256'][:12]}.."
    )
else:
    print(f"    M6 historical live 6-way provenance verified (target={target_ms}; disk match enforced on m6 only)")
PY
}

check_m6() {
  echo "==> [M6] Full installer, self-check, doctor, interrupted migration, retention & OTel"
  require_nonempty_file "docs/milestones/M6-packaging-doctor-otel.md"
  require_executable_probes "probes/m6" live-packaging-doctor-otel.py
  require_rust_module "crates/callyard-telemetry/src/lib" "callyard-telemetry crate"
  require_rust_module "crates/callyard-cli/src/full_install" "manifest installer/uninstaller"
  require_rust_module "crates/callyard-cli/src/doctor" "doctor command"
  require_rust_module "crates/callyard-daemon/src/selfcheck" "automatic self-check engine"
  require_executed_tests callyard-telemetry "m6_telemetry_redact_" 1 "callyard-telemetry::m6_telemetry_redact_"
  require_executed_tests callyard-cli "m6_install_" 1 "callyard-cli::m6_install_"
  require_executed_tests callyard-cli "m6_uninstall_" 1 "callyard-cli::m6_uninstall_"
  require_executed_tests callyard-cli "m6_doctor_" 1 "callyard-cli::m6_doctor_"
  require_executed_tests callyard-daemon "m6_migration_" 1 "callyard-daemon::m6_migration_"
  require_executed_tests callyard-daemon "m6_retention_" 1 "callyard-daemon::m6_retention_"

  local enforce_bin_sha="0"
  if [[ "${MILESTONE:-m6}" == "m6" ]]; then
    enforce_bin_sha="1"
    cargo build -q --release --locked -p callyard-cli || fail "release --locked build of callyard-cli failed"
  fi
  validate_m6_live_results_json "docs/evidence/M6/live-results.json" "docs/evidence/M6" "$enforce_bin_sha" "${MILESTONE:-m6}"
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
  m4.5a)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m45a
    ;;
  m4.5b)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m45a; check_m45b
    ;;
  m5)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m45a; check_m45b; check_m5
    ;;
  m5.5)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m45a; check_m45b; check_m5; check_m55
    ;;
  m6)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m45a; check_m45b; check_m5; check_m55; check_m6
    ;;
  m7a)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m45a; check_m45b; check_m5; check_m55; check_m6; check_m7a
    ;;
  m7b)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m45a; check_m45b; check_m5; check_m55; check_m6; check_m7a; check_m7b
    ;;
  m7c)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m45a; check_m45b; check_m5; check_m55; check_m6; check_m7a; check_m7b; check_m7c
    ;;
  m7d)
    check_m0; check_m1a; check_m1b; check_m2a; check_m2b; check_m3; check_m4; check_m45a; check_m45b; check_m5; check_m55; check_m6; check_m7a; check_m7b; check_m7c; check_m7d
    ;;
  *)
    fail "unknown milestone '$MILESTONE'"
    ;;
esac

echo "==> ${MILESTONE} gate checks passed."
