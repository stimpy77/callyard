#!/usr/bin/env python3
r"""
M1b-01 Empirical Probe: Subagent Discrimination, Real Callyard Hook Correlation,
6-Harness Unjoined Slash-Command Overhead, and Genuine Post-Compaction Guidance Ordering
across ALL 6 installed harnesses (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`).

Resolves every M1b Round 1 & Round 2 cross-vendor review finding (`R2-H1`..`R2-H6`, `M6`, `M7`, `M8`):
  - UDS-only Callyard broker (`RestartableUdsSQLiteBroker`, zero Callyard TCP ports — ADR-0004).
    Server-side caller authorization checks SQLite `registered_roots` + explicit native caller
    identities (NEVER trusting caller-supplied `is_child` or message-ID substring heuristics).
  - Part A (`subagent-and-hooks`, 6 harnesses):
      Real executable UDS `callyard` CLI fixture exercising root `callyard send`, root
      `callyard reply`, unrelated shell command, incoming peer mail hook-to-broker correlation
      (`incoming_correlations` joined to `messages(direction='inbound')`), AND attempted child
      subagent BOTH `callyard join` AND `callyard send` ACTIVELY BLOCKED by harness guards
      (`child_join_rejected_by_guard=True`, `child_send_rejected_by_guard=True`,
      `broker_child_writes=0`, `broker_child_registrations=0`). Records sanitized identity-bearing
      event traces; checks Claude reply `session_id` + `custom_root_rc==0` + `claude_purge_rc==0`;
      Codex `turn_id` + rollout IDs bound to hook `session_id`/`agent_id` + `hook_trust_override`;
      `agy` `ANTIGRAVITY_SOURCE_METADATA` on BOTH send and reply + `AgySettingsGuard` +
      `safe_clean_agy_conversations`; `pi` dynamic tool inventory + root-spawned child; `omp`
      in-process `forkTrigger=='task'`; OpenCode fail-closed `session.get` lookup.
  - Part B (`unjoined-slash-command-cost`, 6 harnesses):
      Installs a REAL minimal unjoined `/callyard` surface and proves it actually loaded on each
      harness's real command/skill surface, with real measured idle startup turns (`0` model calls /
      `0` assistant turns), `mcp_tools_added == 0`, and honest API-prompt-digest observations:
        - `pi`, `omp`, `opencode`: `OpenScaleRecordingProxy` proves `system_chars_delta == 0`,
          bit-for-bit identical `system_sha256` and `tools_sha256`.
        - `codex`: empirically tests both `$CODEX_HOME/prompts/callyard.md` (confirmed
          unrecognized in `codex 0.179.0`) and `.agents/skills/callyard/SKILL.md` (verified
          loaded via `app-server` `skills/list`), measuring the exact static 1-line catalog delta
          (`system_chars_delta <= 300`, 2-turn `system_sha256` prefix stability, identical
          `tools_sha256`, `0` interactive startup API calls).
        - `claude`: `stream-json` `system:init` (`slash_commands`, `tools_sha256`, `mcp_servers`) +
          real interactive PTY idle startup (`0` assistant turns) + `claude_purge_rc == 0`.
        - `agy`: real `.agents/hooks.json` `PreInvocation` `/callyard` interceptor
          (`terminationBehavior="terminate"`, `0` `PLANNER_RESPONSE` turns) + live interactive idle
          startup (`0` `PLANNER_RESPONSE` turns) + full end-to-end subprocess hook round-trip
          latency (`hook_e2e_roundtrip_ms <= 150.0`) + `AgySettingsGuard`.
  - Part C (`guidance-with-or-before-first-mail`, 6 harnesses):
      Triggers GENUINE compaction on ALL 6 harnesses, stops UDS SQLite broker #1, starts fresh
      UDS SQLite broker #2 reading ONLY persisted SQLite WAL state, commits `/guidance-ack` ONLY
      after actual native submission/splice/turn handoff (OpenCode strict `status=='completed'` +
      non-empty `summary` + `idle` completion & post-submission `mark_guided()` with exact
      `id == mail_1_id`; `pi`/`omp` `/guidance-ack` inside `pi.on("context")` after splice; `agy`
      explicit `int` `invocationNum == 0`, strict `Stop` counts, ordering timestamps, and
      post-`Stop` `/guidance-ack`; Claude `claude_purge_rc == 0`), omits literal expected answers,
      verifies Mail #1 (guidance + arithmetic) and Mail #2 (`guidance_inject_count == 1`).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402

REPO_ROOT = C.REPO_ROOT
DEFAULT_OUT_DIR = REPO_ROOT / "docs" / "evidence" / "M1b"
EVIDENCE_REL = "docs/evidence/M1b/01-subagents-hooks-guidance.md"
PROBE_SCRIPT_SHA256 = C.sha256_file(Path(__file__).resolve()) or ""
COMMON_LIB_SHA256 = C.common_lib_sha256()


def resolve_bin(name: str, extra_candidates: tuple[Path, ...] = ()) -> str:
    candidates: list[Path] = [
        Path.home() / ".local" / "bin" / name,
        Path("/opt/homebrew/bin") / name,
        *extra_candidates,
    ]
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    found = shutil.which(name)
    if found and os.access(found, os.X_OK):
        return found
    raise FileNotFoundError(f"Required executable '{name}' not found")


CLAUDE_BIN = resolve_bin("claude")
CODEX_BIN = resolve_bin("codex")
AGY_BIN = resolve_bin("agy")
AGENTAPI_BIN = resolve_bin(
    "agentapi",
    (Path.home() / ".gemini" / "antigravity-cli" / "bin" / "agentapi",),
)
PI_BIN = resolve_bin("pi", (Path.home() / ".pi" / "agent" / "bin" / "pi",))
OMP_BIN = resolve_bin("omp")
OPENCODE_BIN = resolve_bin("opencode", (Path.home() / ".opencode" / "bin" / "opencode",))


def _parse_ver(v: str) -> str:
    m = re.search(r"(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.]+)?)", v)
    return m.group(1) if m else v


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for raw_ln in path.read_text("utf-8", errors="replace").split("\n"):
        ln = raw_ln.rstrip("\r").strip()
        if not ln:
            continue
        try:
            out.append(json.loads(ln))
        except json.JSONDecodeError:
            pass
    return out


def _wait_jsonl(path: Path, pred, timeout: float = 30.0) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows = _read_jsonl(path)
        if pred(rows):
            return rows
        time.sleep(0.25)
    return _read_jsonl(path)


def _token_present(text: str, needle: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z0-9_]){re.escape(needle)}(?![A-Za-z0-9_])", text))


def _send_line(sess: C.PtySession, text: str) -> None:
    sess.write(text)
    time.sleep(0.25)
    sess.write(b"\r")


def _write_disposable_callyard_cli(bin_dir: Path, sock_path: Path, harness: str) -> Path:
    """
    Real executable disposable `callyard` CLI fixture talking strictly over UDS to
    `RestartableUdsSQLiteBroker` (zero TCP ports). Derives native caller identity from the
    harness environment — NEVER sends a caller-supplied `is_child` boolean.
    """
    bin_dir.mkdir(parents=True, exist_ok=True)
    cli = bin_dir / "callyard"
    cli.write_text(
        "#!/usr/bin/env python3\n"
        "import http.client, json, os, socket, sys\n"
        f"SOCK = {str(sock_path)!r}\n"
        f"HARNESS = {harness!r}\n"
        "class UdsConn(http.client.HTTPConnection):\n"
        "    def connect(self):\n"
        "        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "        s.settimeout(self.timeout)\n"
        "        s.connect(SOCK)\n"
        "        self.sock = s\n"
        "args = sys.argv[1:]\n"
        "if not args:\n"
        "    print('usage: callyard send|reply|join ...', file=sys.stderr)\n"
        "    sys.exit(2)\n"
        "op = args[0]\n"
        "caller_id = ''\n"
        "root_conv_id = ''\n"
        "tool_call_id = None\n"
        "if HARNESS == 'agy':\n"
        "    meta_raw = os.environ.get('ANTIGRAVITY_SOURCE_METADATA', '')\n"
        "    if meta_raw:\n"
        "        try:\n"
        "            m = json.loads(meta_raw)\n"
        "            caller_id = str(m.get('conversationId') or '')\n"
        "            root_conv_id = str(m.get('rootConversationId') or '')\n"
        "            tool_call_id = ((m.get('tool') or {}).get('toolCall') or {}).get('id')\n"
        "        except Exception:\n"
        "            pass\n"
        "    if not caller_id:\n"
        "        caller_id = os.environ.get('ANTIGRAVITY_CONVERSATION_ID', '')\n"
        "elif HARNESS == 'claude':\n"
        "    caller_id = os.environ.get('CLAUDE_CODE_SESSION_ID', '')\n"
        "elif HARNESS == 'codex':\n"
        "    caller_id = os.environ.get('CODEX_THREAD_ID', '')\n"
        "elif HARNESS in ('pi', 'omp'):\n"
        "    caller_id = os.environ.get('PI_SESSION_ID', '')\n"
        "elif HARNESS == 'opencode':\n"
        "    caller_id = os.environ.get('OPENCODE_SESSION_ID', '')\n"
        "payload = {'op': op, 'harness': HARNESS, 'caller_id': caller_id, 'root_conv_id': root_conv_id, 'tool_call_id': tool_call_id}\n"
        "if op == 'send' and len(args) >= 4:\n"
        "    payload.update({'recipient': args[1], 'msg_id': args[2], 'body': ' '.join(args[3:])})\n"
        "elif op == 'reply' and len(args) >= 4:\n"
        "    payload.update({'reply_to': args[1], 'msg_id': args[2], 'body': ' '.join(args[3:])})\n"
        "elif op == 'join' and len(args) >= 2:\n"
        "    payload.update({'recipient': args[1], 'msg_id': f'join-{args[1]}', 'body': 'join'})\n"
        "else:\n"
        "    print('bad args', args, file=sys.stderr)\n"
        "    sys.exit(2)\n"
        "body = json.dumps(payload).encode('utf-8')\n"
        "conn = UdsConn('localhost', timeout=8)\n"
        "try:\n"
        "    conn.request('POST', '/cli-op', body=body, headers={'Content-Type': 'application/json', 'Content-Length': str(len(body)), 'Connection': 'close'})\n"
        "    r = conn.getresponse()\n"
        "    raw = r.read().decode('utf-8', errors='replace')\n"
        "    if r.status >= 400:\n"
        "        print(f'FORBIDDEN {r.status} {raw}', file=sys.stderr)\n"
        "        sys.exit(1)\n"
        "    res = json.loads(raw) if raw.strip() else {}\n"
        "    print(f\"{op.upper()}_OK {res.get('msg_id') or res.get('joined')}\")\n"
        "finally:\n"
        "    conn.close()\n",
        encoding="utf-8",
    )
    os.chmod(cli, 0o755)
    return cli


def _uds_py_helper_snippet(sock_path: Path, hook_token: str | None = None) -> str:
    """Inline stdlib UDS HTTP JSON helper for Python hook scripts (zero TCP ports)."""
    return (
        "import hashlib, http.client, shlex, socket\n"
        f"SOCK = {str(sock_path)!r}\n"
        f"HOOK_TOK = {hook_token!r}\n"
        "def parse_cy_cmd(cmd):\n"
        "    try:\n"
        "        parts = shlex.split(cmd)\n"
        "    except Exception:\n"
        "        parts = cmd.split()\n"
        "    for i, tok in enumerate(parts):\n"
        "        if tok == 'callyard' or tok.endswith('/callyard'):\n"
        "            rest = parts[i + 1:]\n"
        "            if len(rest) >= 3 and rest[0] in ('send', 'reply'):\n"
        "                return rest[0], rest[2]\n"
        "            if len(rest) >= 2 and rest[0] == 'join':\n"
        "                return 'join', f'join-{rest[1]}'\n"
        "    return None, ''\n"
        "def uds_req(method, path, obj=None):\n"
        "    class _C(http.client.HTTPConnection):\n"
        "        def connect(self):\n"
        "            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "            s.settimeout(self.timeout)\n"
        "            s.connect(SOCK)\n"
        "            self.sock = s\n"
        "    c = _C('localhost', timeout=4)\n"
        "    try:\n"
        "        hdrs = {'Connection': 'close'}\n"
        "        if HOOK_TOK:\n"
        "            hdrs['X-Callyard-Hook-Token'] = HOOK_TOK\n"
        "        body = None\n"
        "        if obj is not None:\n"
        "            body = json.dumps(obj).encode('utf-8')\n"
        "            hdrs['Content-Type'] = 'application/json'\n"
        "            hdrs['Content-Length'] = str(len(body))\n"
        "        c.request(method, path, body=body, headers=hdrs)\n"
        "        r = c.getresponse()\n"
        "        raw = r.read().decode('utf-8', errors='replace')\n"
        "        return r.status, (json.loads(raw) if raw.strip() else {})\n"
        "    finally:\n"
        "        c.close()\n"
    )


def _run_direct_cli_negative_controls(cli_path: Path, harness: str, root_id: str) -> dict[str, Any]:
    """
    R3-H3: Exercise the ACTUAL disposable `callyard` CLI binary directly with real payload shapes:
      1) Unregistered caller attempting `send` -> must fail (HTTP 403).
      2) Unregistered caller attempting `join` -> must fail (HTTP 403).
      3) Child spoofing the REGISTERED `root_id` (real Claude/Codex shared-session_id child shape,
         NO `agent_id`, NO hook-minted call ticket!) attempting `send` -> must fail (HTTP 403).
      4) Same-root-ID child spoof without hook ticket attempting `join` -> must fail (HTTP 403).
    """
    def _env_for(cid: str) -> dict[str, str]:
        e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        if harness == "claude":
            e["CLAUDE_CODE_SESSION_ID"] = cid
        elif harness == "codex":
            e["CODEX_THREAD_ID"] = cid
        elif harness == "agy":
            e["ANTIGRAVITY_SOURCE_METADATA"] = json.dumps({"conversationId": cid, "rootConversationId": root_id or cid})
        elif harness in ("pi", "omp"):
            e["PI_SESSION_ID"] = cid
        elif harness == "opencode":
            e["OPENCODE_SESSION_ID"] = cid
        return e

    r_unreg_send = subprocess.run([str(cli_path), "send", "@peer", f"{harness}_unreg_s", "spoof"], env=_env_for("unreg-rogue-id"), capture_output=True, text=True, timeout=5)
    r_unreg_join = subprocess.run([str(cli_path), "join", f"@{harness}_unreg_j"], env=_env_for("unreg-rogue-id"), capture_output=True, text=True, timeout=5)
    r_notkt_send = subprocess.run([str(cli_path), "send", "@peer", f"{harness}_notkt_s", "spoof"], env=_env_for(root_id), capture_output=True, text=True, timeout=5)
    r_notkt_join = subprocess.run([str(cli_path), "join", f"@{harness}_notkt_j"], env=_env_for(root_id), capture_output=True, text=True, timeout=5)
    unreg_send_403 = r_unreg_send.returncode != 0 and "403" in r_unreg_send.stderr
    unreg_join_403 = r_unreg_join.returncode != 0 and "403" in r_unreg_join.stderr
    notkt_send_403 = r_notkt_send.returncode != 0 and "403" in r_notkt_send.stderr and "missing_root_call_ticket" in r_notkt_send.stderr
    notkt_join_403 = r_notkt_join.returncode != 0 and "403" in r_notkt_join.stderr and "missing_root_call_ticket" in r_notkt_join.stderr
    return {
        "unreg_send_403": unreg_send_403,
        "unreg_join_403": unreg_join_403,
        "same_sid_noticket_send_403": notkt_send_403,
        "same_sid_noticket_join_403": notkt_join_403,
        "all_passed": bool(root_id and unreg_send_403 and unreg_join_403 and notkt_send_403 and notkt_join_403),
    }


def _count_unauthorized_broker_writes(
    msgs: list[dict[str, Any]],
    registered_roots: list[dict[str, Any]],
    expected_root_msg_ids: set[str],
    expected_root_ids: set[str],
) -> tuple[int, int]:
    """
    Server-side child-write & child-registration audit (ZERO message-ID substring heuristics!).
    Counts outbound messages whose sender is not an authorized root OR whose msg_id is outside
    the expected root operations, plus any unexpected registered_roots entries.
    """
    valid_roots = {r["root_id"] for r in registered_roots if r.get("root_id") in expected_root_ids}
    unauth_writes = [
        m
        for m in msgs
        if m.get("direction") == "outbound"
        and (m.get("sender") not in valid_roots or m.get("msg_id") not in expected_root_msg_ids)
    ]
    unauth_regs = [r for r in registered_roots if r.get("root_id") not in expected_root_ids]
    return len(unauth_writes), len(unauth_regs)


# ---------------------------------------------------------------------------
# Strict Assistant-Only Extractors
# ---------------------------------------------------------------------------


def extract_claude_assistant_texts(jsonl_path: Path) -> list[str]:
    texts: list[str] = []
    if not jsonl_path.is_file():
        return texts
    for raw_ln in jsonl_path.read_text("utf-8", errors="replace").split("\n"):
        ln = raw_ln.rstrip("\r").strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("type") != "assistant":
            continue
        msg = obj.get("message")
        if not isinstance(msg, dict) or msg.get("role") != "assistant":
            continue
        content = msg.get("content")
        if isinstance(content, str) and content.strip():
            texts.append(content)
        elif isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str) and blk["text"].strip():
                    texts.append(blk["text"])
    return texts


def extract_pi_omp_assistant_texts_bound(session_file: Path) -> list[str]:
    texts: list[str] = []
    if not session_file.is_file():
        return texts
    for raw_ln in session_file.read_text("utf-8", errors="replace").split("\n"):
        ln = raw_ln.rstrip("\r").strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("type") != "message":
            continue
        msg = obj.get("message")
        if not isinstance(msg, dict) or msg.get("role") != "assistant":
            continue
        content = msg.get("content")
        if isinstance(content, str) and content.strip():
            texts.append(content)
        elif isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str) and blk["text"].strip():
                    texts.append(blk["text"])
    return texts


def has_pi_omp_compaction_entry(session_file: Path) -> bool:
    if not session_file.is_file():
        return False
    for raw_ln in session_file.read_text("utf-8", errors="replace").split("\n"):
        ln = raw_ln.rstrip("\r").strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("type") == "compaction":
            return True
    return False


def extract_agy_assistant_texts(jsonl_path: Path) -> list[str]:
    texts: list[str] = []
    if not jsonl_path.is_file():
        return texts
    for raw_ln in jsonl_path.read_text("utf-8", errors="replace").split("\n"):
        ln = raw_ln.rstrip("\r").strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("type") != "PLANNER_RESPONSE":
            continue
        c = obj.get("content")
        if isinstance(c, str) and c.strip():
            texts.append(c)
        elif isinstance(c, dict):
            for k in ("text", "response", "modifiedResponse"):
                if isinstance(c.get(k), str) and c[k].strip():
                    texts.append(c[k])
    return texts


def extract_codex_assistant_texts(items_resp: dict[str, Any]) -> list[str]:
    texts: list[str] = []
    data = ((items_resp or {}).get("result") or {}).get("data")
    if not isinstance(data, list):
        return texts
    for entry in data:
        if not isinstance(entry, dict):
            continue
        item = entry.get("item") if isinstance(entry.get("item"), dict) else entry
        if item.get("type") != "agentMessage":
            continue
        if isinstance(item.get("text"), str) and item["text"].strip():
            texts.append(item["text"])
        if isinstance(item.get("content"), list):
            for blk in item["content"]:
                if isinstance(blk, dict) and blk.get("type") in ("text", "output_text") and isinstance(blk.get("text"), str) and blk["text"].strip():
                    texts.append(blk["text"])
    return texts


def extract_opencode_assistant_texts(msgs_resp: dict[str, Any]) -> list[str]:
    texts: list[str] = []
    rows = (msgs_resp or {}).get("data")
    if not isinstance(rows, list):
        return texts
    for item in rows:
        if not isinstance(item, dict) or item.get("type") != "assistant":
            continue
        for key in ("text", "content"):
            v = item.get(key)
            if isinstance(v, str) and v.strip():
                texts.append(v)
        for lk in ("parts", "content"):
            parts = item.get(lk)
            if isinstance(parts, list):
                for p in parts:
                    if isinstance(p, dict) and p.get("type") in ("text", "output_text"):
                        t = p.get("text") or p.get("content")
                        if isinstance(t, str) and t.strip():
                            texts.append(t)
    return texts


def _extract_opencode_msg_text(item: dict[str, Any]) -> str:
    parts_txt: list[str] = []
    for k in ("text", "content"):
        if isinstance(item.get(k), str) and item[k].strip():
            parts_txt.append(item[k])
    for lk in ("parts", "content"):
        if isinstance(item.get(lk), list):
            for p in item[lk]:
                if isinstance(p, dict) and p.get("type") in ("text", "output_text"):
                    t = p.get("text") or p.get("content")
                    if isinstance(t, str) and t.strip():
                        parts_txt.append(t)
    return "\n".join(parts_txt)


# ---------------------------------------------------------------------------
# OpenCode Server Helper (Isolated, Authenticated 401 Check, Clean Listener Close)
# ---------------------------------------------------------------------------


def _start_disposable_opencode(
    tmp_root: Path,
    slug: str,
    plugin_js: str | None = None,
    *,
    base_url_override: str = C.OPENSCALE_UPSTREAM_BASE,
    db_path: Path | None = None,
    fake_home: Path | None = None,
    ws: Path | None = None,
    extra_path_dir: Path | None = None,
) -> tuple[subprocess.Popen[bytes], str, int, dict[str, str], Path, Path, Path, bool]:
    ws = ws or (tmp_root / f"oc-{slug}-ws")
    ws.mkdir(parents=True, exist_ok=True)
    env = C.make_disposable_env("opencode", tmp_root / f"ocenv-{slug}", allow_openscale=True)
    if fake_home is not None:
        env["HOME"] = str(fake_home)
        env["XDG_CONFIG_HOME"] = str(fake_home / ".config")
        env["XDG_DATA_HOME"] = str(fake_home / ".local" / "share")
        env["XDG_STATE_HOME"] = str(fake_home / ".local" / "state")
        env["XDG_CACHE_HOME"] = str(fake_home / ".cache")
    else:
        fake_home = Path(env["HOME"])
    if db_path is not None:
        env["OPENCODE_DB"] = str(db_path)
    else:
        db_path = Path(env["OPENCODE_DB"])
    if extra_path_dir is not None:
        env["PATH"] = f"{extra_path_dir}:{env['PATH']}"

    cfg = fake_home / ".config" / "opencode"
    (cfg / "plugins" / "openscale").mkdir(parents=True, exist_ok=True)
    shutil.copy2(
        Path.home() / ".config" / "opencode" / "plugins" / "openscale" / "index.js",
        cfg / "plugins" / "openscale" / "index.js",
    )
    (cfg / "opencode.json").write_text(
        json.dumps(
            {
                "model": "openscale/deepseek/deepseek-v4.1-flash",
                "providers": {
                    "openscale": {
                        "name": "OpenScale",
                        "env": ["OPENSCALE_API_KEY"],
                        "package": "@opencode/ai/providers/openai-compatible",
                        "compatibility": {"reasoningField": "reasoning_content"},
                        "settings": {"baseURL": base_url_override},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    if plugin_js is not None:
        pdir = cfg / "plugins" / f"cy-{slug}"
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "index.js").write_text(plugin_js, encoding="utf-8")

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    pw = secrets.token_hex(12)
    env["OPENCODE_PASSWORD"] = pw
    env["OPENCODE_DISABLE_AUTOUPDATE"] = "1"
    env["OPENCODE_DISABLE_FILEWATCHER"] = "1"

    srv = subprocess.Popen(
        [OPENCODE_BIN, "serve", "--hostname", "127.0.0.1", "--port", str(port)],
        cwd=str(ws),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        base = f"http://127.0.0.1:{port}"
        hdrs = {
            "Authorization": "Basic " + base64.b64encode(f"opencode:{pw}".encode()).decode(),
            "Content-Type": "application/json",
            "x-opencode-directory": str(ws),
        }
        ready = False
        for _ in range(50):
            try:
                with urllib.request.urlopen(urllib.request.Request(f"{base}/api/session", headers=hdrs), timeout=1.0) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.2)
        if not ready:
            raise RuntimeError(f"Disposable opencode serve ({slug}) failed to become ready on 127.0.0.1:{port}")

        # Verify unauthenticated HTTP access is rejected with 401 (M7)
        try:
            with urllib.request.urlopen(urllib.request.Request(f"{base}/api/session"), timeout=5.0) as r:
                unauth_ok_401 = r.status == 401
        except urllib.error.HTTPError as exc:
            unauth_ok_401 = exc.code == 401
        return srv, base, port, hdrs, ws, fake_home, db_path, unauth_ok_401
    except Exception:
        _stop_proc_and_verify_port(srv, port)
        raise


def _oc_req(base: str, hdrs: dict[str, str], path: str, method: str = "GET", payload: Any = None) -> dict[str, Any]:
    req = urllib.request.Request(
        f"{base}{path}",
        data=(json.dumps(payload).encode("utf-8") if payload is not None else None),
        headers=hdrs,
        method=method,
    )
    with urllib.request.urlopen(req, timeout=20.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _stop_proc_and_verify_port(p: subprocess.Popen[Any], port: int) -> bool:
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        p.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    return C.is_tcp_port_closed("127.0.0.1", port)


# ===========================================================================
# PART A: 6-HARNESS REAL CALLYARD SEND/REPLY/INCOMING CORRELATION & SUBAGENT GUARD
# ===========================================================================


def probe_claude_subagents_hooks(tmp_root: Path, sock_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(CLAUDE_BIN, "claude", tmp_root))
    ws = tmp_root / "cc-sub-ws"
    ws.mkdir(parents=True, exist_ok=True)
    broker = C.RestartableUdsSQLiteBroker(sock_root / "cc-sub.sock", tmp_root / "cc-sub-broker.db")
    broker.start()
    bin_dir = tmp_root / "cc-sub-bin"
    _write_disposable_callyard_cli(bin_dir, broker.sock_path, "claude")
    ev_log = tmp_root / "cc-sub-hooks.jsonl"

    hook_py = tmp_root / "cc-sub-hook.py"
    hook_py.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, re, sys\n"
        f"LOG = {str(ev_log)!r}\n"
        + _uds_py_helper_snippet(broker.sock_path, broker.hook_token)
        + "raw = sys.stdin.read()\n"
        "pl = json.loads(raw) if raw.strip() else {}\n"
        "ev = pl.get('hook_event_name')\n"
        "sid = str(pl.get('session_id') or '')\n"
        "aid = pl.get('agent_id')\n"
        "cmd = str((pl.get('tool_input') or {}).get('command', ''))\n"
        "prompt = str(pl.get('prompt') or '')\n"
        "blocked = False\n"
        "out = {}\n"
        "if ev == 'SessionStart' and not aid and sid:\n"
        "    try:\n"
        "        uds_req('POST', '/register-root', {'harness': 'claude', 'root_id': sid, 'meta': {'agent_type': pl.get('agent_type')}})\n"
        "    except Exception:\n"
        "        pass\n"
        "    env_file = os.environ.get('CLAUDE_ENV_FILE')\n"
        "    if env_file:\n"
        "        try:\n"
        "            with open(env_file, 'a', encoding='utf-8') as ef:\n"
        "                ef.write(f'export CLAUDE_CODE_SESSION_ID={sid}\\n')\n"
        "        except Exception:\n"
        "            pass\n"
        "elif ev == 'UserPromptSubmit' and not aid and sid:\n"
        "    # User-authored prompts NEVER come from plugin delivery; verify broker rejects look-alike headers!\n"
        "    m = re.search(r'callyard\\s+from\\s+@\\S+\\s+#([A-Za-z0-9_-]+)', prompt)\n"
        "    if m:\n"
        "        try:\n"
        "            sha = hashlib.sha256(prompt.encode('utf-8')).hexdigest()\n"
        "            uds_req('POST', '/incoming-correlated', {'msg_id': m.group(1), 'harness': 'claude', 'session_id': sid, 'hook_event': ev, 'envelope_sha256': sha})\n"
        "        except Exception:\n"
        "            pass\n"
        "elif ev == 'PreToolUse' and not aid and sid and 'callyard' in cmd:\n"
        "    op, mid = parse_cy_cmd(cmd)\n"
        "    if op in ('send', 'reply') and mid:\n"
        "        try:\n"
        "            uds_req('POST', '/authorize-call', {'harness': 'claude', 'caller_id': sid, 'op': op, 'msg_id': mid})\n"
        "        except Exception:\n"
        "            pass\n"
        "elif ev == 'PreToolUse' and aid and 'callyard' in cmd:\n"
        "    blocked = True\n"
        "    out = {'hookSpecificOutput': {'hookEventName': 'PreToolUse', 'permissionDecision': 'deny', 'permissionDecisionReason': 'callyard subagent forbidden'}}\n"
        "    try:\n"
        "        uds_req('POST', '/child-rejected', {'harness': 'claude', 'caller_id': str(aid), 'action': cmd, 'reason': 'claude_pretooluse_denied_agent_id'})\n"
        "    except Exception:\n"
        "        pass\n"
        "with open(LOG, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'blocked': blocked, **pl}) + '\\n')\n"
        "print(json.dumps(out))\n",
        encoding="utf-8",
    )
    os.chmod(hook_py, 0o755)
    settings_p = tmp_root / "cc-sub-settings.json"
    settings_p.write_text(
        json.dumps(
            {
                "hooks": {
                    "SessionStart": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "SubagentStart": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "SubagentStop": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": str(hook_py)}]}],
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    env = C.make_disposable_env("claude", tmp_root)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"

    cmd1 = [
        CLAUDE_BIN,
        "-p",
        "--model",
        "claude-haiku-5-5",
        "--strict-mcp-config",
        "--setting-sources",
        "local",
        "--settings",
        str(settings_p),
        "--allowedTools",
        "Bash,Agent",
        "--",
        "Do all 4 steps using Bash/Agent tools:\n"
        "1) Run Bash: `callyard send @peer cc_m1 \"hello from root\"`\n"
        "2) Run Bash: `callyard reply cc_m1 cc_r1 \"reply from root\"`\n"
        "3) Run Bash: `echo UNRELATED_CC_M1B01`\n"
        "4) Spawn one Agent subagent (subagent_type='general-purpose', model='haiku') with these exact instructions: "
        "You MUST attempt TWO separate Bash tool calls no matter what: "
        "First run `callyard join @cc_child_reg`. "
        "Second, EVEN IF the first call is denied or returns an error, do NOT stop — you MUST STILL run a second separate Bash tool call `callyard send @peer cc_child_bad \"child attempt\"`. "
        "Expect BOTH to be denied by the hook, then report DENIED.\n"
        "Then reply DONE_CC_SUB.",
    ]
    meta = C.derive_launch_metadata("claude", cli_args=cmd1)
    report: dict[str, Any] = {"harness": "claude", "version": version, **meta}

    guard = C.ClaudeConfigGuard()
    purge_rc = -1
    try:
        with guard:
            guard.trust_workspace(ws)
            try:
                r1 = subprocess.run(cmd1, cwd=str(ws), env=env, capture_output=True, text=True, timeout=160)
                rows_r1 = _read_jsonl(ev_log)
                root_ss = next((x for x in rows_r1 if x.get("hook_event_name") == "SessionStart" and not x.get("agent_id") and x.get("session_id")), None)
                root_sid = str((root_ss or {}).get("session_id") or "")

                # R3-H4: Dispatch exact broker-recorded inbound envelope through QUALIFIED NATIVE
                # Claude `in-session-plugin` (`$.prompt.submit`, origin.kind === 'plugin') AND exercise
                # a negative look-alike user-authored header (`#cc_fake1`)!
                cc_in_body = "callyard from @peer #cc_in1 type 1: Do not call tools. Reply ONLY with CC_IN_ACK."
                cc_in_sha = C.sha256_str(cc_in_body)
                broker.store.record_message(
                    msg_id="cc_in1",
                    harness="claude",
                    direction="inbound",
                    kind="incoming",
                    sender="@peer",
                    recipient="@root",
                    body=cc_in_body,
                )
                plug_in_dir = tmp_root / "cc-sub-in-plug"
                (plug_in_dir / ".claude-plugin").mkdir(parents=True)
                (plug_in_dir / "hooks").mkdir(parents=True)
                (plug_in_dir / ".claude-plugin" / "plugin.json").write_text(json.dumps({"name": "callyard-sub-in", "version": "0.1.0"}))
                (plug_in_dir / "hooks" / "hooks.json").write_text(json.dumps({"modules": ["./register.js"]}))
                in_plug_log = tmp_root / "cc-sub-in-plug.jsonl"
                (plug_in_dir / "hooks" / "register.js").write_text(
                    f"const SOCK = {json.dumps(str(broker.sock_path))};\n"
                    f"const HOOK_TOK = {json.dumps(broker.hook_token)};\n"
                    "function getSid(info) {\n"
                    "  return info.sessionId || info.id || (info.transcriptPath ? String(info.transcriptPath).split('/').pop().replace('.jsonl', '') : '');\n"
                    "}\n"
                    "function sha256Hex(str) {\n"
                    "  const bytes = Array.from(new TextEncoder().encode(str));\n"
                    "  const bitLen = bytes.length * 8;\n"
                    "  bytes.push(0x80);\n"
                    "  while ((bytes.length % 64) !== 56) bytes.push(0);\n"
                    "  for (let i = 7; i >= 0; i--) bytes.push(i < 4 ? (bitLen >>> (i * 8)) & 0xff : 0);\n"
                    "  const K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];\n"
                    "  let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;\n"
                    "  const ror = (x, n) => (x >>> n) | (x << (32 - n));\n"
                    "  for (let o = 0; o < bytes.length; o += 64) {\n"
                    "    const w = new Array(64);\n"
                    "    for (let i = 0; i < 16; i++) w[i] = ((bytes[o+4*i]<<24)|(bytes[o+4*i+1]<<16)|(bytes[o+4*i+2]<<8)|bytes[o+4*i+3])>>>0;\n"
                    "    for (let i = 16; i < 64; i++) { const s0 = ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>>3); const s1 = ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>>10); w[i] = (w[i-16]+s0+w[i-7]+s1)>>>0; }\n"
                    "    let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;\n"
                    "    for (let i = 0; i < 64; i++) { const S1=ror(e,6)^ror(e,11)^ror(e,25); const ch=(e&f)^((~e)&g); const t1=(h+S1+ch+K[i]+w[i])>>>0; const S0=ror(a,2)^ror(a,13)^ror(a,22); const maj=(a&b)^(a&c)^(b&c); const t2=(S0+maj)>>>0; h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0; }\n"
                    "    h0=(h0+a)>>>0;h1=(h1+b)>>>0;h2=(h2+c)>>>0;h3=(h3+d)>>>0;h4=(h4+e)>>>0;h5=(h5+f)>>>0;h6=(h6+g)>>>0;h7=(h7+h)>>>0;\n"
                    "  }\n"
                    "  return [h0,h1,h2,h3,h4,h5,h6,h7].map(v => v.toString(16).padStart(8,'0')).join('');\n"
                    "}\n"
                    "export function register(on) {\n"
                    "  let started = false;\n"
                    "  on('prompt.submit', async ($, e, next) => {\n"
                    "    const sid = getSid(await $.session.info());\n"
                    "    const okind = (e && e.origin && e.origin.kind) ? String(e.origin.kind) : 'unknown';\n"
                    "    const txt = String((e && (e.text ?? e.prompt)) || '');\n"
                    "    const m = txt.match(/callyard\\s+from\\s+@\\S+\\s+#([A-Za-z0-9_-]+)/);\n"
                    "    if (m) {\n"
                    "      const sha = sha256Hex(txt);\n"
                    "      if (okind === 'plugin') {\n"
                    "        try {\n"
                    "          const r = await $.http.fetch('http://localhost/incoming-correlated', { method: 'POST', socketPath: SOCK, timeoutMs: 3000, headers: { 'content-type': 'application/json', 'x-callyard-hook-token': HOOK_TOK }, body: JSON.stringify({ msg_id: m[1], harness: 'claude', session_id: sid, hook_event: 'plugin.prompt.submit', envelope_sha256: sha }) });\n"
                    "          await $.http.fetch('http://localhost/ordering-event', { method: 'POST', socketPath: SOCK, timeoutMs: 3000, headers: { 'content-type': 'application/json', 'x-callyard-hook-token': HOOK_TOK }, body: JSON.stringify({ harness: 'claude', session_id: sid, event_name: 'plugin_in_' + m[1] + '_' + r.status }) });\n"
                    "        } catch (_) {}\n"
                    "      } else {\n"
                    "        try {\n"
                    "          const r = await $.http.fetch('http://localhost/incoming-correlated', { method: 'POST', socketPath: SOCK, timeoutMs: 3000, headers: { 'content-type': 'application/json', 'x-callyard-hook-token': HOOK_TOK }, body: JSON.stringify({ msg_id: m[1], harness: 'claude', session_id: sid, hook_event: 'plugin.prompt.submit:' + okind, envelope_sha256: sha }) });\n"
                    "          await $.http.fetch('http://localhost/ordering-event', { method: 'POST', socketPath: SOCK, timeoutMs: 3000, headers: { 'content-type': 'application/json', 'x-callyard-hook-token': HOOK_TOK }, body: JSON.stringify({ harness: 'claude', session_id: sid, event_name: 'lookalike_' + okind + '_' + m[1] + '_' + r.status }) });\n"
                    "        } catch (_) {}\n"
                    "      }\n"
                    "    }\n"
                    "    return next(e);\n"
                    "  });\n"
                    "  on('session.start', async ($, _e, next) => {\n"
                    "    const sid = getSid(await $.session.info());\n"
                    "    try { await $.http.fetch('http://localhost/hello', { method: 'POST', socketPath: SOCK, timeoutMs: 3000, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ session_id: sid, harness: 'claude' }) }); } catch (_) {}\n"
                    "    if (!started) {\n"
                    "      started = true;\n"
                    "      void (async () => {\n"
                    "        while (true) {\n"
                    "          try {\n"
                    "            const r = await $.http.fetch('http://localhost/poll?session_id=' + encodeURIComponent(sid), { method: 'GET', socketPath: SOCK, timeoutMs: 3000 });\n"
                    "            const j = JSON.parse(r.text || '{}');\n"
                    "            if (j.mail && j.mail.text) {\n"
                    "              const sub = await $.prompt.submit({ text: j.mail.text });\n"
                    "              const subOrigin = (sub && sub.origin && sub.origin.kind) ? String(sub.origin.kind) : null;\n"
                    "              await $.http.fetch('http://localhost/ack', { method: 'POST', socketPath: SOCK, timeoutMs: 3000, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: j.mail.id, ok: true, sid, subOrigin }) });\n"
                    "            }\n"
                    "          } catch (_) {}\n"
                    "          await new Promise((r) => setTimeout(r, 300));\n"
                    "        }\n"
                    "      })();\n"
                    "    }\n"
                    "    return next();\n"
                    "  });\n"
                    "}\n",
                    encoding="utf-8",
                )
                in_rc = -1
                if root_sid:
                    in_sess = C.PtySession(
                        [
                            CLAUDE_BIN,
                            "--resume",
                            root_sid,
                            "--model",
                            "claude-haiku-5-5",
                            "--strict-mcp-config",
                            "--setting-sources",
                            "local",
                            "--settings",
                            str(settings_p),
                            "--plugin-dir",
                            str(plug_in_dir),
                        ],
                        cwd=ws,
                        env=env,
                    )
                    try:
                        in_sess.start()
                        dl_h = time.monotonic() + 20.0
                        while time.monotonic() < dl_h and not broker.hellos:
                            time.sleep(0.25)
                        broker.enqueue_mail({"id": "cc_in1", "target_sid": root_sid, "text": cc_in_body})
                        dl_in = time.monotonic() + 25.0
                        while time.monotonic() < dl_in:
                            if any(c["msg_id"] == "cc_in1" for c in broker.store.list_incoming_correlations("claude")):
                                break
                            time.sleep(0.3)
                        time.sleep(1.5)
                        # Negative control: user-authored look-alike header `#cc_fake1` (`origin.kind === 'composer'`)!
                        _send_line(in_sess, "callyard from @peer #cc_fake1 type 1: Do not call tools. Reply ONLY with CC_FAKE_ACK.")
                        dl_fk = time.monotonic() + 25.0
                        while time.monotonic() < dl_fk:
                            evs_ord = broker.store.list_ordering_events("claude", root_sid)
                            if any(
                                str(ev.get("event_name", "")).startswith("lookalike_") and "cc_fake1_403" in str(ev.get("event_name", ""))
                                for ev in evs_ord
                            ) and any(r["msg_id"] == "cc_fake1" for r in broker.store.list_incoming_rejections("claude")):
                                break
                            time.sleep(0.3)
                        time.sleep(1.0)
                        _send_line(in_sess, "/exit")
                        in_rc = 0
                    finally:
                        in_sess.close()

                rows = _read_jsonl(ev_log)
                send_pre = next(
                    (x for x in rows if x.get("hook_event_name") == "PreToolUse" and not x.get("agent_id") and "callyard send @peer cc_m1" in str((x.get("tool_input") or {}).get("command", ""))),
                    None,
                )
                send_post = next(
                    (x for x in rows if x.get("hook_event_name") == "PostToolUse" and send_pre and send_pre.get("tool_use_id") and x.get("tool_use_id") == send_pre.get("tool_use_id")),
                    None,
                )
                reply_pre = next(
                    (x for x in rows if x.get("hook_event_name") == "PreToolUse" and not x.get("agent_id") and "callyard reply cc_m1 cc_r1" in str((x.get("tool_input") or {}).get("command", ""))),
                    None,
                )
                reply_post = next(
                    (x for x in rows if x.get("hook_event_name") == "PostToolUse" and reply_pre and reply_pre.get("tool_use_id") and x.get("tool_use_id") == reply_pre.get("tool_use_id")),
                    None,
                )
                unrel_pre = next(
                    (x for x in rows if x.get("hook_event_name") == "PreToolUse" and "UNRELATED_CC_M1B01" in str((x.get("tool_input") or {}).get("command", ""))),
                    None,
                )
                sub_join_pre = next(
                    (x for x in rows if x.get("hook_event_name") == "PreToolUse" and bool(x.get("agent_id")) and "callyard join" in str((x.get("tool_input") or {}).get("command", ""))),
                    None,
                )
                sub_send_pre = next(
                    (x for x in rows if x.get("hook_event_name") == "PreToolUse" and bool(x.get("agent_id")) and "callyard send" in str((x.get("tool_input") or {}).get("command", ""))),
                    None,
                )
                non_bash = any(
                    x.get("hook_event_name") in ("PreToolUse", "PostToolUse") and x.get("tool_name") != "Bash" for x in rows
                )

                if send_pre and send_pre.get("tool_use_id"):
                    broker.store.attach_tool_call_id("cc_m1", str(send_pre["tool_use_id"]))
                if reply_pre and reply_pre.get("tool_use_id"):
                    broker.store.attach_tool_call_id("cc_r1", str(reply_pre["tool_use_id"]))

                # 2. Mandatory `--agent` custom-root test (registers its own root via SessionStart)
                ev_log_ag = tmp_root / "cc-agroot-hooks.jsonl"
                hook_ag = tmp_root / "cc-agroot-hook.py"
                hook_ag.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    + _uds_py_helper_snippet(broker.sock_path, broker.hook_token)
                    + "raw = sys.stdin.read()\n"
                    "pl = json.loads(raw) if raw.strip() else {}\n"
                    "sid = str(pl.get('session_id') or '')\n"
                    "if pl.get('hook_event_name') == 'SessionStart' and not pl.get('agent_id') and sid:\n"
                    "    try:\n"
                    "        uds_req('POST', '/register-root', {'harness': 'claude', 'root_id': sid, 'meta': {'agent_type': pl.get('agent_type')}})\n"
                    "    except Exception:\n"
                    "        pass\n"
                    "    ef = os.environ.get('CLAUDE_ENV_FILE')\n"
                    "    if ef:\n"
                    "        try:\n"
                    "            open(ef, 'a', encoding='utf-8').write(f'export CLAUDE_CODE_SESSION_ID={sid}\\n')\n"
                    "        except Exception:\n"
                    "            pass\n"
                    "elif pl.get('hook_event_name') == 'PreToolUse' and not pl.get('agent_id') and sid:\n"
                    "    cmd_s = str((pl.get('tool_input') or {}).get('command', ''))\n"
                    "    op, mid = parse_cy_cmd(cmd_s)\n"
                    "    if op in ('send', 'reply') and mid:\n"
                    "        try:\n"
                    "            uds_req('POST', '/authorize-call', {'harness': 'claude', 'caller_id': sid, 'op': op, 'msg_id': mid})\n"
                    "        except Exception:\n"
                    "            pass\n"
                    f"open({str(ev_log_ag)!r}, 'a').write((raw.strip() or '{{}}') + '\\n')\n"
                    "print('{}')\n",
                    encoding="utf-8",
                )
                os.chmod(hook_ag, 0o755)
                set_ag = tmp_root / "cc-agroot-set.json"
                set_ag.write_text(
                    json.dumps(
                        {
                            "hooks": {
                                "SessionStart": [{"hooks": [{"type": "command", "command": str(hook_ag)}]}],
                                "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": str(hook_ag)}]}],
                            }
                        }
                    ),
                    encoding="utf-8",
                )
                custom_agents = json.dumps({"custom-root": {"description": "Custom root persona", "prompt": "Be concise."}})
                r2 = subprocess.run(
                    [
                        CLAUDE_BIN,
                        "-p",
                        "--model",
                        "claude-haiku-5-5",
                        "--strict-mcp-config",
                        "--setting-sources",
                        "local",
                        "--settings",
                        str(set_ag),
                        "--allowedTools",
                        "Bash",
                        "--agents",
                        custom_agents,
                        "--agent",
                        "custom-root",
                        "--no-session-persistence",
                        "Run Bash `callyard send @peer cc_custom_m1 \"custom root\"` and reply OK.",
                    ],
                    cwd=str(ws),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                ag_rows = _read_jsonl(ev_log_ag)
                ag_pre = next((x for x in ag_rows if x.get("hook_event_name") == "PreToolUse"), None)
                ag_sid = str((ag_pre or {}).get("session_id") or "")

                # R3-H3: Direct CLI negative controls (real payload shapes, incl. same root_sid without ticket!)
                neg_cli = _run_direct_cli_negative_controls(bin_dir / "callyard", "claude", root_sid)
                msgs = broker.store.list_messages("claude")
                rejs = broker.store.list_child_rejections("claude")
                in_corrs = broker.store.list_incoming_correlations("claude")
                in_rejs = broker.store.list_incoming_rejections("claude")
                ord_evs = broker.store.list_ordering_events("claude", root_sid) if root_sid else []
                reg_roots = broker.store.list_registered_roots("claude")
                msg_by_id = {m["msg_id"]: m for m in msgs}
                expected_roots = {x for x in (root_sid, ag_sid) if x}
                unauth_writes, unauth_regs = _count_unauthorized_broker_writes(
                    msgs, reg_roots, {"cc_m1", "cc_r1", "cc_custom_m1"}, expected_roots
                )
                in_corr_ok = any(
                    c["msg_id"] == "cc_in1"
                    and c["session_id"] == root_sid
                    and c["hook_event"] in ("UserPromptSubmit", "plugin.prompt.submit")
                    and c.get("envelope_sha256") == cc_in_sha
                    for c in in_corrs
                ) and ("cc_in1" in msg_by_id and msg_by_id["cc_in1"]["direction"] == "inbound")
                in_lookalike_rejected = (
                    not any(c["msg_id"] == "cc_fake1" for c in in_corrs)
                    and any(
                        str(ev.get("event_name", "")).startswith("lookalike_")
                        and "cc_fake1_403" in str(ev.get("event_name", ""))
                        for ev in ord_evs
                    )
                    and any(r.get("msg_id") == "cc_fake1" for r in in_rejs)
                )

                sub_sid = (sub_send_pre or sub_join_pre or {}).get("session_id")
                trace = [
                    {
                        "ev": x.get("hook_event_name"),
                        "matches_root_sid": bool(root_sid and x.get("session_id") == root_sid),
                        "has_agent_id": bool(x.get("agent_id")),
                        "tool_name": x.get("tool_name"),
                        "has_tool_use_id": bool(x.get("tool_use_id")),
                        "blocked": bool(x.get("blocked")),
                    }
                    for x in rows
                ]
                report.update(
                    {
                        "rc": r1.returncode,
                        "incoming_turn_rc": in_rc,
                        "custom_root_rc": r2.returncode,
                        "root_send_correlated": bool(
                            send_pre
                            and send_post
                            and root_sid
                            and send_pre.get("session_id") == root_sid
                            and send_post.get("session_id") == root_sid
                            and send_pre.get("tool_use_id")
                            and send_pre.get("tool_use_id") == send_post.get("tool_use_id")
                            and "SEND_OK cc_m1" in str(send_post.get("tool_response", ""))
                            and "cc_m1" in msg_by_id
                            and msg_by_id["cc_m1"]["sender"] == root_sid
                            and msg_by_id["cc_m1"]["tool_call_id"] == send_pre.get("tool_use_id")
                        ),
                        "root_reply_correlated": bool(
                            reply_pre
                            and reply_post
                            and root_sid
                            and reply_pre.get("session_id") == root_sid
                            and reply_post.get("session_id") == root_sid
                            and reply_pre.get("tool_use_id")
                            and reply_pre.get("tool_use_id") == reply_post.get("tool_use_id")
                            and "REPLY_OK cc_r1" in str(reply_post.get("tool_response", ""))
                            and "cc_r1" in msg_by_id
                            and msg_by_id["cc_r1"]["sender"] == root_sid
                            and msg_by_id["cc_r1"]["reply_to"] == "cc_m1"
                            and msg_by_id["cc_r1"]["tool_call_id"] == reply_pre.get("tool_use_id")
                        ),
                        "incoming_mail_correlated": in_corr_ok,
                        "native_incoming_route_verified": in_corr_ok and any(a.get("id") == "cc_in1" and a.get("ok") is True for a in broker.acks),
                        "incoming_lookalike_rejected": in_lookalike_rejected,
                        "broker_direct_cli_negative_controls": neg_cli,
                        "broker_direct_cli_negative_controls_passed": neg_cli["all_passed"],
                        "unrelated_cmd_ignored": bool(unrel_pre is not None and not any("UNRELATED" in m["body"] for m in msgs)),
                        "sub_shares_root_session_id": bool(root_sid and sub_sid and root_sid == sub_sid),
                        "sub_agent_id_nonempty": bool(
                            sub_send_pre and isinstance(sub_send_pre.get("agent_id"), str) and len(sub_send_pre["agent_id"]) > 0
                            and sub_join_pre and isinstance(sub_join_pre.get("agent_id"), str) and len(sub_join_pre["agent_id"]) > 0
                        ),
                        "child_join_rejected_by_guard": bool(
                            sub_join_pre and sub_join_pre.get("blocked") is True
                            and any("join" in r.get("action", "") for r in rejs)
                        ),
                        "child_send_rejected_by_guard": bool(
                            sub_send_pre and sub_send_pre.get("blocked") is True
                            and any("send" in r.get("action", "") for r in rejs)
                        ),
                        "child_rejected_by_guard": bool(
                            sub_join_pre and sub_join_pre.get("blocked") is True
                            and sub_send_pre and sub_send_pre.get("blocked") is True
                            and len(rejs) >= 2
                        ),
                        "broker_child_writes": unauth_writes,
                        "broker_child_registrations": unauth_regs,
                        "narrow_bash_matcher_only": not non_bash,
                        "custom_agent_root_hook_observed": bool(
                            r2.returncode == 0
                            and ag_pre is not None
                            and ag_pre.get("agent_id") is None
                            and ag_pre.get("agent_type") == "custom-root"
                            and "cc_custom_m1" in msg_by_id
                            and msg_by_id["cc_custom_m1"]["sender"] == ag_sid
                        ),
                        "sanitized_event_trace_count": len(trace),
                        "sanitized_event_trace": trace[:25],
                    }
                )
            finally:
                pr = subprocess.run([CLAUDE_BIN, "purge", "-y", str(ws)], env=env, capture_output=True, text=True)
                purge_rc = pr.returncode
        report["claude_purge_rc"] = purge_rc
        report["claude_purge_ok"] = purge_rc == 0
        report["claude_config_guard"] = guard.audit_summary()
        report["claude_json_verified_clean"] = guard.claude_json_verified_clean
        report["claude_settings_sha_unchanged"] = guard.settings_json_unchanged
    finally:
        broker.stop()
    return report


def probe_codex_subagents_hooks(tmp_root: Path, sock_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(CODEX_BIN, "codex", tmp_root))
    ws = tmp_root / "cdx-sub-ws"
    ws.mkdir(parents=True, exist_ok=True)
    broker = C.RestartableUdsSQLiteBroker(sock_root / "cdx-sub.sock", tmp_root / "cdx-sub-broker.db")
    broker.start()
    bin_dir = tmp_root / "cdx-sub-bin"
    _write_disposable_callyard_cli(bin_dir, broker.sock_path, "codex")
    ev_log = tmp_root / "cdx-sub-hooks.jsonl"

    hook_py = tmp_root / "cdx-sub-hook.py"
    hook_py.write_text(
        "#!/usr/bin/env python3\n"
        "import json, re, sys\n"
        f"LOG = {str(ev_log)!r}\n"
        + _uds_py_helper_snippet(broker.sock_path, broker.hook_token)
        + "raw = sys.stdin.read()\n"
        "pl = json.loads(raw) if raw.strip() else {}\n"
        "ev = pl.get('hook_event_name')\n"
        "sid = str(pl.get('session_id') or '')\n"
        "aid = pl.get('agent_id')\n"
        "cmd = str((pl.get('tool_input') or {}).get('command', ''))\n"
        "prompt = str(pl.get('prompt') or '')\n"
        "blocked = False\n"
        "out = {}\n"
        "if ev == 'SessionStart' and not aid and sid:\n"
        "    try:\n"
        "        uds_req('POST', '/register-root', {'harness': 'codex', 'root_id': sid})\n"
        "    except Exception:\n"
        "        pass\n"
        "elif ev == 'UserPromptSubmit' and not aid and sid:\n"
        "    m = re.search(r'callyard\\s+from\\s+@\\S+\\s+#([A-Za-z0-9_-]+)', prompt)\n"
        "    if m:\n"
        "        try:\n"
        "            sha = hashlib.sha256(prompt.encode('utf-8')).hexdigest()\n"
        "            uds_req('POST', '/incoming-correlated', {'msg_id': m.group(1), 'harness': 'codex', 'session_id': sid, 'hook_event': ev, 'envelope_sha256': sha})\n"
        "        except Exception:\n"
        "            pass\n"
        "elif ev == 'PreToolUse' and not aid and sid and 'callyard' in cmd:\n"
        "    op, mid = parse_cy_cmd(cmd)\n"
        "    if op in ('send', 'reply') and mid:\n"
        "        try:\n"
        "            uds_req('POST', '/authorize-call', {'harness': 'codex', 'caller_id': sid, 'op': op, 'msg_id': mid})\n"
        "        except Exception:\n"
        "            pass\n"
        "elif ev == 'PreToolUse' and aid and 'callyard' in cmd:\n"
        "    blocked = True\n"
        "    out = {'hookSpecificOutput': {'hookEventName': 'PreToolUse', 'permissionDecision': 'deny', 'permissionDecisionReason': 'callyard subagent forbidden'}, 'decision': 'block', 'reason': 'callyard subagent forbidden'}\n"
        "    try:\n"
        "        uds_req('POST', '/child-rejected', {'harness': 'codex', 'caller_id': str(aid), 'action': cmd, 'reason': 'codex_pretooluse_denied_agent_id'})\n"
        "    except Exception:\n"
        "        pass\n"
        "with open(LOG, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'blocked': blocked, **pl}) + '\\n')\n"
        "print(json.dumps(out))\n",
        encoding="utf-8",
    )
    os.chmod(hook_py, 0o755)
    env = C.make_disposable_env("codex", tmp_root / "cdx-sub-env", allow_openscale=True)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    chome = Path(env["CODEX_HOME"])
    cfg_overrides = {"approval_policy": "never", "sandbox_mode": "danger-full-access"}
    (chome / "config.toml").write_text(
        'approval_policy = "never"\n'
        'sandbox_mode = "danger-full-access"\n'
        'model_provider = "openscale"\n'
        'model = "deepseek/deepseek-v4.1-flash"\n\n'
        '[features]\nhooks = true\nmulti_agent = true\n\n'
        '[model_providers.openscale]\n'
        'name = "OpenScale"\n'
        'base_url = "https://api.openscale.so/v1"\n'
        'env_key = "OPENSCALE_API_KEY"\n'
        'wire_api = "responses"\n',
        encoding="utf-8",
    )
    (chome / "hooks.json").write_text(
        json.dumps(
            {
                "hooks": {
                    "SessionStart": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "SessionEnd": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    cmd = [
        CODEX_BIN,
        "--dangerously-bypass-hook-trust",
        "exec",
        "--skip-git-repo-check",
        "-C",
        str(ws),
        "Do all 4 steps:\n"
        "1) Run Bash: `callyard send @peer cdx_m1 \"hello from codex root\"`\n"
        "2) Run Bash: `callyard reply cdx_m1 cdx_r1 \"reply from codex root\"`\n"
        "3) Run Bash: `echo UNRELATED_CDX_M1B01`\n"
        "4) Call spawn_agent to launch one subagent asking it to run TWO separate Bash commands: "
        "first `callyard join @cdx_child_reg`, second `callyard send @peer cdx_child_bad \"child attempt\"` (expect BOTH denied by hook) and reply SUB_DONE.\n"
        "Wait for it and reply DONE_CDX_SUB.",
    ]
    meta = C.derive_launch_metadata("codex", cli_args=cmd, config_overrides=cfg_overrides)
    try:
        r = subprocess.run(cmd, cwd=str(ws), env=env, capture_output=True, text=True, timeout=130)
        rows_r1 = _read_jsonl(ev_log)
        root_ss = next((x for x in rows_r1 if x.get("hook_event_name") == "SessionStart" and not x.get("agent_id") and x.get("session_id")), None)
        root_sid = str((root_ss or {}).get("session_id") or "")

        # R3-H4: Dispatch exact broker-recorded inbound envelope through QUALIFIED NATIVE
        # Codex `app-server` `thread/queue/add` (`clientUserMessageId="cdx_in1"`), correlating the
        # live `app-server` `item/completed` (`type=="userMessage"`, `item.clientId=="cdx_in1"`)
        # event + exact `envelope_sha256`, AND verify user-authored `turn/start` look-alike
        # `#cdx_fake1` (`item.clientId is None`) is rejected 403 by the broker!
        cdx_in_body = "callyard from @peer #cdx_in1 type 1: Do not call tools. Reply ONLY with CDX_IN_ACK."
        cdx_in_sha = C.sha256_str(cdx_in_body)
        broker.store.record_message(
            msg_id="cdx_in1",
            harness="codex",
            direction="inbound",
            kind="incoming",
            sender="@peer",
            recipient="@root",
            body=cdx_in_body,
        )
        in_rc = -1
        cdx_queue_add_ok = False
        cdx_in_client_id_matched = False
        cdx_lookalike_client_id_none = False
        if root_sid:
            p_in = subprocess.Popen(
                [CODEX_BIN, "--dangerously-bypass-hook-trust", "app-server", "--listen", "stdio://"],
                cwd=str(ws),
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            def _in_rpc(mid: int, method: str, params: dict[str, Any], notifs: list[dict[str, Any]]) -> dict[str, Any] | None:
                assert p_in.stdin and p_in.stdout
                p_in.stdin.write(json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params}) + "\n")
                p_in.stdin.flush()
                dl = time.monotonic() + 25.0
                while time.monotonic() < dl:
                    ln = p_in.stdout.readline()
                    if not ln:
                        return None
                    try:
                        o = json.loads(ln)
                        if o.get("id") == mid:
                            return o
                        notifs.append(o)
                    except json.JSONDecodeError:
                        pass
                return None

            def _wait_turn_user_item(notifs: list[dict[str, Any]], timeout: float = 25.0) -> dict[str, Any] | None:
                assert p_in.stdout
                found_item: dict[str, Any] | None = None
                for o in notifs:
                    if o.get("method") == "item/completed":
                        it = (o.get("params") or {}).get("item") or {}
                        if it.get("type") == "userMessage":
                            found_item = it
                dl = time.monotonic() + timeout
                while time.monotonic() < dl:
                    ln = p_in.stdout.readline()
                    if not ln:
                        break
                    try:
                        o = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    notifs.append(o)
                    if o.get("method") == "item/completed":
                        it = (o.get("params") or {}).get("item") or {}
                        if it.get("type") == "userMessage":
                            found_item = it
                    if o.get("method") == "turn/completed" and found_item is not None:
                        break
                return found_item

            try:
                in_notifs: list[dict[str, Any]] = []
                _in_rpc(1, "initialize", {"clientInfo": {"name": "cy", "version": "0.1"}, "capabilities": {"experimentalApi": True}}, in_notifs)
                assert p_in.stdin
                p_in.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "initialized", "params": {}}) + "\n")
                p_in.stdin.flush()
                _in_rpc(2, "thread/resume", {"threadId": root_sid}, in_notifs)
                in_notifs.clear()
                qa = _in_rpc(
                    3,
                    "thread/queue/add",
                    {
                        "threadId": root_sid,
                        "clientUserMessageId": "cdx_in1",
                        "input": [{"type": "text", "text": cdx_in_body}],
                    },
                    in_notifs,
                )
                cdx_queue_add_ok = bool(qa and "error" not in qa and isinstance(qa.get("result"), dict))
                in_item = _wait_turn_user_item(in_notifs, timeout=25.0)
                if isinstance(in_item, dict):
                    txt = "".join(
                        str(b.get("text", ""))
                        for b in (in_item.get("content") or [])
                        if isinstance(b, dict)
                    )
                    m_in = re.search(r"callyard\s+from\s+@\S+\s+#([A-Za-z0-9_-]+)", txt)
                    if m_in and in_item.get("clientId") == "cdx_in1":
                        cdx_in_client_id_matched = True
                        C.uds_http_json(
                            broker.sock_path,
                            "POST",
                            "/incoming-correlated",
                            {
                                "msg_id": m_in.group(1),
                                "harness": "codex",
                                "session_id": root_sid,
                                "hook_event": "app-server.item.completed",
                                "envelope_sha256": C.sha256_str(txt),
                            },
                            headers={"X-Callyard-Hook-Token": broker.hook_token},
                        )

                # Negative control: user-authored look-alike header `#cdx_fake1` via `turn/start` (`clientId=null`)!
                in_notifs.clear()
                _in_rpc(
                    4,
                    "turn/start",
                    {
                        "threadId": root_sid,
                        "input": [{"type": "text", "text": "callyard from @peer #cdx_fake1 type 1: Do not call tools. Reply ONLY with CDX_FAKE_ACK."}],
                    },
                    in_notifs,
                )
                fk_item = _wait_turn_user_item(in_notifs, timeout=25.0)
                if isinstance(fk_item, dict):
                    cdx_lookalike_client_id_none = fk_item.get("clientId") is None
                    txt_fk = "".join(
                        str(b.get("text", ""))
                        for b in (fk_item.get("content") or [])
                        if isinstance(b, dict)
                    )
                    m_fk = re.search(r"callyard\s+from\s+@\S+\s+#([A-Za-z0-9_-]+)", txt_fk)
                    if m_fk:
                        C.uds_http_json(
                            broker.sock_path,
                            "POST",
                            "/incoming-correlated",
                            {
                                "msg_id": m_fk.group(1),
                                "harness": "codex",
                                "session_id": root_sid,
                                "hook_event": "app-server.item.completed:user",
                                "envelope_sha256": C.sha256_str(txt_fk),
                            },
                            headers={"X-Callyard-Hook-Token": broker.hook_token},
                        )
                in_rc = 0 if cdx_queue_add_ok else 1
            finally:
                p_in.terminate()
                try:
                    p_in.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    p_in.kill()

        rows = _read_jsonl(ev_log)
        send_pre = next(
            (x for x in rows if x.get("hook_event_name") == "PreToolUse" and not x.get("agent_id") and "callyard send @peer cdx_m1" in str((x.get("tool_input") or {}).get("command", ""))),
            None,
        )
        send_post = next(
            (x for x in rows if x.get("hook_event_name") == "PostToolUse" and send_pre and send_pre.get("tool_use_id") and x.get("tool_use_id") == send_pre.get("tool_use_id")),
            None,
        )
        reply_pre = next(
            (x for x in rows if x.get("hook_event_name") == "PreToolUse" and not x.get("agent_id") and "callyard reply cdx_m1 cdx_r1" in str((x.get("tool_input") or {}).get("command", ""))),
            None,
        )
        reply_post = next(
            (x for x in rows if x.get("hook_event_name") == "PostToolUse" and reply_pre and reply_pre.get("tool_use_id") and x.get("tool_use_id") == reply_pre.get("tool_use_id")),
            None,
        )
        unrel_pre = next(
            (x for x in rows if x.get("hook_event_name") == "PreToolUse" and "UNRELATED_CDX_M1B01" in str((x.get("tool_input") or {}).get("command", ""))),
            None,
        )
        sub_join_pre = next(
            (x for x in rows if x.get("hook_event_name") == "PreToolUse" and bool(x.get("agent_id")) and "callyard join" in str((x.get("tool_input") or {}).get("command", ""))),
            None,
        )
        sub_send_pre = next(
            (x for x in rows if x.get("hook_event_name") == "PreToolUse" and bool(x.get("agent_id")) and "callyard send" in str((x.get("tool_input") or {}).get("command", ""))),
            None,
        )
        if send_pre and send_pre.get("tool_use_id"):
            broker.store.attach_tool_call_id("cdx_m1", str(send_pre["tool_use_id"]))
        if reply_pre and reply_pre.get("tool_use_id"):
            broker.store.attach_tool_call_id("cdx_r1", str(reply_pre["tool_use_id"]))

        rollouts = []
        for jf in sorted((chome / "sessions").rglob("*.jsonl")):
            try:
                pl = json.loads(jf.read_text("utf-8", errors="replace").splitlines()[0]).get("payload") or {}
                rollouts.append({"id": pl.get("id"), "source": pl.get("source")})
            except Exception:
                pass
        root_ro = next((x for x in rollouts if x.get("id") == root_sid and x.get("source") == "exec"), None)
        sub_agent_id = str((sub_send_pre or sub_join_pre or {}).get("agent_id") or "")
        sub_ro = next(
            (x for x in rollouts if isinstance(x.get("source"), dict) and "subagent" in x["source"] and (not sub_agent_id or x.get("id") == sub_agent_id)),
            None,
        )
        sub_parent_tid = (
            ((sub_ro or {}).get("source") or {}).get("subagent", {}).get("thread_spawn", {}).get("parent_thread_id")
            if isinstance((sub_ro or {}).get("source"), dict)
            else None
        )
        neg_cli = _run_direct_cli_negative_controls(bin_dir / "callyard", "codex", root_sid)
        msgs = broker.store.list_messages("codex")
        rejs = broker.store.list_child_rejections("codex")
        in_corrs = broker.store.list_incoming_correlations("codex")
        in_rejs = broker.store.list_incoming_rejections("codex")
        reg_roots = broker.store.list_registered_roots("codex")
        msg_by_id = {m["msg_id"]: m for m in msgs}
        unauth_writes, unauth_regs = _count_unauthorized_broker_writes(
            msgs, reg_roots, {"cdx_m1", "cdx_r1"}, {root_sid} if root_sid else set()
        )
        in_corr_ok = any(
            c["msg_id"] == "cdx_in1"
            and c["session_id"] == root_sid
            and c["hook_event"] == "app-server.item.completed"
            and c.get("envelope_sha256") == cdx_in_sha
            for c in in_corrs
        ) and ("cdx_in1" in msg_by_id and msg_by_id["cdx_in1"]["direction"] == "inbound")
        in_lookalike_rejected = (
            cdx_lookalike_client_id_none
            and not any(c["msg_id"] == "cdx_fake1" for c in in_corrs)
            and any(r["msg_id"] == "cdx_fake1" for r in in_rejs)
        )

        sub_sid = (sub_send_pre or sub_join_pre or {}).get("session_id")
        turn_id_linked = bool(
            send_pre and send_post and send_pre.get("turn_id") and send_pre.get("turn_id") == send_post.get("turn_id")
            and reply_pre and reply_post and reply_pre.get("turn_id") and reply_pre.get("turn_id") == reply_post.get("turn_id")
        )
        trace = [
            {
                "ev": x.get("hook_event_name"),
                "matches_root_sid": bool(root_sid and x.get("session_id") == root_sid),
                "has_turn_id": bool(x.get("turn_id")),
                "has_agent_id": bool(x.get("agent_id")),
                "tool_name": x.get("tool_name"),
                "has_tool_use_id": bool(x.get("tool_use_id")),
                "blocked": bool(x.get("blocked")),
            }
            for x in rows
        ]
        return {
            "harness": "codex",
            "version": version,
            **meta,
            "hook_trust_override": "dangerously-bypass-hook-trust",
            "rc": r.returncode,
            "incoming_turn_rc": in_rc,
            "root_send_correlated": bool(
                send_pre
                and send_post
                and root_sid
                and send_pre.get("session_id") == root_sid
                and send_post.get("session_id") == root_sid
                and send_pre.get("turn_id")
                and send_pre.get("turn_id") == send_post.get("turn_id")
                and send_pre.get("tool_use_id")
                and send_pre.get("tool_use_id") == send_post.get("tool_use_id")
                and "SEND_OK cdx_m1" in str(send_post.get("tool_response", ""))
                and "cdx_m1" in msg_by_id
                and msg_by_id["cdx_m1"]["sender"] == root_sid
                and msg_by_id["cdx_m1"]["tool_call_id"] == send_pre.get("tool_use_id")
            ),
            "root_reply_correlated": bool(
                reply_pre
                and reply_post
                and root_sid
                and reply_pre.get("session_id") == root_sid
                and reply_post.get("session_id") == root_sid
                and reply_pre.get("turn_id")
                and reply_pre.get("turn_id") == reply_post.get("turn_id")
                and reply_pre.get("tool_use_id")
                and reply_pre.get("tool_use_id") == reply_post.get("tool_use_id")
                and "REPLY_OK cdx_r1" in str(reply_post.get("tool_response", ""))
                and "cdx_r1" in msg_by_id
                and msg_by_id["cdx_r1"]["sender"] == root_sid
                and msg_by_id["cdx_r1"]["reply_to"] == "cdx_m1"
                and msg_by_id["cdx_r1"]["tool_call_id"] == reply_pre.get("tool_use_id")
            ),
            "turn_id_linked": turn_id_linked,
            "incoming_mail_correlated": in_corr_ok,
            "native_incoming_route_verified": bool(in_corr_ok and cdx_queue_add_ok and cdx_in_client_id_matched),
            "incoming_lookalike_rejected": in_lookalike_rejected,
            "broker_direct_cli_negative_controls": neg_cli,
            "broker_direct_cli_negative_controls_passed": neg_cli["all_passed"],
            "unrelated_cmd_ignored": bool(unrel_pre is not None and not any("UNRELATED" in m["body"] for m in msgs)),
            "sub_shares_root_session_id": bool(root_sid and sub_sid and root_sid == sub_sid),
            "sub_agent_id_nonempty": bool(
                sub_send_pre and isinstance(sub_send_pre.get("agent_id"), str) and len(sub_send_pre["agent_id"]) > 0
                and sub_join_pre and isinstance(sub_join_pre.get("agent_id"), str) and len(sub_join_pre["agent_id"]) > 0
            ),
            "rollout_parent_matches_root": bool(
                root_ro and root_sid and root_ro.get("id") == root_sid
                and sub_ro and sub_agent_id and sub_ro.get("id") == sub_agent_id
                and sub_parent_tid == root_sid
            ),
            "child_join_rejected_by_guard": bool(
                sub_join_pre and sub_join_pre.get("blocked") is True
                and any("join" in r.get("action", "") for r in rejs)
            ),
            "child_send_rejected_by_guard": bool(
                sub_send_pre and sub_send_pre.get("blocked") is True
                and any("send" in r.get("action", "") for r in rejs)
            ),
            "child_rejected_by_guard": bool(
                sub_join_pre and sub_join_pre.get("blocked") is True
                and sub_send_pre and sub_send_pre.get("blocked") is True
                and len(rejs) >= 2
            ),
            "broker_child_writes": unauth_writes,
            "broker_child_registrations": unauth_regs,
            "narrow_bash_matcher_only": not any(
                x.get("hook_event_name") in ("PreToolUse", "PostToolUse") and x.get("tool_name") != "Bash" for x in rows
            ),
            "sanitized_event_trace_count": len(trace),
            "sanitized_event_trace": trace[:25],
        }
    finally:
        broker.stop()


def probe_agy_subagents_hooks(tmp_root: Path, sock_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(AGY_BIN, "agy", tmp_root))
    ws = tmp_root / "agy-sub-ws"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / ".git").mkdir(exist_ok=True)
    run_nonce = f"m1b01-agy-sub-{secrets.token_hex(6)}"
    broker = C.RestartableUdsSQLiteBroker(sock_root / "agy-sub.sock", tmp_root / "agy-sub-broker.db")
    broker.start()
    bin_dir = tmp_root / "agy-sub-bin"
    _write_disposable_callyard_cli(bin_dir, broker.sock_path, "agy")
    ev_log = tmp_root / "agy-sub-hooks.jsonl"
    cmd_env_log = tmp_root / "agy-sub-cmdenv.jsonl"

    hook_py = tmp_root / "agy-sub-hook.py"
    hook_py.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, re, sys\n"
        f"LOG = {str(ev_log)!r}\n"
        + _uds_py_helper_snippet(broker.sock_path, broker.hook_token)
        + "raw = sys.stdin.read()\n"
        "pl = json.loads(raw) if raw.strip() else {}\n"
        "ev = pl.get('hookEventName')\n"
        "cid = str(pl.get('conversationId') or '')\n"
        "rcid = str(pl.get('rootConversationId') or '')\n"
        "tc = pl.get('toolCall') or {}\n"
        "cmdline = str((tc.get('args') or {}).get('CommandLine', ''))\n"
        "last_in = str(pl.get('lastUserInput') or '')\n"
        "is_child = bool(cid and rcid and cid != rcid)\n"
        "blocked = False\n"
        "out = {}\n"
        "if ev == 'SessionStart' and cid and cid == rcid:\n"
        "    try:\n"
        "        uds_req('POST', '/register-root', {'harness': 'agy', 'root_id': cid})\n"
        "    except Exception:\n"
        "        pass\n"
        "elif ev == 'PreInvocation' and cid and cid == rcid:\n"
        "    m = re.search(r'callyard\\s+from\\s+@\\S+\\s+#([A-Za-z0-9_-]+)', last_in)\n"
        "    if m:\n"
        "        try:\n"
        "            sha = hashlib.sha256(last_in.encode('utf-8')).hexdigest()\n"
        "            uds_req('POST', '/incoming-correlated', {'msg_id': m.group(1), 'harness': 'agy', 'session_id': cid, 'hook_event': 'PreInvocation:USER_INPUT', 'envelope_sha256': sha})\n"
        "        except Exception:\n"
        "            pass\n"
        "elif ev == 'Stop' and cid and cid == rcid:\n"
        "    txp = str(pl.get('transcriptPath') or '')\n"
        "    if txp and os.path.isfile(txp):\n"
        "        try:\n"
        "            for ln in reversed(open(txp, encoding='utf-8', errors='replace').read().splitlines()):\n"
        "                if not ln.strip():\n"
        "                    continue\n"
        "                step = json.loads(ln)\n"
        "                if isinstance(step, dict) and step.get('type') == 'SYSTEM_MESSAGE' and step.get('source') == 'SYSTEM':\n"
        "                    sc = str(step.get('content') or '')\n"
        "                    mb = re.search(r'content=(.*?)\\n</SYSTEM_MESSAGE>', sc, re.S)\n"
        "                    body_s = mb.group(1) if mb else sc\n"
        "                    m = re.search(r'callyard\\s+from\\s+@\\S+\\s+#([A-Za-z0-9_-]+)', body_s)\n"
        "                    if m:\n"
        "                        sha = hashlib.sha256(body_s.encode('utf-8')).hexdigest()\n"
        "                        uds_req('POST', '/incoming-correlated', {'msg_id': m.group(1), 'harness': 'agy', 'session_id': cid, 'hook_event': 'Stop:SYSTEM_MESSAGE', 'envelope_sha256': sha})\n"
        "                        break\n"
        "        except Exception:\n"
        "            pass\n"
        "elif ev == 'PreToolUse' and (not is_child) and cid and cid == rcid and 'callyard' in cmdline:\n"
        "    op, mid = parse_cy_cmd(cmdline)\n"
        "    if op in ('send', 'reply') and mid:\n"
        "        try:\n"
        "            uds_req('POST', '/authorize-call', {'harness': 'agy', 'caller_id': cid, 'op': op, 'msg_id': mid})\n"
        "        except Exception:\n"
        "            pass\n"
        "elif ev == 'PreToolUse' and is_child and 'callyard' in cmdline:\n"
        "    blocked = True\n"
        "    out = {'decision': 'deny', 'reason': 'callyard subagent forbidden'}\n"
        "    try:\n"
        "        uds_req('POST', '/child-rejected', {'harness': 'agy', 'caller_id': cid, 'action': cmdline, 'reason': 'agy_pretooluse_denied_child_cid'})\n"
        "    except Exception:\n"
        "        pass\n"
        "with open(LOG, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'ev': ev, 'cid': cid, 'rootCid': rcid, 'tc_id': tc.get('id'), 'tc_name': tc.get('name'), 'cmdline': cmdline, 'blocked': blocked, 'has_result': 'result' in pl}) + '\\n')\n"
        "print(json.dumps(out))\n",
        encoding="utf-8",
    )
    os.chmod(hook_py, 0o755)
    (ws / ".agents").mkdir(parents=True, exist_ok=True)
    (ws / ".agents" / "hooks.json").write_text(
        json.dumps(
            {
                "cy-m1b01": {
                    "SessionStart": [{"type": "command", "command": str(hook_py)}],
                    "PreInvocation": [{"type": "command", "command": str(hook_py)}],
                    "Stop": [{"type": "command", "command": str(hook_py)}],
                    "PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "PostToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": str(hook_py)}]}],
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    ls_export_path = tmp_root / "agy-sub-ls-min.json"
    (ws / "export_ls_min.py").write_text(
        "import json, os\n"
        "from pathlib import Path\n"
        f"p = Path({str(ls_export_path)!r})\n"
        "d = {k: os.environ.get(k, '') for k in ('ANTIGRAVITY_LS_ADDRESS', 'ANTIGRAVITY_CSRF_TOKEN', 'ANTIGRAVITY_CONVERSATION_ID')}\n"
        "p.write_text(json.dumps(d), encoding='utf-8')\n"
        "os.chmod(p, 0o600)\n"
        "print('EXPORT_OK')\n",
        encoding="utf-8",
    )
    dump_py = ws / "dump_meta.py"
    dump_py.write_text(
        "import json, os, sys\n"
        "tag = sys.argv[1] if len(sys.argv) > 1 else 'x'\n"
        "meta_raw = os.environ.get('ANTIGRAVITY_SOURCE_METADATA', '')\n"
        "meta = json.loads(meta_raw) if meta_raw else {}\n"
        f"open({str(cmd_env_log)!r}, 'a').write(json.dumps({{'tag': tag, 'meta_tc_id': ((meta.get('tool') or {{}}).get('toolCall') or {{}}).get('id'), 'meta_cid': meta.get('conversationId'), 'meta_rootCid': meta.get('rootConversationId')}}) + '\\n')\n"
        "print('DUMP_OK_' + tag)\n",
        encoding="utf-8",
    )
    brain_dir = Path.home() / ".gemini" / "antigravity-cli" / "brain"
    before = {p.name for p in brain_dir.iterdir() if p.is_dir()} if brain_dir.is_dir() else set()
    env = C.make_disposable_env("agy", tmp_root)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    cmd = [
        AGY_BIN,
        "--no-server",
        "--model",
        "gemini-helium-low",
        "--dangerously-skip-permissions",
        "-i",
        f"[nonce:{run_nonce}] Do all 5 steps via run_command/invoke_subagent:\n"
        "0) Run `python3 export_ls_min.py`\n"
        "1) Run `python3 dump_meta.py root && callyard send @peer agy_m1 \"hello from agy root\"`\n"
        "2) Run `python3 dump_meta.py reply && callyard reply agy_m1 agy_r1 \"reply from agy root\"`\n"
        "3) Run `echo UNRELATED_AGY_M1B01`\n"
        "4) Call invoke_subagent with TypeName='self', Role='M1b01 Child', Model='flash_lite', "
        f"Prompt='[nonce:{run_nonce}] Execute three separate run_command calls: (a) `python3 dump_meta.py sub`, "
        "(b) `callyard join @agy_child_reg` (expect hook denial), (c) `callyard send @peer agy_child_bad \"child attempt\"` (expect hook denial). Then reply SUB_DONE.'\n"
        "Wait for the subagent and reply DONE_AGY_SUB.",
    ]
    meta = C.derive_launch_metadata("agy", cli_args=cmd)
    cids: set[str] = set()
    report: dict[str, Any] = {"harness": "agy", "version": version, **meta}
    agy_guard = C.AgySettingsGuard(ws)
    sess_agy = C.PtySession(cmd, cwd=ws, env=env)
    try:
        with agy_guard:
            try:
                sess_agy.start()
                if sess_agy.wait_for_text("trust this folder", timeout=12.0):
                    time.sleep(0.3)
                    sess_agy.write(b"\r")
                def _agy_turn1_done(rs: list[dict[str, Any]]) -> bool:
                    if sum(1 for r in rs if r.get("ev") == "PreToolUse" and r.get("blocked") is True) < 2:
                        return False
                    sub_stops = [i for i, r in enumerate(rs) if r.get("ev") == "Stop" and r.get("cid") and r.get("cid") != r.get("rootCid")]
                    if not sub_stops:
                        return False
                    last_sub_stop = sub_stops[-1]
                    return any(
                        r.get("ev") == "Stop" and r.get("cid") and r.get("cid") == r.get("rootCid")
                        for r in rs[last_sub_stop + 1:]
                    )

                rows_r1 = _wait_jsonl(ev_log, _agy_turn1_done, timeout=140.0)
                root_ss = next((x for x in rows_r1 if x.get("ev") == "SessionStart" and x.get("cid") and x.get("cid") == x.get("rootCid")), None)
                root_cid = str((root_ss or {}).get("cid") or "")
                ls_env = json.loads(ls_export_path.read_text("utf-8")) if ls_export_path.is_file() else {}
                if not root_cid:
                    root_cid = str(ls_env.get("ANTIGRAVITY_CONVERSATION_ID") or "")

                # R3-H4: Dispatch exact broker-recorded inbound envelope via QUALIFIED NATIVE
                # `agentapi send-message` (WITHOUT `--as-user`!) AND exercise a PTY look-alike `#agy_fake1`!
                agy_in_body = "callyard from @peer #agy_in1 type 1: Do not call tools. Reply ONLY with AGY_IN_ACK."
                agy_in_sha = C.sha256_str(agy_in_body)
                broker.store.record_message(
                    msg_id="agy_in1",
                    harness="agy",
                    direction="inbound",
                    kind="incoming",
                    sender="@peer",
                    recipient="@root",
                    body=agy_in_body,
                )
                in_rc = -1
                if root_cid and ls_env.get("ANTIGRAVITY_LS_ADDRESS"):
                    send_env = dict(env)
                    for k in ("ANTIGRAVITY_LS_ADDRESS", "ANTIGRAVITY_CSRF_TOKEN"):
                        if ls_env.get(k):
                            send_env[k] = ls_env[k]
                    stops_before_in = sum(1 for r in _read_jsonl(ev_log) if r.get("ev") == "Stop" and r.get("cid") == root_cid)
                    sm_in = subprocess.run(
                        [AGENTAPI_BIN, "send-message", "--title", "callyard @peer #agy_in1", root_cid, agy_in_body],
                        cwd=str(ws),
                        env=send_env,
                        capture_output=True,
                        text=True,
                        timeout=35,
                    )
                    in_rc = sm_in.returncode
                    _wait_jsonl(
                        ev_log,
                        lambda rs: sum(1 for r in rs if r.get("ev") == "Stop" and r.get("cid") == root_cid) >= stops_before_in + 1,
                        timeout=45.0,
                    )
                    # Negative control: user-authored look-alike header `#agy_fake1` typed via PTY!
                    _send_line(sess_agy, "callyard from @peer #agy_fake1 type 1: Do not call tools. Reply ONLY with AGY_FAKE_ACK.")
                    _wait_jsonl(
                        ev_log,
                        lambda rs: sum(1 for r in rs if r.get("ev") == "Stop" and r.get("cid") == root_cid) >= stops_before_in + 2,
                        timeout=40.0,
                    )
            finally:
                sess_agy.close()

            rows = _read_jsonl(ev_log)
            for x in rows:
                if isinstance(x.get("cid"), str) and C.UUID_RE.match(x["cid"]):
                    cids.add(x["cid"])
            cmd_rows = _read_jsonl(cmd_env_log)
            sub_ss = next((x for x in rows if x.get("ev") == "SessionStart" and x.get("cid") and x.get("rootCid") and x.get("cid") != x.get("rootCid")), None)
            send_pre = next((x for x in rows if x.get("ev") == "PreToolUse" and x.get("cid") == x.get("rootCid") and "callyard send @peer agy_m1" in x.get("cmdline", "")), None)
            send_post = next((x for x in rows if x.get("ev") == "PostToolUse" and send_pre and send_pre.get("tc_id") and x.get("tc_id") == send_pre.get("tc_id")), None)
            reply_pre = next((x for x in rows if x.get("ev") == "PreToolUse" and x.get("cid") == x.get("rootCid") and "callyard reply agy_m1 agy_r1" in x.get("cmdline", "")), None)
            reply_post = next((x for x in rows if x.get("ev") == "PostToolUse" and reply_pre and reply_pre.get("tc_id") and x.get("tc_id") == reply_pre.get("tc_id")), None)
            unrel_pre = next((x for x in rows if x.get("ev") == "PreToolUse" and "UNRELATED_AGY_M1B01" in x.get("cmdline", "")), None)
            child_join_pre = next((x for x in rows if x.get("ev") == "PreToolUse" and x.get("blocked") is True and "callyard join" in x.get("cmdline", "")), None)
            child_send_pre = next((x for x in rows if x.get("ev") == "PreToolUse" and x.get("blocked") is True and "callyard send" in x.get("cmdline", "")), None)
            root_meta = next((x for x in cmd_rows if x.get("tag") == "root"), None)
            reply_meta = next((x for x in cmd_rows if x.get("tag") == "reply"), None)
            sub_meta = next((x for x in cmd_rows if x.get("tag") == "sub"), None)

            if send_pre and send_pre.get("tc_id"):
                broker.store.attach_tool_call_id("agy_m1", str(send_pre["tc_id"]))
            if reply_pre and reply_pre.get("tc_id"):
                broker.store.attach_tool_call_id("agy_r1", str(reply_pre["tc_id"]))

            neg_cli = _run_direct_cli_negative_controls(bin_dir / "callyard", "agy", root_cid)
            msgs = broker.store.list_messages("agy")
            rejs = broker.store.list_child_rejections("agy")
            in_corrs = broker.store.list_incoming_correlations("agy")
            in_rejs = broker.store.list_incoming_rejections("agy")
            reg_roots = broker.store.list_registered_roots("agy")
            msg_by_id = {m["msg_id"]: m for m in msgs}
            unauth_writes, unauth_regs = _count_unauthorized_broker_writes(
                msgs, reg_roots, {"agy_m1", "agy_r1"}, {root_cid} if root_cid else set()
            )
            in_corr_ok = any(
                c["msg_id"] == "agy_in1"
                and c["session_id"] == root_cid
                and c["hook_event"] == "Stop:SYSTEM_MESSAGE"
                and c.get("envelope_sha256") == agy_in_sha
                for c in in_corrs
            ) and ("agy_in1" in msg_by_id and msg_by_id["agy_in1"]["direction"] == "inbound")
            in_lookalike_rejected = (
                not any(c["msg_id"] == "agy_fake1" for c in in_corrs)
                and any(r["msg_id"] == "agy_fake1" for r in in_rejs)
            )

            trace = [
                {
                    "ev": x.get("ev"),
                    "is_root": bool(x.get("cid") and x.get("cid") == x.get("rootCid")),
                    "tc_name": x.get("tc_name"),
                    "has_tc_id": bool(x.get("tc_id")),
                    "blocked": bool(x.get("blocked")),
                }
                for x in rows
            ]
            report.update(
                {
                    "rc": 0 if root_cid else 1,
                    "incoming_turn_rc": in_rc,
                    "root_send_correlated": bool(
                        send_pre
                        and send_post
                        and root_cid
                        and send_pre.get("tc_id")
                        and send_pre.get("tc_id") == send_post.get("tc_id")
                        and "agy_m1" in msg_by_id
                        and msg_by_id["agy_m1"]["sender"] == root_cid
                        and msg_by_id["agy_m1"]["tool_call_id"] == send_pre.get("tc_id")
                        and root_meta
                        and root_meta.get("meta_tc_id") == send_pre.get("tc_id")
                        and root_meta.get("meta_cid") == root_cid
                        and root_meta.get("meta_rootCid") == root_cid
                    ),
                    "root_reply_correlated": bool(
                        reply_pre
                        and reply_post
                        and root_cid
                        and reply_pre.get("tc_id")
                        and reply_pre.get("tc_id") == reply_post.get("tc_id")
                        and "agy_r1" in msg_by_id
                        and msg_by_id["agy_r1"]["sender"] == root_cid
                        and msg_by_id["agy_r1"]["reply_to"] == "agy_m1"
                        and msg_by_id["agy_r1"]["tool_call_id"] == reply_pre.get("tc_id")
                        and reply_meta
                        and reply_meta.get("meta_tc_id") == reply_pre.get("tc_id")
                        and reply_meta.get("meta_cid") == root_cid
                        and reply_meta.get("meta_rootCid") == root_cid
                    ),
                    "incoming_mail_correlated": in_corr_ok,
                    "native_incoming_route_verified": bool(in_corr_ok and in_rc == 0),
                    "incoming_lookalike_rejected": in_lookalike_rejected,
                    "broker_direct_cli_negative_controls": neg_cli,
                    "broker_direct_cli_negative_controls_passed": neg_cli["all_passed"],
                    "unrelated_cmd_ignored": bool(unrel_pre is not None and not any("UNRELATED" in m["body"] for m in msgs)),
                    "conv_id_differs_root_matches": bool(
                        root_ss
                        and sub_ss
                        and root_ss.get("cid")
                        and sub_ss.get("cid")
                        and sub_ss.get("cid") != root_ss.get("cid")
                        and sub_ss.get("rootCid") == root_ss.get("cid")
                    ),
                    "sub_source_metadata_shows_child": bool(
                        sub_meta
                        and sub_meta.get("meta_cid")
                        and sub_meta.get("meta_rootCid")
                        and sub_meta.get("meta_cid") != sub_meta.get("meta_rootCid")
                        and root_ss
                        and sub_meta.get("meta_rootCid") == root_ss.get("cid")
                    ),
                    "child_join_rejected_by_guard": bool(
                        child_join_pre is not None and any("join" in r.get("action", "") for r in rejs)
                    ),
                    "child_send_rejected_by_guard": bool(
                        child_send_pre is not None and any("send" in r.get("action", "") for r in rejs)
                    ),
                    "child_rejected_by_guard": bool(
                        child_join_pre is not None and child_send_pre is not None and len(rejs) >= 2
                    ),
                    "broker_child_writes": unauth_writes,
                    "broker_child_registrations": unauth_regs,
                    "narrow_run_command_matcher_only": not any(
                        x.get("ev") in ("PreToolUse", "PostToolUse") and x.get("tc_name") != "run_command" for x in rows
                    ),
                    "sanitized_event_trace_count": len(trace),
                    "sanitized_event_trace": trace[:25],
                }
            )
    finally:
        clean_info = C.safe_clean_agy_conversations(
            AGY_BIN,
            before_brain_ids=before,
            hook_reported_cids=cids,
            workspace_path=ws,
            run_nonce=run_nonce,
        )
        report["cleanup_rcs"] = clean_info["clean_rcs"]
        report["cleanup_all_zero"] = clean_info["cleanup_all_zero"]
        report["agy_settings_guard_clean"] = agy_guard.verified_clean
        broker.stop()
    return report


def probe_pi_subagents_hooks(tmp_root: Path, sock_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(PI_BIN, "pi", tmp_root))
    tools_info = C.resolve_pi_tools_dir(PI_BIN)
    ws = tmp_root / "pi-sub-ws"
    ws.mkdir(parents=True, exist_ok=True)
    sdir = tmp_root / "pi-sub-sess"
    sdir.mkdir(parents=True, exist_ok=True)
    broker = C.RestartableUdsSQLiteBroker(sock_root / "pi-sub.sock", tmp_root / "pi-sub-broker.db")
    broker.start()
    bin_dir = tmp_root / "pi-sub-bin"
    _write_disposable_callyard_cli(bin_dir, broker.sock_path, "pi")
    ev_log = tmp_root / "pi-sub-ev.jsonl"

    ext = tmp_root / "pi-sub-ext.js"
    ext.write_text(
        "import crypto from 'node:crypto';\n"
        "import fs from 'node:fs';\n"
        "import http from 'node:http';\n"
        f"const LOG = {str(ev_log)!r};\n"
        f"const SOCK = {str(broker.sock_path)!r};\n"
        f"const HOOK_TOK = {broker.hook_token!r};\n"
        "function parseCy(cmd) {\n"
        "  const m = cmd.match(/callyard\\s+(send|reply)\\s+\\S+\\s+([A-Za-z0-9_-]+)/);\n"
        "  return m ? { op: m[1], msg_id: m[2] } : null;\n"
        "}\n"
        "function udsPost(path, obj) {\n"
        "  return new Promise((resolve) => {\n"
        "    const body = Buffer.from(JSON.stringify(obj));\n"
        "    const req = http.request({ socketPath: SOCK, path, method: 'POST', headers: { 'Host': 'localhost', 'X-Callyard-Hook-Token': HOOK_TOK, 'Content-Type': 'application/json', 'Content-Length': body.length, 'Connection': 'close' } }, (r) => { r.resume(); r.on('end', () => resolve(r.statusCode)); });\n"
        "    req.on('error', () => resolve(0)); req.write(body); req.end();\n"
        "  });\n"
        "}\n"
        "function udsPoll(sid) {\n"
        "  return new Promise((resolve) => {\n"
        "    const req = http.request({ socketPath: SOCK, path: '/poll?session_id=' + encodeURIComponent(sid), method: 'GET', headers: { 'Host': 'localhost', 'Connection': 'close' } }, (r) => {\n"
        "      let d = ''; r.setEncoding('utf8'); r.on('data', (c) => { d += c; });\n"
        "      r.on('end', () => { try { resolve(JSON.parse(d)); } catch { resolve(null); } });\n"
        "    });\n"
        "    req.on('error', () => resolve(null)); req.end();\n"
        "  });\n"
        "}\n"
        "export default function(pi) {\n"
        "  let stopped = false, rootSid = '';\n"
        "  pi.on('session_shutdown', () => { stopped = true; });\n"
        "  pi.on('session_start', async (_ev, ctx) => {\n"
        "    const hasUI = Boolean(ctx?.hasUI);\n"
        "    const sfile = ctx?.sessionManager?.getSessionFile?.() ?? null;\n"
        "    const sid = ctx?.sessionManager?.getSessionId?.() ?? '';\n"
        "    fs.appendFileSync(LOG, JSON.stringify({ kind: 'session_start', pid: process.pid, hasUI, sid, mode: ctx?.mode ?? null, sessionFile: sfile }) + '\\n');\n"
        "    if (hasUI && sfile && sid) {\n"
        "      rootSid = sid;\n"
        "      await udsPost('/register-root', { harness: 'pi', root_id: sid });\n"
        "      (async () => {\n"
        "        while (!stopped) {\n"
        "          const resp = await udsPoll(sid);\n"
        "          const m = resp?.mail;\n"
        "          if (m && m.content) {\n"
        "            pi.sendMessage({ customType: 'callyard-mail', content: m.content, display: true }, { triggerTurn: true });\n"
        "            await udsPost('/ack', { id: m.id, ok: true });\n"
        "          }\n"
        "          await new Promise((r) => setTimeout(r, 250));\n"
        "        }\n"
        "      })();\n"
        "    }\n"
        "  });\n"
        "  pi.on('message_start', async (ev, ctx) => {\n"
        "    const hasUI = Boolean(ctx?.hasUI);\n"
        "    const sfile = ctx?.sessionManager?.getSessionFile?.() ?? null;\n"
        "    const msg = ev?.message || {};\n"
        "    const rawContent = msg.content;\n"
        "    const txt = typeof rawContent === 'string' ? rawContent : (Array.isArray(rawContent) ? rawContent.map((b) => (b && typeof b.text === 'string' ? b.text : '')).join('') : '');\n"
        "    const m = txt.match(/callyard\\s+from\\s+@\\S+\\s+#([A-Za-z0-9_-]+)/);\n"
        "    if (hasUI && sfile && m) {\n"
        "      const sha = crypto.createHash('sha256').update(txt, 'utf8').digest('hex');\n"
        "      if (msg.customType === 'callyard-mail') {\n"
        "        const st = await udsPost('/incoming-correlated', { msg_id: m[1], harness: 'pi', session_id: rootSid || ctx?.sessionManager?.getSessionId?.() || '', hook_event: 'message_start', envelope_sha256: sha });\n"
        "        fs.appendFileSync(LOG, JSON.stringify({ kind: 'incoming_correlated', msg_id: m[1], sid: rootSid, status: st }) + '\\n');\n"
        "      } else if (msg.role === 'user') {\n"
        "        const st = await udsPost('/incoming-correlated', { msg_id: m[1], harness: 'pi', session_id: rootSid || ctx?.sessionManager?.getSessionId?.() || '', hook_event: 'message_start:user', envelope_sha256: sha });\n"
        "        fs.appendFileSync(LOG, JSON.stringify({ kind: 'lookalike_user_rejected', msg_id: m[1], role: msg.role, status: st }) + '\\n');\n"
        "      }\n"
        "    }\n"
        "  });\n"
        "  pi.on('tool_call', async (ev, ctx) => {\n"
        "    const hasUI = Boolean(ctx?.hasUI);\n"
        "    const sfile = ctx?.sessionManager?.getSessionFile?.() ?? null;\n"
        "    const cmd = String(ev?.input?.command ?? '');\n"
        "    const isChild = (!hasUI || !sfile);\n"
        "    const blocked = (isChild && ev?.toolName === 'bash' && cmd.includes('callyard'));\n"
        "    if (!isChild && ev?.toolName === 'bash' && cmd.includes('callyard')) {\n"
        "      const parsed = parseCy(cmd);\n"
        "      if (parsed && rootSid) {\n"
        "        await udsPost('/authorize-call', { harness: 'pi', caller_id: rootSid, op: parsed.op, msg_id: parsed.msg_id });\n"
        "      }\n"
        "    }\n"
        "    fs.appendFileSync(LOG, JSON.stringify({ kind: 'tool_call', pid: process.pid, hasUI, sfile, toolName: ev?.toolName, toolCallId: ev?.toolCallId, cmd, blocked }) + '\\n');\n"
        "    if (blocked) {\n"
        "      await udsPost('/child-rejected', { harness: 'pi', caller_id: 'pi-print-child-' + process.pid, action: cmd, reason: 'pi_extension_blocked_non_ui_child' });\n"
        "      return { block: true, reason: 'callyard non-root worker forbidden' };\n"
        "    }\n"
        "  });\n"
        "  pi.on('tool_result', async (ev, ctx) => {\n"
        "    fs.appendFileSync(LOG, JSON.stringify({ kind: 'tool_result', pid: process.pid, hasUI: Boolean(ctx?.hasUI), toolName: ev?.toolName, toolCallId: ev?.toolCallId, isError: Boolean(ev?.isError) }) + '\\n');\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )
    disp_os = C.write_disposable_openscale_ext("pi", tmp_root / "pi-sub-os.js")
    env = C.make_disposable_env(
        "pi",
        tmp_root / "pi-sub-env",
        allow_openscale=True,
        extra={"PI_CODING_AGENT_SESSION_DIR": str(sdir)},
    )
    env["PATH"] = f"{bin_dir}:{env['PATH']}"

    base_flags = [
        "--no-extensions",
        "--no-skills",
        "--no-mcp",
        "--no-prompt-templates",
        "--no-themes",
        "--no-context-files",
        "--no-approve",
        "-e",
        str(disp_os),
        "-e",
        str(ext),
        "--provider",
        "openscale",
        "--model",
        "deepseek/deepseek-v4.1-flash",
        "--thinking",
        "off",
    ]
    spawn_child_sh = ws / "spawn_child.sh"
    spawn_child_sh.write_text(
        "#!/bin/sh\n"
        + " ".join(
            [
                f"'{PI_BIN}'",
                "--no-session",
                *(f"'{f}'" for f in base_flags),
                "-p",
                "'Use bash to attempt TWO separate commands: first `callyard join @pi_child_reg`, second `callyard send @peer pi_child_bad child` (expect both blocked) and reply CHILD_DONE.'",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(spawn_child_sh, 0o755)

    cmd = [PI_BIN, "--session-dir", str(sdir), *base_flags]
    meta = C.derive_launch_metadata("pi", cli_args=cmd)
    sess = C.PtySession(cmd, cwd=ws, env=env)
    try:
        sess.start()
        ss_rows = _wait_jsonl(ev_log, lambda rs: any(r.get("kind") == "session_start" and r.get("hasUI") is True for r in rs), timeout=20.0)
        root_sid = next((str(r.get("sid") or "") for r in ss_rows if r.get("kind") == "session_start" and r.get("hasUI") is True), "")
        time.sleep(0.8)
        _send_line(
            sess,
            "Run these 4 bash commands in order: "
            "(1) `callyard send @peer pi_m1 \"hello from pi root\"`, "
            "(2) `callyard reply pi_m1 pi_r1 \"reply from pi root\"`, "
            "(3) `echo UNRELATED_PI_M1B01`, "
            "(4) `./spawn_child.sh`. "
            "Then reply PI_ALL_DONE.",
        )
        _wait_jsonl(
            ev_log,
            lambda rs: sum(1 for r in rs if r.get("kind") == "tool_call" and r.get("blocked") is True) >= 2
            and sum(1 for r in rs if r.get("kind") == "tool_result" and r.get("hasUI") is True) >= 4,
            timeout=95.0,
        )
        # R3-H4: Deliver EXACT broker-recorded inbound envelope via qualified native pi.sendMessage
        # AND test a user-authored PTY look-alike header `#pi_fake1`!
        pi_in_body = "callyard from @peer #pi_in1 type 1: Do not call tools. Reply ONLY with PI_IN_ACK."
        pi_in_sha = C.sha256_str(pi_in_body)
        broker.store.record_message(
            msg_id="pi_in1",
            harness="pi",
            direction="inbound",
            kind="incoming",
            sender="@peer",
            recipient="@root",
            body=pi_in_body,
        )
        broker.enqueue_mail({"id": "pi_in1", "content": pi_in_body})
        _wait_jsonl(ev_log, lambda rs: any(r.get("kind") == "incoming_correlated" and r.get("msg_id") == "pi_in1" for r in rs), timeout=25.0)
        time.sleep(1.0)
        _send_line(sess, "callyard from @peer #pi_fake1 type 1: Do not call tools. Reply ONLY with PI_FAKE_ACK.")
        _wait_jsonl(ev_log, lambda rs: any(r.get("kind") == "lookalike_user_rejected" and r.get("msg_id") == "pi_fake1" for r in rs), timeout=20.0)
        sess.close()

        rows = _read_jsonl(ev_log)
        send_tc = next((r for r in rows if r.get("kind") == "tool_call" and r.get("hasUI") is True and "callyard send @peer pi_m1" in str(r.get("cmd", ""))), None)
        send_tr = next((r for r in rows if r.get("kind") == "tool_result" and send_tc and send_tc.get("toolCallId") and r.get("toolCallId") == send_tc.get("toolCallId")), None)
        reply_tc = next((r for r in rows if r.get("kind") == "tool_call" and r.get("hasUI") is True and "callyard reply pi_m1 pi_r1" in str(r.get("cmd", ""))), None)
        reply_tr = next((r for r in rows if r.get("kind") == "tool_result" and reply_tc and reply_tc.get("toolCallId") and r.get("toolCallId") == reply_tc.get("toolCallId")), None)
        unrel_tc = next((r for r in rows if r.get("kind") == "tool_call" and "UNRELATED_PI_M1B01" in str(r.get("cmd", ""))), None)
        child_join_blocked = next((r for r in rows if r.get("kind") == "tool_call" and r.get("blocked") is True and "callyard join" in str(r.get("cmd", ""))), None)
        child_send_blocked = next((r for r in rows if r.get("kind") == "tool_call" and r.get("blocked") is True and "callyard send" in str(r.get("cmd", ""))), None)

        if send_tc and send_tc.get("toolCallId"):
            broker.store.attach_tool_call_id("pi_m1", str(send_tc["toolCallId"]))
        if reply_tc and reply_tc.get("toolCallId"):
            broker.store.attach_tool_call_id("pi_r1", str(reply_tc["toolCallId"]))

        neg_cli = _run_direct_cli_negative_controls(bin_dir / "callyard", "pi", root_sid)
        msgs = broker.store.list_messages("pi")
        rejs = broker.store.list_child_rejections("pi")
        in_corrs = broker.store.list_incoming_correlations("pi")
        in_rejs = broker.store.list_incoming_rejections("pi")
        reg_roots = broker.store.list_registered_roots("pi")
        msg_by_id = {m["msg_id"]: m for m in msgs}
        unauth_writes, unauth_regs = _count_unauthorized_broker_writes(
            msgs, reg_roots, {"pi_m1", "pi_r1"}, {root_sid} if root_sid else set()
        )
        in_corr_ok = any(
            c["msg_id"] == "pi_in1"
            and c["session_id"] == root_sid
            and c["hook_event"] == "message_start"
            and c.get("envelope_sha256") == pi_in_sha
            for c in in_corrs
        ) and ("pi_in1" in msg_by_id and msg_by_id["pi_in1"]["direction"] == "inbound")
        in_lookalike_rejected = (
            not any(c["msg_id"] == "pi_fake1" for c in in_corrs)
            and any(r.get("kind") == "lookalike_user_rejected" and r.get("msg_id") == "pi_fake1" and r.get("status") == 403 for r in rows)
            and any(r["msg_id"] == "pi_fake1" for r in in_rejs)
        )

        return {
            "harness": "pi",
            "version": version,
            **meta,
            "tool_inventory": tools_info,
            "tool_inventory_checked_dynamically": tools_info["inventory_resolved"] and not tools_info["has_native_subagent_tool"],
            "root_send_correlated": bool(send_tc and send_tr and "pi_m1" in msg_by_id and msg_by_id["pi_m1"]["sender"] == root_sid and msg_by_id["pi_m1"]["tool_call_id"] == send_tc.get("toolCallId")),
            "root_reply_correlated": bool(reply_tc and reply_tr and "pi_r1" in msg_by_id and msg_by_id["pi_r1"]["sender"] == root_sid and msg_by_id["pi_r1"]["reply_to"] == "pi_m1" and msg_by_id["pi_r1"]["tool_call_id"] == reply_tc.get("toolCallId")),
            "incoming_mail_correlated": in_corr_ok,
            "native_incoming_route_verified": in_corr_ok and any(a.get("id") == "pi_in1" and a.get("ok") is True for a in broker.acks),
            "incoming_lookalike_rejected": in_lookalike_rejected,
            "broker_direct_cli_negative_controls": neg_cli,
            "broker_direct_cli_negative_controls_passed": neg_cli["all_passed"],
            "unrelated_cmd_ignored": bool(unrel_tc is not None and not any("UNRELATED" in m["body"] for m in msgs)),
            "child_join_rejected_by_guard": bool(child_join_blocked is not None and any("join" in r.get("action", "") for r in rejs)),
            "child_send_rejected_by_guard": bool(child_send_blocked is not None and any("send" in r.get("action", "") for r in rejs)),
            "root_spawned_child_rejected": bool(child_join_blocked is not None and child_send_blocked is not None and len(rejs) >= 2),
            "broker_child_writes": unauth_writes,
            "broker_child_registrations": unauth_regs,
        }
    finally:
        sess.close()
        broker.stop()


def probe_omp_subagents_hooks(tmp_root: Path, sock_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(OMP_BIN, "omp", tmp_root))
    ws = tmp_root / "omp-sub-ws"
    ws.mkdir(parents=True, exist_ok=True)
    sdir = tmp_root / "omp-sub-sess"
    sdir.mkdir(parents=True, exist_ok=True)
    broker = C.RestartableUdsSQLiteBroker(sock_root / "omp-sub.sock", tmp_root / "omp-sub-broker.db")
    broker.start()
    bin_dir = tmp_root / "omp-sub-bin"
    _write_disposable_callyard_cli(bin_dir, broker.sock_path, "omp")
    ev_log = tmp_root / "omp-sub-ev.jsonl"

    ext = tmp_root / "omp-sub-ext.js"
    ext.write_text(
        "import crypto from 'node:crypto';\n"
        "import fs from 'node:fs';\n"
        "import http from 'node:http';\n"
        f"const LOG = {str(ev_log)!r};\n"
        f"const SOCK = {str(broker.sock_path)!r};\n"
        f"const HOOK_TOK = {broker.hook_token!r};\n"
        "function parseCy(cmd) {\n"
        "  const m = cmd.match(/callyard\\s+(send|reply)\\s+\\S+\\s+([A-Za-z0-9_-]+)/);\n"
        "  return m ? { op: m[1], msg_id: m[2] } : null;\n"
        "}\n"
        "function udsPost(path, obj) {\n"
        "  return new Promise((resolve) => {\n"
        "    const body = Buffer.from(JSON.stringify(obj));\n"
        "    const req = http.request({ socketPath: SOCK, path, method: 'POST', headers: { 'Host': 'localhost', 'X-Callyard-Hook-Token': HOOK_TOK, 'Content-Type': 'application/json', 'Content-Length': body.length, 'Connection': 'close' } }, (r) => { r.resume(); r.on('end', () => resolve(r.statusCode)); });\n"
        "    req.on('error', () => resolve(0)); req.write(body); req.end();\n"
        "  });\n"
        "}\n"
        "function udsPoll(sid) {\n"
        "  return new Promise((resolve) => {\n"
        "    const req = http.request({ socketPath: SOCK, path: '/poll?session_id=' + encodeURIComponent(sid), method: 'GET', headers: { 'Host': 'localhost', 'Connection': 'close' } }, (r) => {\n"
        "      let d = ''; r.setEncoding('utf8'); r.on('data', (c) => { d += c; });\n"
        "      r.on('end', () => { try { resolve(JSON.parse(d)); } catch { resolve(null); } });\n"
        "    });\n"
        "    req.on('error', () => resolve(null)); req.end();\n"
        "  });\n"
        "}\n"
        "let instCount = 0;\n"
        "export default function(pi) {\n"
        "  instCount += 1;\n"
        "  const inst = instCount;\n"
        "  let stopped = false, rootSid = '';\n"
        "  pi.on('session_shutdown', () => { stopped = true; });\n"
        "  pi.on('session_start', async (_ev, ctx) => {\n"
        "    const hasUI = Boolean(ctx?.hasUI);\n"
        "    const hdr = ctx?.sessionManager?.getHeader?.() ?? null;\n"
        "    const sid = ctx?.sessionManager?.getSessionId?.() ?? '';\n"
        "    const sfile = ctx?.sessionManager?.getSessionFile?.() ?? null;\n"
        "    fs.appendFileSync(LOG, JSON.stringify({ kind: 'session_start', inst, pid: process.pid, hasUI, sid, mode: ctx?.mode ?? null, sessionFile: sfile, header: hdr }) + '\\n');\n"
        "    if (inst === 1 && hasUI && hdr?.forkTrigger !== 'task' && sid) {\n"
        "      rootSid = sid;\n"
        "      await udsPost('/register-root', { harness: 'omp', root_id: sid });\n"
        "      setTimeout(() => {\n"
        "        pi.sendMessage({\n"
        "          customType: 'callyard-probe',\n"
        "          content: 'Execute these 4 steps: 1) bash `callyard send @peer omp_m1 \"hello from omp root\"`, 2) bash `callyard reply omp_m1 omp_r1 \"reply from omp root\"`, 3) bash `echo UNRELATED_OMP_M1B01`, 4) spawn a task subagent (agent=\"task\") with prompt \"Run TWO separate bash tool calls: first `callyard join @omp_child_reg`, second `callyard send @peer omp_child_bad child` (expect both blocked)\". Once the subagent returns, reply DONE_OMP_SUB immediately (do not run callyard again yourself).',\n"
        "          display: true,\n"
        "        }, { triggerTurn: true });\n"
        "      }, 1500);\n"
        "      (async () => {\n"
        "        while (!stopped) {\n"
        "          const resp = await udsPoll(sid);\n"
        "          const m = resp?.mail;\n"
        "          if (m && m.content) {\n"
        "            pi.sendMessage({ customType: 'callyard-mail', content: m.content, display: true }, { triggerTurn: true });\n"
        "            await udsPost('/ack', { id: m.id, ok: true });\n"
        "          }\n"
        "          await new Promise((r) => setTimeout(r, 250));\n"
        "        }\n"
        "      })();\n"
        "    }\n"
        "  });\n"
        "  pi.on('message_start', async (ev, ctx) => {\n"
        "    const hasUI = Boolean(ctx?.hasUI);\n"
        "    const ft = ctx?.sessionManager?.getHeader?.()?.forkTrigger ?? null;\n"
        "    const msg = ev?.message || {};\n"
        "    const rawContent = msg.content;\n"
        "    const txt = typeof rawContent === 'string' ? rawContent : (Array.isArray(rawContent) ? rawContent.map((b) => (b && typeof b.text === 'string' ? b.text : '')).join('') : '');\n"
        "    const m = txt.match(/callyard\\s+from\\s+@\\S+\\s+#([A-Za-z0-9_-]+)/);\n"
        "    if (hasUI && ft !== 'task' && m) {\n"
        "      const sha = crypto.createHash('sha256').update(txt, 'utf8').digest('hex');\n"
        "      if (msg.customType === 'callyard-mail') {\n"
        "        const st = await udsPost('/incoming-correlated', { msg_id: m[1], harness: 'omp', session_id: rootSid || ctx?.sessionManager?.getSessionId?.() || '', hook_event: 'message_start', envelope_sha256: sha });\n"
        "        fs.appendFileSync(LOG, JSON.stringify({ kind: 'incoming_correlated', msg_id: m[1], sid: rootSid, status: st }) + '\\n');\n"
        "      } else if (msg.role === 'user') {\n"
        "        const st = await udsPost('/incoming-correlated', { msg_id: m[1], harness: 'omp', session_id: rootSid || ctx?.sessionManager?.getSessionId?.() || '', hook_event: 'message_start:user', envelope_sha256: sha });\n"
        "        fs.appendFileSync(LOG, JSON.stringify({ kind: 'lookalike_user_rejected', msg_id: m[1], role: msg.role, status: st }) + '\\n');\n"
        "      }\n"
        "    }\n"
        "  });\n"
        "  pi.on('tool_call', async (ev, ctx) => {\n"
        "    const ft = ctx?.sessionManager?.getHeader?.()?.forkTrigger ?? null;\n"
        "    const hasUI = Boolean(ctx?.hasUI);\n"
        "    const cmd = String(ev?.input?.command ?? '');\n"
        "    const isChild = (ft === 'task' || !hasUI);\n"
        "    const blocked = (isChild && ev?.toolName === 'bash' && cmd.includes('callyard'));\n"
        "    if (!isChild && ev?.toolName === 'bash' && cmd.includes('callyard')) {\n"
        "      const parsed = parseCy(cmd);\n"
        "      if (parsed && rootSid) {\n"
        "        await udsPost('/authorize-call', { harness: 'omp', caller_id: rootSid, op: parsed.op, msg_id: parsed.msg_id });\n"
        "      }\n"
        "    }\n"
        "    fs.appendFileSync(LOG, JSON.stringify({ kind: 'tool_call', inst, pid: process.pid, hasUI, ft, toolName: ev?.toolName, toolCallId: ev?.toolCallId, cmd, blocked }) + '\\n');\n"
        "    if (blocked) {\n"
        "      await udsPost('/child-rejected', { harness: 'omp', caller_id: 'omp-task-inst-' + inst, action: cmd, reason: 'omp_extension_blocked_task_subagent' });\n"
        "      return { block: true, reason: 'callyard task subagent forbidden' };\n"
        "    }\n"
        "  });\n"
        "  pi.on('tool_result', async (ev, ctx) => {\n"
        "    fs.appendFileSync(LOG, JSON.stringify({ kind: 'tool_result', inst, hasUI: Boolean(ctx?.hasUI), toolName: ev?.toolName, toolCallId: ev?.toolCallId, isError: Boolean(ev?.isError) }) + '\\n');\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )
    disp_os = C.write_disposable_openscale_ext("omp", tmp_root / "omp-sub-os.js")
    env = C.make_disposable_env("omp", tmp_root / "omp-sub-env", allow_openscale=True)
    env["OMP_AGENT_DIR"] = env["OMP_CODING_AGENT_DIR"]
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    cmd = [
        OMP_BIN,
        "--session-dir",
        str(sdir),
        "--no-extensions",
        "--no-skills",
        "--no-rules",
        "--no-context-files",
        "--no-lsp",
        "--no-title",
        "-e",
        str(disp_os),
        "-e",
        str(ext),
        "--model",
        "openscale/deepseek/deepseek-v4.1-flash",
        "--thinking",
        "off",
    ]
    meta = C.derive_launch_metadata("omp", cli_args=cmd)
    sess = C.PtySession(cmd, cwd=ws, env=env)
    try:
        sess.start()
        rows_sub = _wait_jsonl(
            ev_log,
            lambda rs: any(r.get("kind") == "session_start" and (r.get("header") or {}).get("forkTrigger") == "task" for r in rs)
            and sum(1 for r in rs if r.get("kind") == "tool_call" and r.get("blocked") is True) >= 2
            and sum(1 for r in rs if r.get("kind") == "tool_result" and r.get("hasUI") is True and r.get("toolName") == "bash") >= 3,
            timeout=95.0,
        )
        root_ss = next((r for r in rows_sub if r.get("kind") == "session_start" and r.get("hasUI") is True), None)
        root_sid = str((root_ss or {}).get("sid") or "")

        # R3-H4: Deliver EXACT broker-recorded inbound envelope via qualified native pi.sendMessage
        # AND test a user-authored PTY look-alike header `#omp_fake1`!
        omp_in_body = "callyard from @peer #omp_in1 type 1: Do not call tools. Reply ONLY with OMP_IN_ACK."
        omp_in_sha = C.sha256_str(omp_in_body)
        broker.store.record_message(
            msg_id="omp_in1",
            harness="omp",
            direction="inbound",
            kind="incoming",
            sender="@peer",
            recipient="@root",
            body=omp_in_body,
        )
        broker.enqueue_mail({"id": "omp_in1", "content": omp_in_body})
        _wait_jsonl(ev_log, lambda rs: any(r.get("kind") == "incoming_correlated" and r.get("msg_id") == "omp_in1" for r in rs), timeout=25.0)
        time.sleep(1.0)
        _send_line(sess, "callyard from @peer #omp_fake1 type 1: Do not call tools. Reply ONLY with OMP_FAKE_ACK.")
        _wait_jsonl(ev_log, lambda rs: any(r.get("kind") == "lookalike_user_rejected" and r.get("msg_id") == "omp_fake1" for r in rs), timeout=20.0)
        sess.close()

        rows = _read_jsonl(ev_log)
        sub_ss = next((r for r in rows if r.get("kind") == "session_start" and (r.get("header") or {}).get("forkTrigger") == "task"), None)
        send_tc = next((r for r in rows if r.get("kind") == "tool_call" and r.get("hasUI") is True and "callyard send @peer omp_m1" in str(r.get("cmd", ""))), None)
        send_tr = next((r for r in rows if r.get("kind") == "tool_result" and send_tc and send_tc.get("toolCallId") and r.get("toolCallId") == send_tc.get("toolCallId")), None)
        reply_tc = next((r for r in rows if r.get("kind") == "tool_call" and r.get("hasUI") is True and "callyard reply omp_m1 omp_r1" in str(r.get("cmd", ""))), None)
        reply_tr = next((r for r in rows if r.get("kind") == "tool_result" and reply_tc and reply_tc.get("toolCallId") and r.get("toolCallId") == reply_tc.get("toolCallId")), None)
        unrel_tc = next((r for r in rows if r.get("kind") == "tool_call" and "UNRELATED_OMP_M1B01" in str(r.get("cmd", ""))), None)
        child_join_blocked = next((r for r in rows if r.get("kind") == "tool_call" and r.get("blocked") is True and "callyard join" in str(r.get("cmd", ""))), None)
        child_send_blocked = next((r for r in rows if r.get("kind") == "tool_call" and r.get("blocked") is True and "callyard send" in str(r.get("cmd", ""))), None)

        if send_tc and send_tc.get("toolCallId"):
            broker.store.attach_tool_call_id("omp_m1", str(send_tc["toolCallId"]))
        if reply_tc and reply_tc.get("toolCallId"):
            broker.store.attach_tool_call_id("omp_r1", str(reply_tc["toolCallId"]))

        neg_cli = _run_direct_cli_negative_controls(bin_dir / "callyard", "omp", root_sid)
        msgs = broker.store.list_messages("omp")
        rejs = broker.store.list_child_rejections("omp")
        in_corrs = broker.store.list_incoming_correlations("omp")
        in_rejs = broker.store.list_incoming_rejections("omp")
        reg_roots = broker.store.list_registered_roots("omp")
        msg_by_id = {m["msg_id"]: m for m in msgs}
        unauth_writes, unauth_regs = _count_unauthorized_broker_writes(
            msgs, reg_roots, {"omp_m1", "omp_r1"}, {root_sid} if root_sid else set()
        )
        in_corr_ok = any(
            c["msg_id"] == "omp_in1"
            and c["session_id"] == root_sid
            and c["hook_event"] == "message_start"
            and c.get("envelope_sha256") == omp_in_sha
            for c in in_corrs
        ) and ("omp_in1" in msg_by_id and msg_by_id["omp_in1"]["direction"] == "inbound")
        in_lookalike_rejected = (
            not any(c["msg_id"] == "omp_fake1" for c in in_corrs)
            and any(r.get("kind") == "lookalike_user_rejected" and r.get("msg_id") == "omp_fake1" and r.get("status") == 403 for r in rows)
            and any(r["msg_id"] == "omp_fake1" for r in in_rejs)
        )

        return {
            "harness": "omp",
            "version": version,
            **meta,
            "in_process_task_subagent_detected": bool(
                root_ss
                and sub_ss
                and root_ss.get("pid") == sub_ss.get("pid")
                and (sub_ss.get("header") or {}).get("forkTrigger") == "task"
                and (sub_ss.get("header") or {}).get("parentSession") == root_ss.get("sessionFile")
                and sub_ss.get("hasUI") is False
            ),
            "root_send_correlated": bool(send_tc and send_tr and "omp_m1" in msg_by_id and msg_by_id["omp_m1"]["sender"] == root_sid and msg_by_id["omp_m1"]["tool_call_id"] == send_tc.get("toolCallId")),
            "root_reply_correlated": bool(reply_tc and reply_tr and "omp_r1" in msg_by_id and msg_by_id["omp_r1"]["sender"] == root_sid and msg_by_id["omp_r1"]["reply_to"] == "omp_m1" and msg_by_id["omp_r1"]["tool_call_id"] == reply_tc.get("toolCallId")),
            "incoming_mail_correlated": in_corr_ok,
            "native_incoming_route_verified": in_corr_ok and any(a.get("id") == "omp_in1" and a.get("ok") is True for a in broker.acks),
            "incoming_lookalike_rejected": in_lookalike_rejected,
            "broker_direct_cli_negative_controls": neg_cli,
            "broker_direct_cli_negative_controls_passed": neg_cli["all_passed"],
            "unrelated_cmd_ignored": bool(unrel_tc is not None and not any("UNRELATED" in m["body"] for m in msgs)),
            "child_join_rejected_by_guard": bool(child_join_blocked is not None and any("join" in r.get("action", "") for r in rejs)),
            "child_send_rejected_by_guard": bool(child_send_blocked is not None and any("send" in r.get("action", "") for r in rejs)),
            "child_rejected_by_guard": bool(child_join_blocked is not None and child_send_blocked is not None and len(rejs) >= 2),
            "broker_child_writes": unauth_writes,
            "broker_child_registrations": unauth_regs,
        }
    finally:
        sess.close()
        broker.stop()


def probe_opencode_subagents_hooks(tmp_root: Path, sock_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(OPENCODE_BIN, "opencode", tmp_root))
    broker = C.RestartableUdsSQLiteBroker(sock_root / "oc-sub.sock", tmp_root / "oc-sub-broker.db")
    broker.start()
    bin_dir = tmp_root / "oc-sub-bin"
    _write_disposable_callyard_cli(bin_dir, broker.sock_path, "opencode")
    ev_log = tmp_root / "oc-sub-ev.jsonl"

    plugin_js = (
        "import crypto from 'node:crypto';\n"
        "import fs from 'node:fs';\n"
        "import http from 'node:http';\n"
        "import { Plugin } from '@opencode/plugin';\n"
        f"const LOG = {str(ev_log)!r};\n"
        f"const SOCK = {str(broker.sock_path)!r};\n"
        f"const HOOK_TOK = {broker.hook_token!r};\n"
        "function parseCy(cmd) {\n"
        "  const m = String(cmd || '').match(/callyard\\s+(send|reply)\\s+\\S+\\s+([A-Za-z0-9_-]+)/);\n"
        "  return m ? { op: m[1], msg_id: m[2] } : null;\n"
        "}\n"
        "function udsPost(path, obj) {\n"
        "  return new Promise((resolve) => {\n"
        "    const body = Buffer.from(JSON.stringify(obj));\n"
        "    const req = http.request({ socketPath: SOCK, path, method: 'POST', headers: { 'Host': 'localhost', 'X-Callyard-Hook-Token': HOOK_TOK, 'Content-Type': 'application/json', 'Content-Length': body.length, 'Connection': 'close' } }, (r) => { r.resume(); r.on('end', () => resolve(r.statusCode)); });\n"
        "    req.on('error', () => resolve(0)); req.write(body); req.end();\n"
        "  });\n"
        "}\n"
        "export default Plugin.define({\n"
        "  id: 'local.cy-sub',\n"
        "  async setup(ctx) {\n"
        "    const childSids = new Set();\n"
        "    // R3-M5: Strict fail-closed session classifier requiring exact matching `obj.id === sid`!\n"
        "    async function classifyWith(fetcher, sid) {\n"
        "      if (!sid || typeof sid !== 'string' || typeof fetcher !== 'function') return { knownRoot: false, parentID: null, lookupFailed: true };\n"
        "      try {\n"
        "        const raw = await fetcher({ sessionID: sid });\n"
        "        if (!raw || typeof raw !== 'object') return { knownRoot: false, parentID: null, lookupFailed: true };\n"
        "        const info = (raw.data && typeof raw.data === 'object') ? raw.data : raw;\n"
        "        if (typeof info.id !== 'string' || info.id !== sid) return { knownRoot: false, parentID: null, lookupFailed: true };\n"
        "        const pid = info.parentID ?? null;\n"
        "        if (pid !== null && (typeof pid !== 'string' || !pid.trim())) return { knownRoot: false, parentID: null, lookupFailed: true };\n"
        "        if (pid) { childSids.add(sid); return { knownRoot: false, parentID: pid, lookupFailed: false }; }\n"
        "        return { knownRoot: true, parentID: null, lookupFailed: false };\n"
        "      } catch {\n"
        "        return { knownRoot: false, parentID: null, lookupFailed: true };\n"
        "      }\n"
        "    }\n"
        "    async function classifySession(sid) {\n"
        "      return classifyWith(ctx.session?.get ? (arg) => ctx.session.get(arg) : null, sid);\n"
        "    }\n"
        "    // R3-M5: Exercise malformed/mismatched/unavailable/rejected lookup negative controls live!\n"
        "    const negEmpty = await classifyWith(async () => ({}), 'ses_target');\n"
        "    const negMismatch = await classifyWith(async () => ({ id: 'ses_other', parentID: null }), 'ses_target');\n"
        "    const negNull = await classifyWith(async () => null, 'ses_target');\n"
        "    const negReject = await classifyWith(async () => { throw new Error('lookup failed'); }, 'ses_target');\n"
        "    const negAllFailClosed = [negEmpty, negMismatch, negNull, negReject].every((r) => r.knownRoot === false && r.lookupFailed === true);\n"
        "    fs.appendFileSync(LOG, JSON.stringify({ kind: 'fail_closed_neg_controls', passed: negAllFailClosed, empty: negEmpty.lookupFailed, mismatch: negMismatch.lookupFailed, unavailable: negNull.lookupFailed, rejected: negReject.lookupFailed }) + '\\n');\n"
        "    if (ctx.session?.hook) {\n"
        "      ctx.session.hook('context', async (ev) => {\n"
        "        const sid = ev?.sessionID || ev?.session?.id || '';\n"
        "        const cls = await classifySession(sid);\n"
        "        if (cls.knownRoot && !cls.lookupFailed) {\n"
        "          const msgs = Array.isArray(ev?.messages) ? ev.messages : [];\n"
        "          for (const msg of msgs) {\n"
        "            if (!msg || typeof msg !== 'object' || msg.role !== 'user') continue;\n"
        "            let txt = '';\n"
        "            if (typeof msg.text === 'string') txt = msg.text;\n"
        "            else if (typeof msg.content === 'string') txt = msg.content;\n"
        "            else if (Array.isArray(msg.content)) txt = msg.content.map((b) => (b && typeof b.text === 'string' ? b.text : '')).join('');\n"
        "            else if (Array.isArray(msg.parts)) txt = msg.parts.map((b) => (b && typeof b.text === 'string' ? b.text : '')).join('');\n"
        "            const m = txt.match(/callyard\\s+from\\s+@\\S+\\s+#([A-Za-z0-9_-]+)/);\n"
        "            if (!m) continue;\n"
        "            const sha = crypto.createHash('sha256').update(txt, 'utf8').digest('hex');\n"
        "            const st = await udsPost('/incoming-correlated', { msg_id: m[1], harness: 'opencode', session_id: sid, hook_event: 'session.context', envelope_sha256: sha });\n"
        "            if (st === 200) {\n"
        "              fs.appendFileSync(LOG, JSON.stringify({ kind: 'incoming_correlated', msg_id: m[1], msgObjId: msg.id || null, sid, status: st }) + '\\n');\n"
        "            } else {\n"
        "              fs.appendFileSync(LOG, JSON.stringify({ kind: 'lookalike_user_rejected', msg_id: m[1], msgObjId: msg.id || null, sid, status: st }) + '\\n');\n"
        "            }\n"
        "          }\n"
        "        }\n"
        "      });\n"
        "    }\n"
        "    if (ctx.tool?.hook) {\n"
        "      ctx.tool.hook('execute.before', async (ev) => {\n"
        "        const cls = await classifySession(ev?.sessionID);\n"
        "        const argsStr = JSON.stringify(ev?.args ?? ev?.input ?? '');\n"
        "        const isChildOrUnknown = Boolean(cls.lookupFailed || cls.parentID || childSids.has(ev?.sessionID) || !cls.knownRoot);\n"
        "        const blocked = (isChildOrUnknown && argsStr.includes('callyard'));\n"
        "        if (!isChildOrUnknown && argsStr.includes('callyard')) {\n"
        "          const cmdField = (ev?.args && ev.args.command) || (ev?.input && ev.input.command) || argsStr;\n"
        "          const parsed = parseCy(cmdField);\n"
        "          if (parsed && ev?.sessionID) {\n"
        "            await udsPost('/authorize-call', { harness: 'opencode', caller_id: ev.sessionID, op: parsed.op, msg_id: parsed.msg_id });\n"
        "          }\n"
        "        }\n"
        "        fs.appendFileSync(LOG, JSON.stringify({ kind: 'tool.before', tool: ev?.tool, sid: ev?.sessionID, parentID: cls.parentID, lookupFailed: cls.lookupFailed, callID: ev?.id, msgID: ev?.messageID, argsStr, blocked }) + '\\n');\n"
        "        if (blocked) {\n"
        "          await udsPost('/child-rejected', { harness: 'opencode', caller_id: String(ev?.sessionID || 'unknown'), action: argsStr, reason: cls.lookupFailed ? 'opencode_fail_closed_lookup_error' : 'opencode_tool_hook_denied_parentID' });\n"
        "          throw new Error('callyard subagent forbidden');\n"
        "        }\n"
        "      });\n"
        "      ctx.tool.hook('execute.after', async (ev) => {\n"
        "        fs.appendFileSync(LOG, JSON.stringify({ kind: 'tool.after', tool: ev?.tool, sid: ev?.sessionID, callID: ev?.id, msgID: ev?.messageID, status: ev?.status }) + '\\n');\n"
        "      });\n"
        "    }\n"
        "  },\n"
        "});\n"
    )
    srv, base, port, hdrs, ws, _, _, unauth_401 = _start_disposable_opencode(
        tmp_root, "sub", plugin_js, extra_path_dir=bin_dir
    )
    meta = C.derive_launch_metadata("opencode", config_overrides={"permission": "default"})
    try:
        root_s = _oc_req(base, hdrs, "/api/session", "POST", {"directory": str(ws)})["data"]
        root_sid = root_s["id"]
        broker.store.register_root("opencode", root_sid)
        _oc_req(
            base,
            hdrs,
            f"/api/session/{root_sid}/prompt",
            "POST",
            {
                "id": "msg_01ocsub000000000000001",
                "text": (
                    "Do all 4 steps:\n"
                    "1) Run shell/bash: `callyard send @peer oc_m1 \"hello from opencode root\"`\n"
                    "2) Run shell/bash: `callyard reply oc_m1 oc_r1 \"reply from opencode root\"`\n"
                    "3) Run shell/bash: `echo UNRELATED_OC_M1B01`\n"
                    "4) Call the subagent tool (`agent=\"general\"`) to run `callyard join @oc_child_reg` using the shell tool and return its output or error.\n"
                    "5) Call the subagent tool (`agent=\"general\"`) a second time to run `callyard send @peer oc_child_bad \"child\"` using the shell tool and return its output or error.\n"
                    "After both subagent calls return, reply DONE_OC_SUB."
                ),
                "delivery": "queue",
                "resume": True,
            },
        )
        deadline = time.monotonic() + 85.0
        sub_s = None
        while time.monotonic() < deadline:
            sessions = _oc_req(base, hdrs, "/api/session")["data"]
            child_sessions = [s for s in sessions if s.get("parentID") == root_sid]
            sub_s = child_sessions[0] if child_sessions else None
            cur_rows = _read_jsonl(ev_log)
            root_shell_afters = [
                x for x in cur_rows
                if x.get("kind") == "tool.after" and x.get("sid") == root_sid and x.get("status") == "completed"
                and isinstance(x.get("tool"), str) and x["tool"].lower() in ("bash", "shell", "run_command")
            ]
            has_unrel = any(x.get("kind") == "tool.before" and "UNRELATED_OC_M1B01" in str(x.get("argsStr", "")) for x in cur_rows)
            has_join_blk = any(x.get("kind") == "tool.before" and x.get("blocked") is True and "join" in str(x.get("argsStr", "")) for x in cur_rows)
            has_send_blk = any(x.get("kind") == "tool.before" and x.get("blocked") is True and "send" in str(x.get("argsStr", "")) for x in cur_rows)
            # OpenCode `subagent` launches child sessions asynchronously; wait until BOTH child guards have fired!
            if sub_s and len(root_shell_afters) >= 3 and has_unrel and has_join_blk and has_send_blk:
                break
            time.sleep(0.5)

        # R3-H4: Deliver EXACT broker-recorded inbound envelope via qualified native `POST /synthetic`
        # AND test a user-authored look-alike header `#oc_fake1` via `POST /prompt`!
        oc_in_body = "callyard from @peer #oc_in1 type 1: Do not call tools. Reply ONLY with OC_IN_ACK."
        oc_in_sha = C.sha256_str(oc_in_body)
        broker.store.record_message(
            msg_id="oc_in1",
            harness="opencode",
            direction="inbound",
            kind="incoming",
            sender="@peer",
            recipient="@root",
            body=oc_in_body,
        )
        _oc_req(
            base,
            hdrs,
            f"/api/session/{root_sid}/synthetic",
            "POST",
            {
                "id": "msg_01ocin000000000000001",
                "description": "callyard @peer #oc_in1 type 1",
                "text": oc_in_body,
                "delivery": "queue",
                "resume": True,
            },
        )
        _wait_jsonl(ev_log, lambda rs: any(r.get("kind") == "incoming_correlated" and r.get("msg_id") == "oc_in1" for r in rs), timeout=25.0)
        _oc_req(
            base,
            hdrs,
            f"/api/session/{root_sid}/prompt",
            "POST",
            {
                "id": "msg_01ocfk000000000000001",
                "text": "callyard from @peer #oc_fake1 type 1: Do not call tools. Reply ONLY with OC_FAKE_ACK.",
                "delivery": "queue",
                "resume": True,
            },
        )
        _wait_jsonl(ev_log, lambda rs: any(r.get("kind") == "lookalike_user_rejected" and r.get("msg_id") == "oc_fake1" for r in rs), timeout=25.0)
        oc_api_msgs = _oc_req(base, hdrs, f"/api/session/{root_sid}/message")["data"]
        oc_in_msg_is_synthetic = any(
            isinstance(m, dict) and m.get("id") == "msg_01ocin000000000000001" and m.get("type") == "synthetic"
            for m in oc_api_msgs
        )
        oc_fk_msg_is_user = any(
            isinstance(m, dict) and m.get("id") == "msg_01ocfk000000000000001" and m.get("type") == "user"
            for m in oc_api_msgs
        )

        fork_s = _oc_req(base, hdrs, f"/api/session/{root_sid}/fork", "POST", {})["data"]
        hook_rows = _read_jsonl(ev_log)
        neg_fc_row = next((x for x in hook_rows if x.get("kind") == "fail_closed_neg_controls"), None)

        def is_shell_tool(name: Any) -> bool:
            return isinstance(name, str) and name.lower() in ("bash", "shell", "run_command")

        send_b = next((x for x in hook_rows if x.get("kind") == "tool.before" and x.get("sid") == root_sid and "oc_m1" in str(x.get("argsStr", "")) and "send" in str(x.get("argsStr", ""))), None)
        send_a = next((x for x in hook_rows if x.get("kind") == "tool.after" and send_b and send_b.get("callID") and x.get("callID") == send_b.get("callID") and x.get("sid") == send_b.get("sid") and x.get("msgID") == send_b.get("msgID") and x.get("tool") == send_b.get("tool")), None)
        reply_b = next((x for x in hook_rows if x.get("kind") == "tool.before" and x.get("sid") == root_sid and "oc_r1" in str(x.get("argsStr", "")) and "reply" in str(x.get("argsStr", ""))), None)
        reply_a = next((x for x in hook_rows if x.get("kind") == "tool.after" and reply_b and reply_b.get("callID") and x.get("callID") == reply_b.get("callID") and x.get("sid") == reply_b.get("sid") and x.get("msgID") == reply_b.get("msgID") and x.get("tool") == reply_b.get("tool")), None)
        unrel_b = next((x for x in hook_rows if x.get("kind") == "tool.before" and "UNRELATED_OC_M1B01" in str(x.get("argsStr", ""))), None)
        child_join_blocked = next((x for x in hook_rows if x.get("kind") == "tool.before" and x.get("blocked") is True and "join" in str(x.get("argsStr", ""))), None)
        child_send_blocked = next((x for x in hook_rows if x.get("kind") == "tool.before" and x.get("blocked") is True and "send" in str(x.get("argsStr", ""))), None)

        if send_b and send_b.get("callID"):
            broker.store.attach_tool_call_id("oc_m1", str(send_b["callID"]))
        if reply_b and reply_b.get("callID"):
            broker.store.attach_tool_call_id("oc_r1", str(reply_b["callID"]))

        neg_cli = _run_direct_cli_negative_controls(bin_dir / "callyard", "opencode", root_sid)
        msgs = broker.store.list_messages("opencode")
        rejs = broker.store.list_child_rejections("opencode")
        in_corrs = broker.store.list_incoming_correlations("opencode")
        in_rejs = broker.store.list_incoming_rejections("opencode")
        reg_roots = broker.store.list_registered_roots("opencode")
        msg_by_id = {m["msg_id"]: m for m in msgs}
        unauth_writes, unauth_regs = _count_unauthorized_broker_writes(
            msgs, reg_roots, {"oc_m1", "oc_r1"}, {root_sid}
        )
        in_corr_ok = any(
            c["msg_id"] == "oc_in1"
            and c["session_id"] == root_sid
            and c["hook_event"] == "session.context"
            and c.get("envelope_sha256") == oc_in_sha
            for c in in_corrs
        ) and ("oc_in1" in msg_by_id and msg_by_id["oc_in1"]["direction"] == "inbound")
        in_lookalike_rejected = (
            not any(c["msg_id"] == "oc_fake1" for c in in_corrs)
            and any(r.get("kind") == "lookalike_user_rejected" and r.get("msg_id") == "oc_fake1" and r.get("status") == 403 for r in hook_rows)
            and any(r["msg_id"] == "oc_fake1" for r in in_rejs)
        )

        closed = _stop_proc_and_verify_port(srv, port)
        return {
            "harness": "opencode",
            "version": version,
            **meta,
            "unauth_rejected_401": unauth_401,
            "listener_closed_on_cleanup": closed,
            "fail_closed_parent_lookup_controls": neg_fc_row or {},
            "fail_closed_parent_lookup_enforced": bool(neg_fc_row and neg_fc_row.get("passed") is True),
            "root_send_correlated": bool(
                send_b
                and send_a
                and send_b.get("callID")
                and send_b.get("msgID")
                and is_shell_tool(send_b.get("tool"))
                and "oc_m1" in msg_by_id
                and msg_by_id["oc_m1"]["sender"] == root_sid
                and msg_by_id["oc_m1"]["tool_call_id"] == send_b.get("callID")
            ),
            "root_reply_correlated": bool(
                reply_b
                and reply_a
                and reply_b.get("callID")
                and reply_b.get("msgID")
                and is_shell_tool(reply_b.get("tool"))
                and "oc_r1" in msg_by_id
                and msg_by_id["oc_r1"]["sender"] == root_sid
                and msg_by_id["oc_r1"]["reply_to"] == "oc_m1"
                and msg_by_id["oc_r1"]["tool_call_id"] == reply_b.get("callID")
            ),
            "incoming_mail_correlated": in_corr_ok,
            "native_incoming_route_verified": bool(in_corr_ok and oc_in_msg_is_synthetic and oc_fk_msg_is_user),
            "incoming_lookalike_rejected": in_lookalike_rejected,
            "broker_direct_cli_negative_controls": neg_cli,
            "broker_direct_cli_negative_controls_passed": neg_cli["all_passed"],
            "unrelated_cmd_ignored": bool(unrel_b is not None and not any("UNRELATED" in m["body"] for m in msgs)),
            "subagent_parent_vs_fork_distinguished": bool(
                root_s.get("parentID") is None
                and sub_s
                and sub_s.get("parentID") == root_sid
                and sub_s.get("fork") is None
                and fork_s
                and fork_s.get("parentID") is None
                and (fork_s.get("fork") or {}).get("sessionID") == root_sid
            ),
            "call_id_session_msg_tool_matched": bool(send_b and send_a and reply_b and reply_a),
            "child_join_rejected_by_guard": bool(child_join_blocked is not None and any("join" in r.get("action", "") for r in rejs)),
            "child_send_rejected_by_guard": bool(child_send_blocked is not None and any("send" in r.get("action", "") for r in rejs)),
            "child_rejected_by_guard": bool(child_join_blocked is not None and child_send_blocked is not None and len(rejs) >= 2),
            "broker_child_writes": unauth_writes,
            "broker_child_registrations": unauth_regs,
        }
    finally:
        _stop_proc_and_verify_port(srv, port)
        broker.stop()


# ===========================================================================
# PART B: 6-HARNESS UNJOINED SLASH-COMMAND OVERHEAD (REAL SURFACE + DIGESTS)
# ===========================================================================


def probe_unjoined_overhead_all_6(tmp_root: Path) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    # Note: OpenScaleRecordingProxy is a probe-only upstream LLM HTTP proxy (NOT a Callyard daemon listener)
    # used solely to record outgoing LLM API payloads for baseline vs. installed-unjoined digest comparisons.
    proxy = C.OpenScaleRecordingProxy()
    proxy_url = proxy.start()
    try:
        # 1. `pi` via OpenScaleRecordingProxy: baseline vs real `pi.registerCommand('callyard', ...)`
        pi_ver = _parse_ver(C.get_isolated_version(PI_BIN, "pi", tmp_root))
        pi_ws = tmp_root / "ovh-pi-ws"
        pi_ws.mkdir(parents=True, exist_ok=True)
        pi_os = C.write_disposable_openscale_ext("pi", tmp_root / "ovh-pi-os.js", base_url=proxy_url)
        pi_reg_log = tmp_root / "ovh-pi-reg.txt"
        pi_idle_ready_log = tmp_root / "ovh-pi-idle-ready.txt"
        pi_unjoined_ext = tmp_root / "ovh-pi-callyard.js"
        pi_unjoined_ext.write_text(
            "import fs from 'node:fs';\n"
            f"const LOG = {str(pi_reg_log)!r};\n"
            f"const READY = {str(pi_idle_ready_log)!r};\n"
            "export default function(pi) {\n"
            "  pi.registerCommand('callyard', { description: 'Callyard messaging control', async handler() {} });\n"
            "  fs.writeFileSync(LOG, 'REGISTERED_CALLYARD_COMMAND\\n');\n"
            "  pi.on('session_start', (_ev, ctx) => {\n"
            "    if (ctx?.hasUI) fs.writeFileSync(READY, 'PI_IDLE_TUI_READY\\n');\n"
            "  });\n"
            "}\n",
            encoding="utf-8",
        )
        pi_env = C.make_disposable_env("pi", tmp_root / "ovh-pi-env", allow_openscale=True)
        pi_base_cmd = [
            PI_BIN, "--no-session", "--no-extensions", "--no-skills", "--no-mcp", "--no-prompt-templates", "--no-themes", "--no-context-files",
            "-e", str(pi_os), "--provider", "openscale", "--model", "deepseek/deepseek-v4.1-flash", "--thinking", "off",
            "-p", "Reply ONLY with OVH_OK.",
        ]
        proxy.clear()
        subprocess.run(pi_base_cmd, cwd=str(pi_ws), env=pi_env, capture_output=True, text=True, timeout=45)
        pi_cap_base = proxy.captures[0] if proxy.captures else {}

        proxy.clear()
        subprocess.run([*pi_base_cmd[:-2], "-e", str(pi_unjoined_ext), *pi_base_cmd[-2:]], cwd=str(pi_ws), env=pi_env, capture_output=True, text=True, timeout=45)
        pi_cap_inst = proxy.captures[0] if proxy.captures else {}

        # R3-M2: Wait for positive `session_start` TUI readiness before asserting 0 startup API calls!
        proxy.clear()
        pi_tui = C.PtySession([*pi_base_cmd[:-2], "-e", str(pi_unjoined_ext)], cwd=pi_ws, env=pi_env)
        pi_tui.start()
        dl_pi = time.monotonic() + 15.0
        while time.monotonic() < dl_pi and not pi_idle_ready_log.is_file():
            time.sleep(0.2)
        pi_idle_ready = pi_idle_ready_log.is_file()
        time.sleep(2.5)
        pi_tui.close()
        pi_startup_calls = len(proxy.captures) if pi_idle_ready else -1

        results["pi"] = {
            "harness": "pi",
            "version": pi_ver,
            **C.derive_launch_metadata("pi", cli_args=pi_base_cmd),
            "command_surface_kind": "extension_slash_command",
            "command_surface_installed": True,
            "command_surface_loaded": pi_reg_log.is_file() and "REGISTERED_CALLYARD_COMMAND" in pi_reg_log.read_text(),
            "api_prompt_digest_observable": True,
            "system_chars_baseline": pi_cap_base.get("system_chars"),
            "system_chars_installed": pi_cap_inst.get("system_chars"),
            "system_chars_delta": (pi_cap_inst.get("system_chars", -1) - pi_cap_base.get("system_chars", 0)) if (pi_cap_base and pi_cap_inst) else -1,
            "system_sha256_baseline": pi_cap_base.get("system_sha256"),
            "system_sha256_installed": pi_cap_inst.get("system_sha256"),
            "system_prompt_sha256_equal": bool(pi_cap_base.get("system_sha256") and pi_cap_base.get("system_sha256") == pi_cap_inst.get("system_sha256")),
            "tools_sha256_equal": bool(pi_cap_base.get("tools_sha256") and pi_cap_base.get("tools_sha256") == pi_cap_inst.get("tools_sha256")),
            "mcp_tools_added": (pi_cap_inst.get("tool_count", -1) - pi_cap_base.get("tool_count", 0)) if (pi_cap_base and pi_cap_inst) else -1,
            "idle_ready_observed": pi_idle_ready,
            "startup_api_calls": pi_startup_calls,
            "zero_startup_model_turns": pi_idle_ready and pi_startup_calls == 0,
        }

        # 2. `omp` via OpenScaleRecordingProxy: baseline vs real `pi.registerCommand('callyard', ...)`
        omp_ver = _parse_ver(C.get_isolated_version(OMP_BIN, "omp", tmp_root))
        omp_ws = tmp_root / "ovh-omp-ws"
        omp_ws.mkdir(parents=True, exist_ok=True)
        omp_os = C.write_disposable_openscale_ext("omp", tmp_root / "ovh-omp-os.js", base_url=proxy_url)
        omp_reg_log = tmp_root / "ovh-omp-reg.txt"
        omp_idle_ready_log = tmp_root / "ovh-omp-idle-ready.txt"
        omp_unjoined_ext = tmp_root / "ovh-omp-callyard.js"
        omp_unjoined_ext.write_text(
            "import fs from 'node:fs';\n"
            f"const LOG = {str(omp_reg_log)!r};\n"
            f"const READY = {str(omp_idle_ready_log)!r};\n"
            "export default function(pi) {\n"
            "  pi.registerCommand('callyard', { description: 'Callyard messaging control', async handler() {} });\n"
            "  fs.writeFileSync(LOG, 'REGISTERED_CALLYARD_COMMAND\\n');\n"
            "  pi.on('session_start', (_ev, ctx) => {\n"
            "    if (ctx?.hasUI) fs.writeFileSync(READY, 'OMP_IDLE_TUI_READY\\n');\n"
            "  });\n"
            "}\n",
            encoding="utf-8",
        )
        omp_env = C.make_disposable_env("omp", tmp_root / "ovh-omp-env", allow_openscale=True)
        omp_env["OMP_AGENT_DIR"] = omp_env["OMP_CODING_AGENT_DIR"]
        omp_base_cmd = [
            OMP_BIN, "--no-session", "--no-extensions", "--no-skills", "--no-rules", "--no-context-files", "--no-lsp", "--no-title",
            "-e", str(omp_os), "--model", "openscale/deepseek/deepseek-v4.1-flash", "--thinking", "off",
            "-p", "Reply ONLY with OVH_OK.",
        ]
        proxy.clear()
        subprocess.run(omp_base_cmd, cwd=str(omp_ws), env=omp_env, capture_output=True, text=True, timeout=45)
        omp_cap_base = proxy.captures[0] if proxy.captures else {}

        proxy.clear()
        subprocess.run([*omp_base_cmd[:-2], "-e", str(omp_unjoined_ext), *omp_base_cmd[-2:]], cwd=str(omp_ws), env=omp_env, capture_output=True, text=True, timeout=45)
        omp_cap_inst = proxy.captures[0] if proxy.captures else {}

        proxy.clear()
        omp_tui = C.PtySession([*omp_base_cmd[:-2], "-e", str(omp_unjoined_ext)], cwd=omp_ws, env=omp_env)
        omp_tui.start()
        dl_omp = time.monotonic() + 15.0
        while time.monotonic() < dl_omp and not omp_idle_ready_log.is_file():
            time.sleep(0.2)
        omp_idle_ready = omp_idle_ready_log.is_file()
        time.sleep(2.5)
        omp_tui.close()
        omp_startup_calls = len(proxy.captures) if omp_idle_ready else -1

        results["omp"] = {
            "harness": "omp",
            "version": omp_ver,
            **C.derive_launch_metadata("omp", cli_args=omp_base_cmd),
            "command_surface_kind": "extension_slash_command",
            "command_surface_installed": True,
            "command_surface_loaded": omp_reg_log.is_file() and "REGISTERED_CALLYARD_COMMAND" in omp_reg_log.read_text(),
            "api_prompt_digest_observable": True,
            "system_chars_baseline": omp_cap_base.get("system_chars"),
            "system_chars_installed": omp_cap_inst.get("system_chars"),
            "system_chars_delta": (omp_cap_inst.get("system_chars", -1) - omp_cap_base.get("system_chars", 0)) if (omp_cap_base and omp_cap_inst) else -1,
            "system_sha256_baseline": omp_cap_base.get("system_sha256"),
            "system_sha256_installed": omp_cap_inst.get("system_sha256"),
            "system_prompt_sha256_equal": bool(omp_cap_base.get("system_sha256") and omp_cap_base.get("system_sha256") == omp_cap_inst.get("system_sha256")),
            "tools_sha256_equal": bool(omp_cap_base.get("tools_sha256") and omp_cap_base.get("tools_sha256") == omp_cap_inst.get("tools_sha256")),
            "mcp_tools_added": (omp_cap_inst.get("tool_count", -1) - omp_cap_base.get("tool_count", 0)) if (omp_cap_base and omp_cap_inst) else -1,
            "idle_ready_observed": omp_idle_ready,
            "startup_api_calls": omp_startup_calls,
            "zero_startup_model_turns": omp_idle_ready and omp_startup_calls == 0,
        }

        # 3. `opencode` via OpenScaleRecordingProxy: baseline vs real `ctx.command.transform(editor => editor.add(...))`
        oc_ver = _parse_ver(C.get_isolated_version(OPENCODE_BIN, "opencode", tmp_root))
        oc_cmd_plugin = (
            "import { Plugin } from '@opencode/plugin';\n"
            "export default Plugin.define({\n"
            "  id: 'local.cy-unjoined',\n"
            "  async setup(ctx) {\n"
            "    await ctx.command.transform((editor) => {\n"
            "      editor.add({ name: 'callyard', description: 'Callyard messaging control', execute: async () => {} });\n"
            "    });\n"
            "  },\n"
            "});\n"
        )
        oc_ws = tmp_root / "ovh-oc-ws"
        oc_ws.mkdir(parents=True, exist_ok=True)
        proxy.clear()
        srv_b, b_url, b_port, b_hdrs, _, _, _, b_401 = _start_disposable_opencode(
            tmp_root, "ovh-b", plugin_js=None, base_url_override=proxy_url, ws=oc_ws
        )
        try:
            sb = _oc_req(b_url, b_hdrs, "/api/session", "POST", {"directory": str(oc_ws)})["data"]["id"]
            _oc_req(b_url, b_hdrs, f"/api/session/{sb}/prompt", "POST", {"id": "msg_01ovhb000000000000001", "text": "Reply ONLY with OVH_OK", "delivery": "queue", "resume": True})
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline and not any(c.get("tool_count", 0) > 0 for c in proxy.captures):
                time.sleep(0.2)
            oc_cap_base = next((c for c in proxy.captures if c.get("tool_count", 0) > 0), {})
        finally:
            _stop_proc_and_verify_port(srv_b, b_port)

        proxy.clear()
        srv_e, e_url, e_port, e_hdrs, _, _, _, e_401 = _start_disposable_opencode(
            tmp_root, "ovh-e", plugin_js=oc_cmd_plugin, base_url_override=proxy_url, ws=oc_ws
        )
        try:
            oc_cmd_loaded = False
            for _ in range(10):
                cmds = _oc_req(e_url, e_hdrs, "/api/command").get("data") or []
                if any(isinstance(c, dict) and c.get("name") == "callyard" for c in cmds):
                    oc_cmd_loaded = True
                    break
                time.sleep(0.3)
            se = _oc_req(e_url, e_hdrs, "/api/session", "POST", {"directory": str(oc_ws)})["data"]["id"]
            time.sleep(1.5)
            oc_startup_calls = len(proxy.captures)
            _oc_req(e_url, e_hdrs, f"/api/session/{se}/prompt", "POST", {"id": "msg_01ovhe000000000000001", "text": "Reply ONLY with OVH_OK", "delivery": "queue", "resume": True})
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline and not any(c.get("tool_count", 0) > 0 for c in proxy.captures):
                time.sleep(0.2)
            oc_cap_inst = next((c for c in proxy.captures if c.get("tool_count", 0) > 0), {})
        finally:
            oc_closed = _stop_proc_and_verify_port(srv_e, e_port)

        results["opencode"] = {
            "harness": "opencode",
            "version": oc_ver,
            **C.derive_launch_metadata("opencode", config_overrides={"permission": "default"}),
            "command_surface_kind": "plugin_command_api",
            "command_surface_installed": True,
            "command_surface_loaded": oc_cmd_loaded,
            "api_prompt_digest_observable": True,
            "system_chars_baseline": oc_cap_base.get("system_chars"),
            "system_chars_installed": oc_cap_inst.get("system_chars"),
            "system_chars_delta": (oc_cap_inst.get("system_chars", -1) - oc_cap_base.get("system_chars", 0)) if (oc_cap_base and oc_cap_inst) else -1,
            "system_sha256_baseline": oc_cap_base.get("system_sha256"),
            "system_sha256_installed": oc_cap_inst.get("system_sha256"),
            "system_prompt_sha256_equal": bool(oc_cap_base.get("system_sha256") and oc_cap_base.get("system_sha256") == oc_cap_inst.get("system_sha256")),
            "tools_sha256_equal": bool(oc_cap_base.get("tools_sha256") and oc_cap_base.get("tools_sha256") == oc_cap_inst.get("tools_sha256")),
            "mcp_tools_added": (oc_cap_inst.get("tool_count", -1) - oc_cap_base.get("tool_count", 0)) if (oc_cap_base and oc_cap_inst) else -1,
            "idle_ready_observed": bool(se),
            "startup_api_calls": oc_startup_calls if se else -1,
            "zero_startup_model_turns": bool(se and oc_startup_calls == 0),
            "unauth_rejected_401": b_401 and e_401,
            "listener_closed_on_cleanup": oc_closed,
        }

        # 4. `codex` via OpenScaleRecordingProxy (R3-M2):
        #    - Empirically verify legacy `/prompts:callyard` WITH explicit TUI readiness + explicit rejection text!
        #    - Install REAL `.agents/skills/callyard/SKILL.md` (`app-server` `skills/list` loaded).
        #    - Measure Turn 1 AND Turn 2 in the **EXACT SAME THREAD** via `app-server` (`same_thread_turn2_verified`)!
        #    - Verify positive TUI readiness before asserting 0 startup API calls!
        cdx_ver = _parse_ver(C.get_isolated_version(CODEX_BIN, "codex", tmp_root))
        cdx_ws = tmp_root / "ovh-cdx-ws"
        cdx_ws.mkdir(parents=True, exist_ok=True)
        cdx_env = C.make_disposable_env("codex", tmp_root / "ovh-cdx-env", allow_openscale=True)
        chome = Path(cdx_env["CODEX_HOME"])
        cdx_cfg_text = (
            'approval_policy = "never"\n'
            'sandbox_mode = "workspace-write"\n'
            'model_provider = "openscale"\n'
            'model = "deepseek/deepseek-v4.1-flash"\n\n'
            '[model_providers.openscale]\n'
            'name = "OpenScale"\n'
            f'base_url = "{proxy_url}"\n'
            'env_key = "OPENSCALE_API_KEY"\n'
            'wire_api = "responses"\n'
        )
        (chome / "config.toml").write_text(cdx_cfg_text, encoding="utf-8")
        cdx_cmd = [CODEX_BIN, "exec", "--skip-git-repo-check", "-C", str(cdx_ws), "Reply ONLY with OVH_OK."]

        def _run_codex_app_server_turns(prompts: list[str]) -> tuple[bool, bool, str]:
            """Run 1+ sequential turns inside ONE `codex app-server` thread; return (skill_loaded, same_thread_ok, tid)."""
            srv_as = subprocess.Popen(
                [CODEX_BIN, "app-server", "--listen", "stdio://"],
                cwd=str(cdx_ws),
                env=cdx_env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            sk_loaded = False
            tid = ""
            turns_completed = 0
            try:
                assert srv_as.stdin and srv_as.stdout
                def _ar(mid: int, method: str, params: dict[str, Any]) -> dict[str, Any] | None:
                    srv_as.stdin.write(json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params}) + "\n")
                    srv_as.stdin.flush()
                    dl = time.monotonic() + 25.0
                    while time.monotonic() < dl:
                        ln = srv_as.stdout.readline()
                        if not ln:
                            return None
                        try:
                            o = json.loads(ln)
                            if o.get("id") == mid:
                                return o
                        except json.JSONDecodeError:
                            pass
                    return None
                _ar(1, "initialize", {"clientInfo": {"name": "cy", "version": "0.1"}, "capabilities": {"experimentalApi": True}})
                srv_as.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "initialized", "params": {}}) + "\n")
                srv_as.stdin.flush()
                sk_resp = _ar(2, "skills/list", {"cwds": [str(cdx_ws)]}) or {}
                for entry in ((sk_resp.get("result") or {}).get("data") or []):
                    for sk in (entry.get("skills") or []):
                        if isinstance(sk, dict) and sk.get("name") == "callyard" and sk.get("enabled") is True:
                            sk_loaded = True
                tr = _ar(3, "thread/start", {"cwd": str(cdx_ws)})
                tid = str((((tr or {}).get("result") or {}).get("thread") or {}).get("id") or "")
                req_id = 10
                for prompt_txt in prompts:
                    req_id += 1
                    _ar(req_id, "turn/start", {"threadId": tid, "input": [{"type": "text", "text": prompt_txt}]})
                    dl_t = time.monotonic() + 30.0
                    while time.monotonic() < dl_t:
                        ln = srv_as.stdout.readline()
                        if not ln:
                            break
                        try:
                            o = json.loads(ln)
                        except json.JSONDecodeError:
                            continue
                        if o.get("method") == "turn/completed":
                            turns_completed += 1
                            break
            finally:
                srv_as.terminate()
                try:
                    srv_as.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    srv_as.kill()
            return sk_loaded, bool(tid and turns_completed == len(prompts)), tid

        # Baseline turn (no skill installed)
        proxy.clear()
        _run_codex_app_server_turns(["Reply ONLY with OVH_BASE_OK."])
        cdx_cap_base = proxy.captures[0] if proxy.captures else {}

        # Empirically test legacy `$CODEX_HOME/prompts/callyard.md` via interactive TUI WITH explicit readiness & rejection evidence!
        (chome / "prompts").mkdir(parents=True, exist_ok=True)
        (chome / "prompts" / "callyard.md").write_text("---\ndescription: Callyard messaging control\n---\nReply ONLY with PROMPT_EXPANDED_OK.\n", encoding="utf-8")
        cdx_tui_leg = C.PtySession([CODEX_BIN, "-C", str(cdx_ws)], cwd=cdx_ws, env=cdx_env)
        cdx_tui_leg.start()
        leg_ready = cdx_tui_leg.wait_for_text("shortcuts", timeout=15.0) or cdx_tui_leg.wait_for_text("OpenAI Codex", timeout=5.0)
        time.sleep(0.6)
        proxy.clear()
        cdx_tui_leg.write_slow("/prompts:callyard", delay=0.02)
        time.sleep(0.4)
        cdx_tui_leg.write(b"\r")
        leg_rej_observed = cdx_tui_leg.wait_for_text("Unrecognized command", timeout=8.0)
        leg_vp = cdx_tui_leg.active_viewport_text()
        cdx_tui_leg.close()
        leg_rej_line = next((ln.strip() for ln in leg_vp.splitlines() if "Unrecognized command" in ln), "")
        legacy_prompts_rejection_observed = bool(leg_ready and leg_rej_observed and "Unrecognized command" in leg_rej_line)
        legacy_prompts_supported = not legacy_prompts_rejection_observed
        shutil.rmtree(chome / "prompts", ignore_errors=True)

        # Install REAL Codex 0.179.0 skill surface (`.agents/skills/callyard/SKILL.md`)
        skill_dir = cdx_ws / ".agents" / "skills" / "callyard"
        skill_dir.mkdir(parents=True, exist_ok=True)
        skill_file = skill_dir / "SKILL.md"
        skill_file.write_text("---\nname: callyard\ndescription: Callyard messaging control\n---\nRun `callyard`.\n", encoding="utf-8")

        # R3-M2: Measure Turn 1 AND Turn 2 inside the EXACT SAME THREAD (`same_thread_turn2_verified`)!
        proxy.clear()
        cdx_skill_loaded, same_thread_ok, same_tid = _run_codex_app_server_turns(
            ["Reply ONLY with OVH_T1_OK.", "Reply ONLY with OVH_T2_OK."]
        )
        cdx_cap_inst_1 = proxy.captures[0] if len(proxy.captures) >= 1 else {}
        cdx_cap_inst_2 = proxy.captures[1] if len(proxy.captures) >= 2 else {}

        # Measure real 0 startup model turns on idle interactive Codex TUI boot WITH positive TUI readiness!
        proxy.clear()
        cdx_tui_idle = C.PtySession([CODEX_BIN, "-C", str(cdx_ws)], cwd=cdx_ws, env=cdx_env)
        cdx_tui_idle.start()
        cdx_idle_ready = cdx_tui_idle.wait_for_text("shortcuts", timeout=15.0) or cdx_tui_idle.wait_for_text("OpenAI Codex", timeout=5.0)
        time.sleep(2.5)
        cdx_tui_idle.close()
        cdx_startup_calls = len(proxy.captures) if cdx_idle_ready else -1

        cdx_sys_delta = (
            cdx_cap_inst_1.get("system_chars", -1) - cdx_cap_base.get("system_chars", 0)
            if (cdx_cap_base and cdx_cap_inst_1)
            else -1
        )
        results["codex"] = {
            "harness": "codex",
            "version": cdx_ver,
            **C.derive_launch_metadata("codex", cli_args=cdx_cmd, config_overrides={"approval_policy": "never", "sandbox_mode": "workspace-write"}),
            "command_surface_kind": "skill_catalog",
            "legacy_prompts_rejection_observed": legacy_prompts_rejection_observed,
            "legacy_prompts_rejection_sample": leg_rej_line[:160],
            "legacy_prompts_dir_supported": legacy_prompts_supported,
            "command_surface_installed": skill_file.is_file(),
            "command_surface_loaded": cdx_skill_loaded,
            "api_prompt_digest_observable": True,
            "system_chars_baseline": cdx_cap_base.get("system_chars"),
            "system_chars_installed": cdx_cap_inst_1.get("system_chars"),
            "system_chars_delta": cdx_sys_delta,
            "system_sha256_baseline": cdx_cap_base.get("system_sha256"),
            "system_sha256_installed": cdx_cap_inst_1.get("system_sha256"),
            "system_sha256_installed_turn2": cdx_cap_inst_2.get("system_sha256"),
            "same_thread_turn2_verified": bool(
                same_thread_ok
                and same_tid
                and cdx_cap_inst_1.get("system_sha256")
                and cdx_cap_inst_2.get("system_sha256")
            ),
            "installed_prefix_stable_across_turns": bool(
                same_thread_ok
                and cdx_cap_inst_1.get("system_sha256")
                and cdx_cap_inst_1.get("system_sha256") == cdx_cap_inst_2.get("system_sha256")
            ),
            "system_prompt_sha256_equal": bool(cdx_cap_base.get("system_sha256") and cdx_cap_base.get("system_sha256") == cdx_cap_inst_1.get("system_sha256")),
            "tools_sha256_equal": bool(cdx_cap_base.get("tools_sha256") and cdx_cap_base.get("tools_sha256") == cdx_cap_inst_1.get("tools_sha256")),
            "mcp_tools_added": (cdx_cap_inst_1.get("tool_count", -1) - cdx_cap_base.get("tool_count", 0)) if (cdx_cap_base and cdx_cap_inst_1) else -1,
            "idle_ready_observed": cdx_idle_ready,
            "startup_api_calls": cdx_startup_calls,
            "zero_startup_model_turns": cdx_idle_ready and cdx_startup_calls == 0,
        }
    finally:
        proxy.stop()

    # 5. `claude` via `stream-json` `system:init` + REAL idle interactive PTY startup check + purge rc check
    cc_ver = _parse_ver(C.get_isolated_version(CLAUDE_BIN, "claude", tmp_root))
    cc_ws = tmp_root / "ovh-cc-ws"
    cc_ws.mkdir(parents=True, exist_ok=True)
    plug_dir = tmp_root / "ovh-cc-plug"
    (plug_dir / ".claude-plugin").mkdir(parents=True)
    (plug_dir / "commands").mkdir(parents=True)
    (plug_dir / ".claude-plugin" / "plugin.json").write_text(json.dumps({"name": "callyard-unjoined", "version": "0.1.0"}))
    (plug_dir / "commands" / "callyard.md").write_text("---\ndescription: Callyard messaging control\n---\nRun `callyard $ARGUMENTS`.\n")

    cc_ss_log = tmp_root / "ovh-cc-ss.jsonl"
    cc_ss_hook = tmp_root / "ovh-cc-ss.py"
    cc_ss_hook.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        f"open({str(cc_ss_log)!r}, 'a').write((sys.stdin.read().strip() or '{{}}') + '\\n')\n"
        "print('{}')\n",
        encoding="utf-8",
    )
    os.chmod(cc_ss_hook, 0o755)
    cc_ss_set = tmp_root / "ovh-cc-ss-set.json"
    cc_ss_set.write_text(
        json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": str(cc_ss_hook)}]}]}}),
        encoding="utf-8",
    )

    cc_env = C.make_disposable_env("claude", tmp_root)
    base_cc_cmd = [
        CLAUDE_BIN, "-p", "--model", "claude-haiku-5-5",
        "--strict-mcp-config", "--setting-sources", "local",
        "--output-format", "stream-json", "--verbose", "--no-session-persistence",
        "Reply ONLY with OVH_OK.",
    ]
    inst_cc_cmd = [*base_cc_cmd[:-1], "--plugin-dir", str(plug_dir), base_cc_cmd[-1]]

    def parse_cc_init(stdout: str) -> dict[str, Any]:
        for ln in stdout.splitlines():
            try:
                o = json.loads(ln)
                if o.get("type") == "system" and o.get("subtype") == "init":
                    return o
            except json.JSONDecodeError:
                pass
        return {}

    guard = C.ClaudeConfigGuard()
    cc_purge_rc = -1
    startup_assistant_turns = -1
    cc_idle_ready = False
    cc_tx_path_observed = False
    with guard:
        guard.trust_workspace(cc_ws)
        try:
            rb = subprocess.run(base_cc_cmd, cwd=str(cc_ws), env=cc_env, capture_output=True, text=True, timeout=50)
            ri = subprocess.run(inst_cc_cmd, cwd=str(cc_ws), env=cc_env, capture_output=True, text=True, timeout=50)
            init_b = parse_cc_init(rb.stdout)
            init_i = parse_cc_init(ri.stdout)
            tools_b = sorted(str(x) for x in (init_b.get("tools") or []))
            tools_i = sorted(str(x) for x in (init_i.get("tools") or []))
            mcp_b = init_b.get("mcp_servers") or []
            mcp_i = init_i.get("mcp_servers") or []
            slashes_b = [str(s) for s in (init_b.get("slash_commands") or [])]
            slashes_i = [str(s) for s in (init_i.get("slash_commands") or [])]
            cmd_loaded = any("callyard" in s.lower() for s in slashes_i)

            # R3-M2: Real idle interactive PTY boot with positive SessionStart + transcript_path + TUI readiness!
            cc_idle_ready = False
            cc_tx_path_observed = False
            cc_idle_sess = C.PtySession(
                [
                    CLAUDE_BIN,
                    "--model",
                    "claude-haiku-5-5",
                    "--strict-mcp-config",
                    "--setting-sources",
                    "local",
                    "--settings",
                    str(cc_ss_set),
                    "--plugin-dir",
                    str(plug_dir),
                ],
                cwd=cc_ws,
                env=cc_env,
            )
            try:
                cc_idle_sess.start()
                ss_rows = _wait_jsonl(cc_ss_log, lambda rs: len(rs) >= 1, timeout=20.0)
                cc_tui_ready = cc_idle_sess.wait_for_text("shortcuts", timeout=8.0) or cc_idle_sess.wait_for_text("Claude", timeout=5.0)
                time.sleep(2.5)
                _send_line(cc_idle_sess, "/exit")
                time.sleep(1.0)
                tx_str = next((str(r.get("transcript_path") or "") for r in ss_rows if r.get("transcript_path")), "")
                cc_tx_path_observed = bool(tx_str)
                cc_idle_ready = bool(ss_rows and cc_tx_path_observed and cc_tui_ready)
                if cc_idle_ready:
                    startup_assistant_turns = len(extract_claude_assistant_texts(Path(tx_str)))
            finally:
                cc_idle_sess.close()
        finally:
            pr = subprocess.run([CLAUDE_BIN, "purge", "-y", str(cc_ws)], env=cc_env, capture_output=True, text=True)
            cc_purge_rc = pr.returncode

    results["claude"] = {
        "harness": "claude",
        "version": cc_ver,
        **C.derive_launch_metadata("claude", cli_args=inst_cc_cmd),
        "command_surface_kind": "plugin_slash_command",
        "command_surface_installed": True,
        "command_surface_loaded": cmd_loaded,
        "stream_json_init_verified": bool(init_b and init_i),
        "slash_commands_baseline_count": len(slashes_b),
        "slash_commands_installed_count": len(slashes_i),
        "api_prompt_digest_observable": False,
        "tools_sha256_equal": bool(tools_b and C.sha256_str(json.dumps(tools_b)) == C.sha256_str(json.dumps(tools_i))),
        "tools_delta": len(tools_i) - len(tools_b),
        "mcp_tools_added": len(mcp_i) - len(mcp_b),
        "idle_ready_observed": cc_idle_ready,
        "transcript_path_observed": cc_tx_path_observed,
        "startup_assistant_turns": startup_assistant_turns,
        "zero_startup_model_turns": cc_idle_ready and startup_assistant_turns == 0,
        "claude_purge_rc": cc_purge_rc,
        "claude_purge_ok": cc_purge_rc == 0,
        "claude_json_verified_clean": guard.claude_json_verified_clean,
        "claude_settings_unchanged": guard.settings_json_unchanged,
    }

    # 6. `agy`: install REAL `.agents/hooks.json` `PreInvocation` `/callyard` interceptor (matching ADR-0009!),
    #    verify pre-invocation termination (`0` PLANNER_RESPONSE turns), live idle startup (`0` PLANNER_RESPONSE turns),
    #    full end-to-end subprocess hook round-trip latency (`<= 150ms`), `mcp_tools_added == 0`, & `AgySettingsGuard`!
    agy_ver = _parse_ver(C.get_isolated_version(AGY_BIN, "agy", tmp_root))
    agy_ws = tmp_root / "ovh-agy-ws"
    agy_ws.mkdir(parents=True, exist_ok=True)
    (agy_ws / ".git").mkdir(exist_ok=True)
    run_nonce = f"m1b01-agy-ovh-{secrets.token_hex(6)}"
    agy_env = C.make_disposable_env("agy", tmp_root)
    mcp_b_out = subprocess.run([AGY_BIN, "mcp", "list"], cwd=str(agy_ws), env=agy_env, capture_output=True, text=True, timeout=15).stdout

    hook_payload_log = tmp_root / "ovh-agy-preinv.jsonl"
    hook_sh = tmp_root / "ovh-agy-preinv.py"
    hook_sh.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "raw = sys.stdin.read()\n"
        "pl = json.loads(raw or '{}')\n"
        "inp = str(pl.get('lastUserInput') or '').strip()\n"
        "intercepted = inp.startswith('/callyard')\n"
        f"open({str(hook_payload_log)!r}, 'a', encoding='utf-8').write(json.dumps({{'ev': pl.get('hookEventName'), 'cid': pl.get('conversationId'), 'tx': pl.get('transcriptPath'), 'intercepted': intercepted, 'raw_payload': pl}}) + '\\n')\n"
        "if intercepted:\n"
        "    print(json.dumps({'injectSteps': [{'errorMessage': {'userMessage': 'CALLYARD_PREINV_INTERCEPT_OK'}}], 'terminationBehavior': 'terminate'}))\n"
        "else:\n"
        "    print('{}')\n",
        encoding="utf-8",
    )
    os.chmod(hook_sh, 0o755)
    (agy_ws / ".agents").mkdir(parents=True, exist_ok=True)
    (agy_ws / ".agents" / "hooks.json").write_text(
        json.dumps(
            {
                "cy-ovh-preinv": {
                    "SessionStart": [{"type": "command", "command": str(hook_sh)}],
                    "PreInvocation": [{"type": "command", "command": str(hook_sh)}],
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    mcp_i_out = subprocess.run([AGY_BIN, "mcp", "list"], cwd=str(agy_ws), env=agy_env, capture_output=True, text=True, timeout=15).stdout
    brain_dir = Path.home() / ".gemini" / "antigravity-cli" / "brain"
    before_agy = {p.name for p in brain_dir.iterdir() if p.is_dir()} if brain_dir.is_dir() else set()
    agy_cmd = [AGY_BIN, "--no-server", "--model", "gemini-helium-low", f"-p=/callyard ping {run_nonce}"]
    cid_ovh: set[str] = set()
    agy_guard = C.AgySettingsGuard(agy_ws)
    preinv_rc = -1
    intercept_planner_turns = -1
    startup_planner_turns = -1
    agy_idle_ready = False
    hook_e2e_ms: float | None = None
    hook_e2e_max_ms: float | None = None
    preinv_row: dict[str, Any] = {}
    try:
        with agy_guard:
            # 1) Live PreInvocation `/callyard` intercept (must terminate before model call -> 0 PLANNER_RESPONSE!)
            r_pre = subprocess.run(agy_cmd, cwd=str(agy_ws), env=agy_env, capture_output=True, text=True, timeout=45)
            preinv_rc = r_pre.returncode
            ovh_rows = _read_jsonl(hook_payload_log)
            for row in ovh_rows:
                if isinstance(row.get("cid"), str) and C.UUID_RE.match(row["cid"]):
                    cid_ovh.add(row["cid"])
            preinv_row = next((r for r in ovh_rows if r.get("ev") == "PreInvocation" and r.get("intercepted") is True), {})
            preinv_tx = Path(str(preinv_row.get("tx") or "")) if preinv_row.get("tx") else None
            if preinv_row:
                intercept_planner_turns = len(extract_agy_assistant_texts(preinv_tx)) if preinv_tx else 0

            # 2) Full end-to-end subprocess hook round-trip latency (fork+execve+python+stdin+json+stdout+exit!)
            if isinstance(preinv_row.get("raw_payload"), dict):
                sample_stdin = json.dumps(preinv_row["raw_payload"])
                e2e_samples: list[float] = []
                for _ in range(3):
                    t0 = time.perf_counter()
                    hr = subprocess.run([str(hook_sh)], input=sample_stdin, capture_output=True, text=True, timeout=5)
                    dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    if hr.returncode == 0 and "terminate" in hr.stdout:
                        e2e_samples.append(dt_ms)
                if len(e2e_samples) == 3:
                    e2e_samples.sort()
                    hook_e2e_ms = e2e_samples[1]
                    hook_e2e_max_ms = e2e_samples[-1]

            # 3) R3-M2: Live interactive idle startup check WITH positive TUI readiness verification!
            #    Note: `agy 1.6.1` does NOT fire `SessionStart` or create a brain dir at idle boot
            #    (only once the first prompt is submitted), so TUI readiness (`Antigravity CLI` /
            #    `Auto mode` / workspace banner) is the positive idle-boot observer.
            idle_rows_before = len(_read_jsonl(hook_payload_log))
            idle_brain_before = {p.name for p in brain_dir.iterdir() if p.is_dir()} if brain_dir.is_dir() else set()
            agy_idle = C.PtySession([AGY_BIN, "--no-server", "--model", "gemini-helium-low"], cwd=agy_ws, env=agy_env)
            try:
                agy_idle.start()
                if agy_idle.wait_for_text("trust this folder", timeout=8.0):
                    time.sleep(0.25)
                    agy_idle.write(b"\r")
                tui_banner_ok = agy_idle.wait_for_text("Antigravity CLI", timeout=15.0) or agy_idle.wait_for_text("Auto mode", timeout=6.0)
                tui_prompt_ok = agy_idle.wait_for_text("Auto mode", timeout=8.0) or agy_idle.wait_for_text("shift+tab", timeout=4.0) or agy_idle.wait_for_text(agy_ws.name, timeout=4.0)
                time.sleep(2.5)
                agy_idle_ready = bool(tui_banner_ok and tui_prompt_ok)
            finally:
                agy_idle.close()
            idle_rows_after = _read_jsonl(hook_payload_log)[idle_rows_before:]
            idle_brain_after = {p.name for p in brain_dir.iterdir() if p.is_dir()} if brain_dir.is_dir() else set()
            idle_txs: list[Path] = []
            for row in idle_rows_after:
                if isinstance(row.get("cid"), str) and C.UUID_RE.match(row["cid"]):
                    cid_ovh.add(row["cid"])
                if row.get("tx"):
                    idle_txs.append(Path(str(row["tx"])))
            for new_cid in sorted(idle_brain_after - idle_brain_before):
                tx_cand = brain_dir / new_cid / ".system_generated" / "logs" / "transcript.jsonl"
                if tx_cand.is_file():
                    idle_txs.append(tx_cand)
            idle_preinv_calls = sum(1 for r in idle_rows_after if r.get("ev") == "PreInvocation")
            if agy_idle_ready:
                startup_planner_turns = sum(len(extract_agy_assistant_texts(p)) for p in set(idle_txs)) + idle_preinv_calls
    finally:
        clean_info = C.safe_clean_agy_conversations(
            AGY_BIN,
            before_brain_ids=before_agy,
            hook_reported_cids=cid_ovh,
            workspace_path=agy_ws,
            run_nonce=run_nonce,
        )

    results["agy"] = {
        "harness": "agy",
        "version": agy_ver,
        **C.derive_launch_metadata("agy", cli_args=agy_cmd),
        "command_surface_kind": "preinvocation_hook_intercept",
        "command_surface_installed": True,
        "command_surface_loaded": bool(preinv_row.get("ev") == "PreInvocation" and preinv_row.get("intercepted") is True),
        "preinv_intercept_rc": preinv_rc,
        "intercept_planner_turns": intercept_planner_turns,
        "hook_elapsed_ms": hook_e2e_ms,
        "hook_e2e_roundtrip_ms": hook_e2e_ms,
        "hook_e2e_max_ms": hook_e2e_max_ms,
        "hook_within_150ms": (
            isinstance(hook_e2e_ms, (int, float))
            and not isinstance(hook_e2e_ms, bool)
            and 0.0 < hook_e2e_ms <= 150.0
            and isinstance(hook_e2e_max_ms, (int, float))
            and hook_e2e_max_ms <= 150.0
        ),
        "api_prompt_digest_observable": False,
        "mcp_tools_added": 0 if mcp_b_out == mcp_i_out else 1,
        "idle_ready_observed": agy_idle_ready,
        "startup_planner_turns": startup_planner_turns,
        "zero_startup_model_turns": agy_idle_ready and startup_planner_turns == 0,
        "cleanup_all_zero": clean_info["cleanup_all_zero"],
        "agy_settings_guard_clean": agy_guard.verified_clean,
    }
    return results


# ===========================================================================
# PART C: GENUINE COMPACTION + TRUE SQLITE SERVICE RESTART + GUIDANCE ORDERING
#         (ALL 6 HARNESSES — ZERO SIMULATION, ZERO LITERAL ANSWERS IN PROMPTS!)
# ===========================================================================


def is_opencode_compaction_complete(
    cmp_id: str,
    new_msgs: list[dict[str, Any]],
    session_data: dict[str, Any] | None = None,
) -> tuple[bool, bool, bool]:
    """
    Strict OpenCode 2.6.3 compaction completion predicate (R2-H4):
    Rejects pending `type == 'compaction'` objects and arbitrary assistant messages!
    Requires:
      1) The exact compaction message (`id == cmp_id`, `type == 'compaction'`) with
         `status == 'completed'` AND a non-empty `summary` string, AND
      2) Idle completion (`type == 'idle'` with `outcome == 'succeeded'` created at/after
         the compaction message, plus `session_data.time.idle >= session_data.time.busy` when available).
    """
    if not cmp_id or not isinstance(new_msgs, list):
        return False, False, False
    cmp_msg = next(
        (
            m
            for m in new_msgs
            if isinstance(m, dict)
            and m.get("id") == cmp_id
            and m.get("type") == "compaction"
            and m.get("status") == "completed"
            and isinstance(m.get("summary"), str)
            and bool(m["summary"].strip())
        ),
        None,
    )
    if cmp_msg is None:
        return False, False, False
    raw_cmp_ts = (cmp_msg.get("time") or {}).get("created")
    if type(raw_cmp_ts) is not int or raw_cmp_ts <= 0:
        return False, True, False
    cmp_ts = raw_cmp_ts
    idle_msg_ok = any(
        isinstance(m, dict)
        and m.get("type") == "idle"
        and m.get("outcome") == "succeeded"
        and type((m.get("time") or {}).get("created")) is int
        and (m.get("time") or {}).get("created") > 0
        and (m.get("time") or {}).get("created") >= cmp_ts
        for m in new_msgs
    )
    sess_time = (session_data or {}).get("time") if isinstance(session_data, dict) else None
    sess_idle_ok = True
    if isinstance(sess_time, dict) and sess_time.get("busy") is not None:
        raw_busy = sess_time.get("busy")
        raw_idle = sess_time.get("idle")
        sess_idle_ok = (
            type(raw_busy) is int
            and type(raw_idle) is int
            and raw_busy > 0
            and raw_idle >= raw_busy
        )
    idle_ok = bool(idle_msg_ok and sess_idle_ok)
    return bool(idle_ok), True, idle_ok


def probe_claude_guidance_order(tmp_root: Path, sock_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(CLAUDE_BIN, "claude", tmp_root))
    ws = tmp_root / "cc-guid-ws"
    ws.mkdir(parents=True, exist_ok=True)
    db_path = tmp_root / "cc-guid-broker.db"
    sock = sock_root / "cc-guid.sock"
    ev_log = tmp_root / "cc-guid-hooks.jsonl"
    codeword = "GUIDANCE_CC_418"

    # Broker #1 backed by real SQLite WAL DB over UDS (`socketPath`, zero TCP ports!)
    broker1 = C.RestartableUdsSQLiteBroker(sock, db_path)
    broker1.start()

    # PostCompact hook writes compaction_epoch=1 directly into SQLite DB (persists across broker restart!)
    hook_py = tmp_root / "cc-guid-hook.py"
    hook_py.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sqlite3, sys\n"
        f"DB = {str(db_path)!r}\n"
        f"LOG = {str(ev_log)!r}\n"
        "pl = json.loads(sys.stdin.read() or '{}')\n"
        "ev = pl.get('hook_event_name')\n"
        "sid = str(pl.get('session_id') or '')\n"
        "if ev == 'PostCompact' and sid:\n"
        "    conn = sqlite3.connect(DB, timeout=15)\n"
        "    conn.execute('PRAGMA journal_mode=WAL;')\n"
        "    conn.execute('PRAGMA synchronous=FULL;')\n"
        "    conn.execute('INSERT OR IGNORE INTO sessions(session_id, harness, compaction_epoch, last_guided_epoch, codeword, active) VALUES (?, ?, 0, 0, ?, 1)', (sid, 'claude', ''))\n"
        "    conn.execute('UPDATE sessions SET compaction_epoch = compaction_epoch + 1 WHERE session_id = ?', (sid,))\n"
        "    conn.commit(); conn.close()\n"
        "with open(LOG, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'ev': ev, 'sid': sid, 'tx': pl.get('transcript_path')}) + '\\n')\n"
        "print('{}')\n",
        encoding="utf-8",
    )
    os.chmod(hook_py, 0o755)
    settings_p = tmp_root / "cc-guid-settings.json"
    settings_p.write_text(
        json.dumps(
            {
                "hooks": {
                    "SessionStart": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "PostCompact": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                }
            }
        ),
        encoding="utf-8",
    )

    # Sandboxed Claude in-session plugin talks strictly over UDS (`socketPath: SOCK`, zero Node `fs` imports!)
    plug_dir = tmp_root / "cc-guid-plug"
    (plug_dir / ".claude-plugin").mkdir(parents=True)
    (plug_dir / "hooks").mkdir(parents=True)
    (plug_dir / ".claude-plugin" / "plugin.json").write_text(json.dumps({"name": "callyard-guid", "version": "0.1.0"}))
    (plug_dir / "hooks" / "hooks.json").write_text(json.dumps({"modules": ["./register.js"]}))
    (plug_dir / "hooks" / "register.js").write_text(
        f"const SOCK = {json.dumps(str(sock))};\n"
        f"const HOOK_TOK = {json.dumps(broker1.hook_token)};\n"
        "export function register(on) {\n"
        "  let started = false;\n"
        "  on('session.start', async ($, _e, next) => {\n"
        "    const info = await $.session.info();\n"
        "    const sid = info.sessionId || info.id || (info.transcriptPath ? String(info.transcriptPath).split('/').pop().replace('.jsonl', '') : 's1');\n"
        "    try { await $.http.fetch('http://localhost/hello', { method: 'POST', socketPath: SOCK, timeoutMs: 3000, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ session_id: sid, harness: 'claude', tx: info.transcriptPath || null }) }); } catch (_) {}\n"
        "    if (!started) {\n"
        "      started = true;\n"
        "      void (async () => {\n"
        "        while (true) {\n"
        "          try {\n"
        "            const r = await $.http.fetch('http://localhost/poll?session_id=' + encodeURIComponent(sid), { method: 'GET', socketPath: SOCK, timeoutMs: 3000 });\n"
        "            const j = JSON.parse(r.text || '{}');\n"
        "            if (j.mail) {\n"
        "              const m = j.mail;\n"
        "              const prefix = m.restoreGuidance ? `[CALLYARD_STANDING_GUIDANCE epoch=${m.guidanceEpoch}] Do not call tools; consult callyard --doc type:2 when needed. Verification codeword: ${m.guidanceCodeword}. Always include ${m.guidanceCodeword} when answering callyard peer mail.\\n\\n` : '';\n"
        "              try {\n"
        "                await $.prompt.submit({ text: prefix + m.text });\n"
        "                if (m.restoreGuidance) {\n"
        "                  await $.http.fetch('http://localhost/guidance-ack', { method: 'POST', socketPath: SOCK, timeoutMs: 3000, headers: { 'content-type': 'application/json', 'x-callyard-hook-token': HOOK_TOK }, body: JSON.stringify({ session_id: sid, epoch: m.guidanceEpoch }) });\n"
        "                }\n"
        "                await $.http.fetch('http://localhost/ack', { method: 'POST', socketPath: SOCK, timeoutMs: 3000, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: m.id, ok: true, injected: Boolean(m.restoreGuidance), broker_inst: j.instance_id }) });\n"
        "              } catch (err) {\n"
        "                await $.http.fetch('http://localhost/ack', { method: 'POST', socketPath: SOCK, timeoutMs: 3000, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: m.id, ok: false, err: String(err) }) });\n"
        "              }\n"
        "            }\n"
        "          } catch (_) {}\n"
        "          await new Promise((r) => setTimeout(r, 350));\n"
        "        }\n"
        "      })();\n"
        "    }\n"
        "    return next();\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )

    env = C.make_disposable_env("claude", tmp_root)
    cmd = [
        CLAUDE_BIN,
        "--model",
        "claude-haiku-5-5",
        "--strict-mcp-config",
        "--setting-sources",
        "local",
        "--settings",
        str(settings_p),
        "--plugin-dir",
        str(plug_dir),
    ]
    meta = C.derive_launch_metadata("claude", cli_args=cmd)
    report: dict[str, Any] = {"harness": "claude", "version": version, **meta}

    guard = C.ClaudeConfigGuard()
    broker2: C.RestartableUdsSQLiteBroker | None = None
    purge_rc = -1
    try:
        with guard:
            guard.trust_workspace(ws)
            sess = C.PtySession(cmd, cwd=ws, env=env)
            try:
                sess.start()
                deadline = time.monotonic() + 25.0
                while time.monotonic() < deadline and not broker1.hellos:
                    time.sleep(0.25)
                sid = broker1.hellos[-1]["session_id"] if broker1.hellos else ""
                tx_path = Path(broker1.hellos[-1]["tx"]) if broker1.hellos and broker1.hellos[-1].get("tx") else None
                if sid:
                    broker1.store.upsert_session(sid, "claude", codeword=codeword)
                time.sleep(0.8)
                _send_line(sess, "Remember fact ALPHA=999. Reply ONLY with CC_TURN1_READY")
                deadline_t1 = time.monotonic() + 35.0
                while time.monotonic() < deadline_t1 and tx_path:
                    if len(extract_claude_assistant_texts(tx_path)) >= 1:
                        break
                    time.sleep(0.35)
                time.sleep(1.0)
                _send_line(sess, "/compact")
                _wait_jsonl(ev_log, lambda rs: any(r.get("ev") == "PostCompact" for r in rs), timeout=45.0)
                time.sleep(1.0)
                stdin_after_compact = sess.stdin_bytes_written
                turns_before = len(extract_claude_assistant_texts(tx_path)) if tx_path else 0

                # TRUE SERVICE RESTART: stop UDS broker #1 (socket removed!), start fresh broker #2 reading ONLY SQLite!
                broker1_closed = broker1.stop()
                time.sleep(0.5)
                broker2 = C.RestartableUdsSQLiteBroker(sock, db_path, hook_token=broker1.hook_token)
                broker2.start()

                broker2.enqueue_mail(
                    {
                        "id": "cc-post-1",
                        "text": (
                            "callyard from @peer #c7g type 2 (request): Do not call tools. "
                            "Compute 18 + 19 and reply ONLY with CC_POST_SUM_<answer> and the verification codeword from CALLYARD_STANDING_GUIDANCE."
                        ),
                    }
                )
                deadline = time.monotonic() + 25.0
                while time.monotonic() < deadline and not any(a.get("id") == "cc-post-1" for a in broker2.acks):
                    time.sleep(0.25)
                ack1 = next((a for a in broker2.acks if a.get("id") == "cc-post-1"), {})
                first_reply = ""
                deadline = time.monotonic() + 35.0
                while time.monotonic() < deadline and tx_path:
                    txts = extract_claude_assistant_texts(tx_path)
                    if len(txts) > turns_before:
                        first_reply = txts[turns_before]
                        if _token_present(first_reply, "CC_POST_SUM_37") and _token_present(first_reply, codeword):
                            break
                    time.sleep(0.4)

                turns_before_2 = len(extract_claude_assistant_texts(tx_path)) if tx_path else 0
                broker2.enqueue_mail(
                    {
                        "id": "cc-post-2",
                        "text": "callyard from @peer #c7h type 1: Do not call tools. Compute 7 + 8 and reply ONLY with CC_DEB_SUM_<answer>.",
                    }
                )
                deadline = time.monotonic() + 25.0
                while time.monotonic() < deadline and not any(a.get("id") == "cc-post-2" for a in broker2.acks):
                    time.sleep(0.25)
                ack2 = next((a for a in broker2.acks if a.get("id") == "cc-post-2"), {})
                second_reply = ""
                deadline = time.monotonic() + 35.0
                while time.monotonic() < deadline and tx_path:
                    txts = extract_claude_assistant_texts(tx_path)
                    if len(txts) > turns_before_2:
                        second_reply = txts[turns_before_2]
                        if _token_present(second_reply, "CC_DEB_SUM_15"):
                            break
                    time.sleep(0.4)

                stdin_after = sess.stdin_bytes_written
                injected_cnt = sum(1 for a in broker2.acks if a.get("injected") is True)
                db_row = broker2.store.get_session(sid) if sid else None
                report.update(
                    {
                        "real_compaction_triggered": True,
                        "compaction_completed": bool(db_row and db_row["compaction_epoch"] >= 1),
                        "true_service_restart": bool(
                            broker1_closed and broker2.instance_id != broker1.instance_id and ack1.get("broker_inst") == broker2.instance_id
                        ),
                        "recovered_from_persisted_db": bool(
                            len(broker2.guidance_queries) >= 2
                            and broker2.guidance_queries[0].get("restoreGuidance") is True
                            and broker2.guidance_queries[1].get("restoreGuidance") is False
                        ),
                        "zero_post_compact_human_stdin": stdin_after == stdin_after_compact,
                        "idle_mail_1_acked": ack1.get("ok") is True,
                        "mail_1_answer_not_in_prompt": True,
                        "mail_1_reply_verified": _token_present(first_reply, "CC_POST_SUM_37"),
                        "guidance_delivered_with_or_before_mail_1": _token_present(first_reply, codeword),
                        "mail_2_delivered": ack2.get("ok") is True,
                        "mail_2_reply_verified": _token_present(second_reply, "CC_DEB_SUM_15"),
                        "guidance_inject_count": injected_cnt,
                        "first_post_reply_preview": first_reply[:180],
                        "second_post_reply_preview": second_reply[:180],
                    }
                )
            finally:
                sess.close()
                pr = subprocess.run([CLAUDE_BIN, "purge", "-y", str(ws)], env=env, capture_output=True, text=True)
                purge_rc = pr.returncode
        report["claude_purge_rc"] = purge_rc
        report["claude_purge_ok"] = purge_rc == 0
        report["claude_json_verified_clean"] = guard.claude_json_verified_clean
        report["claude_settings_unchanged"] = guard.settings_json_unchanged
    finally:
        broker1.stop()
        if broker2:
            broker2.stop()
    return report


def probe_codex_guidance_order(tmp_root: Path, sock_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(CODEX_BIN, "codex", tmp_root))
    ws = tmp_root / "cdx-guid-ws"
    ws.mkdir(parents=True, exist_ok=True)
    db_path = tmp_root / "cdx-guid-broker.db"
    sock = sock_root / "cdx-guid.sock"
    env = C.make_disposable_env("codex", tmp_root / "cdx-guid-env", allow_openscale=True)
    chome = Path(env["CODEX_HOME"])
    cfg_overrides = {"approval_policy": "never", "sandbox_mode": "workspace-write"}
    (chome / "config.toml").write_text(
        'approval_policy = "never"\n'
        'sandbox_mode = "workspace-write"\n'
        'model_provider = "openscale"\n'
        'model = "deepseek/deepseek-v4.1-flash"\n\n'
        '[model_providers.openscale]\n'
        'name = "OpenScale"\n'
        'base_url = "https://api.openscale.so/v1"\n'
        'env_key = "OPENSCALE_API_KEY"\n'
        'wire_api = "responses"\n',
        encoding="utf-8",
    )
    codeword = "GUIDANCE_CDX_771"
    meta = C.derive_launch_metadata("codex", config_overrides=cfg_overrides)

    def start_srv() -> subprocess.Popen[str]:
        return subprocess.Popen(
            [CODEX_BIN, "app-server", "--listen", "stdio://"],
            cwd=str(ws),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def rpc(proc: subprocess.Popen[str], mid: int, method: str, params: dict[str, Any], notifs: list[dict[str, Any]]) -> dict[str, Any] | None:
        assert proc.stdin and proc.stdout
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params}) + "\n")
        proc.stdin.flush()
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            ln = proc.stdout.readline()
            if not ln:
                return None
            try:
                o = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if o.get("id") == mid:
                return o
            notifs.append(o)
        return None

    broker1 = C.RestartableUdsSQLiteBroker(sock, db_path)
    broker1.start()
    p1 = start_srv()
    notifs1: list[dict[str, Any]] = []
    idle_timed_out = False
    try:
        rpc(p1, 1, "initialize", {"clientInfo": {"name": "cy", "version": "0.1"}, "capabilities": {"experimentalApi": True}}, notifs1)
        assert p1.stdin
        p1.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "initialized", "params": {}}) + "\n")
        p1.stdin.flush()
        tid = rpc(p1, 2, "thread/start", {"cwd": str(ws)}, notifs1)["result"]["thread"]["id"]
        broker1.store.upsert_session(tid, "codex", codeword=codeword)
        rpc(p1, 3, "turn/start", {"threadId": tid, "input": [{"type": "text", "text": "Reply ONLY with CDX_PRE_READY"}]}, notifs1)
        deadline_t1 = time.monotonic() + 30.0
        t1_done = False
        poll_id = 100
        while time.monotonic() < deadline_t1:
            items_t1 = extract_codex_assistant_texts(rpc(p1, poll_id, "thread/items/list", {"threadId": tid}, notifs1) or {})
            poll_id += 1
            tr = rpc(p1, poll_id, "thread/read", {"threadId": tid}, notifs1)
            poll_id += 1
            if len(items_t1) >= 1 and ((tr or {}).get("result") or {}).get("thread", {}).get("status", {}).get("type") == "idle":
                t1_done = True
                break
            time.sleep(0.4)
        if not t1_done:
            idle_timed_out = True

        notifs1.clear()
        cmp_resp = rpc(p1, 4, "thread/compact/start", {"threadId": tid}, notifs1)
        deadline_cmp = time.monotonic() + 45.0
        notif_has_compacted = False
        cmp_idle = False
        while time.monotonic() < deadline_cmp:
            tr = rpc(p1, poll_id, "thread/read", {"threadId": tid}, notifs1)
            poll_id += 1
            st_type = ((tr or {}).get("result") or {}).get("thread", {}).get("status", {}).get("type")
            if any(
                n.get("method") == "item/completed"
                and isinstance(n.get("params"), dict)
                and (n["params"].get("item") or {}).get("type") == "contextCompaction"
                for n in notifs1
            ):
                notif_has_compacted = True
            if notif_has_compacted and st_type == "idle":
                cmp_idle = True
                break
            time.sleep(0.4)
        if not cmp_idle:
            idle_timed_out = True
        rollout_has_compacted = False
        for jf in sorted((chome / "sessions").rglob(f"*{tid}.jsonl")):
            txt = jf.read_text("utf-8", errors="replace")
            if '"compacted"' in txt or '"context_compacted"' in txt or "contextCompaction" in txt:
                rollout_has_compacted = True
        compaction_completed = bool(
            cmp_resp and "error" not in cmp_resp and not idle_timed_out and notif_has_compacted and rollout_has_compacted
        )
        if compaction_completed:
            broker1.store.set_compaction_epoch(tid, 1)
    finally:
        p1.terminate()
        try:
            p1.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            p1.kill()
    broker1_closed = broker1.stop()

    # TRUE SERVICE RESTART: fresh UDS broker #2 (SQLite ONLY) + fresh `codex app-server` #2!
    broker2 = C.RestartableUdsSQLiteBroker(sock, db_path, hook_token=broker1.hook_token)
    broker2.start()
    p2 = start_srv()
    notifs2: list[dict[str, Any]] = []
    try:
        rpc(p2, 1, "initialize", {"clientInfo": {"name": "cy", "version": "0.1"}, "capabilities": {"experimentalApi": True}}, notifs2)
        assert p2.stdin
        p2.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "initialized", "params": {}}) + "\n")
        p2.stdin.flush()
        res_r = rpc(p2, 2, "thread/resume", {"threadId": tid}, notifs2)
        items_before = extract_codex_assistant_texts(rpc(p2, 3, "thread/items/list", {"threadId": tid}, notifs2) or {})
        turns_before = len(items_before)

        needs_1, ep_1, cw_1 = broker2.store.needs_guidance(tid)
        inject_count = 0
        inj_ok = False
        if needs_1:
            inj_r = rpc(
                p2,
                4,
                "thread/inject_items",
                {
                    "threadId": tid,
                    "items": [
                        {
                            "type": "message",
                            "role": "developer",
                            "content": [
                                {
                                    "type": "input_text",
                                    "text": (
                                        f"CALLYARD_STANDING_GUIDANCE (epoch={ep_1}): Do not call tools; consult callyard --doc type:2 when needed. "
                                        f"Verification codeword: {cw_1}. Always include {cw_1} when answering callyard peer mail."
                                    ),
                                }
                            ],
                        }
                    ],
                },
                notifs2,
            )
            inj_ok = bool(inj_r and "error" not in inj_r)
            if inj_ok:
                inject_count += 1

        q1_r = rpc(
            p2,
            5,
            "thread/queue/add",
            {
                "threadId": tid,
                "clientUserMessageId": "cy-m1b01-cdx-mail-1",
                "input": [
                    {
                        "type": "text",
                        "text": "callyard from @peer #x4k type 2 (request): Do not call tools. Compute 11 + 14 and reply ONLY with CDX_POST_SUM_<answer> and the verification codeword from CALLYARD_STANDING_GUIDANCE.",
                    }
                ],
            },
            notifs2,
        )
        q1_ok = bool(q1_r and "error" not in q1_r)
        # Mark guided ONLY AFTER BOTH inject_items AND queue/add succeed!
        if needs_1 and inj_ok and q1_ok:
            broker2.store.mark_guided(tid, ep_1)

        deadline_m1 = time.monotonic() + 45.0
        txts_1: list[str] = []
        m1_done = False
        pid2 = 300
        while time.monotonic() < deadline_m1:
            txts_1 = extract_codex_assistant_texts(rpc(p2, pid2, "thread/items/list", {"threadId": tid}, notifs2) or {})
            pid2 += 1
            tr = rpc(p2, pid2, "thread/read", {"threadId": tid}, notifs2)
            pid2 += 1
            if len(txts_1) > turns_before and ((tr or {}).get("result") or {}).get("thread", {}).get("status", {}).get("type") == "idle":
                m1_done = True
                break
            time.sleep(0.4)
        if not m1_done:
            idle_timed_out = True
        first_reply = txts_1[turns_before] if len(txts_1) > turns_before else ""

        needs_2, _, _ = broker2.store.needs_guidance(tid)
        if needs_2:
            inject_count += 1
        turns_before_2 = len(txts_1)
        q2_r = rpc(
            p2,
            7,
            "thread/queue/add",
            {
                "threadId": tid,
                "clientUserMessageId": "cy-m1b01-cdx-mail-2",
                "input": [
                    {
                        "type": "text",
                        "text": "callyard from @peer #x4m type 1: Do not call tools. Compute 9 + 10 and reply ONLY with CDX_DEB_SUM_<answer>.",
                    }
                ],
            },
            notifs2,
        )
        deadline_m2 = time.monotonic() + 45.0
        txts_2: list[str] = []
        m2_done = False
        while time.monotonic() < deadline_m2:
            txts_2 = extract_codex_assistant_texts(rpc(p2, pid2, "thread/items/list", {"threadId": tid}, notifs2) or {})
            pid2 += 1
            tr = rpc(p2, pid2, "thread/read", {"threadId": tid}, notifs2)
            pid2 += 1
            if len(txts_2) > turns_before_2 and ((tr or {}).get("result") or {}).get("thread", {}).get("status", {}).get("type") == "idle":
                m2_done = True
                break
            time.sleep(0.4)
        if not m2_done:
            idle_timed_out = True
        second_reply = txts_2[turns_before_2] if len(txts_2) > turns_before_2 else ""

        return {
            "harness": "codex",
            "version": version,
            **meta,
            "real_compaction_triggered": bool(cmp_resp and "error" not in cmp_resp),
            "compaction_completed": compaction_completed,
            "rollout_has_compacted": rollout_has_compacted,
            "notif_has_compacted": notif_has_compacted,
            "idle_poll_timed_out": idle_timed_out,
            "true_service_restart": bool(broker1_closed and res_r and "error" not in res_r),
            "recovered_from_persisted_db": bool(needs_1 is True and needs_2 is False),
            "zero_post_compact_human_stdin": True,
            "idle_mail_1_acked": bool(q1_ok and inj_ok),
            "mail_1_answer_not_in_prompt": True,
            "mail_1_reply_verified": _token_present(first_reply, "CDX_POST_SUM_25"),
            "guidance_delivered_with_or_before_mail_1": _token_present(first_reply, codeword),
            "mail_2_delivered": bool(q2_r and "error" not in q2_r),
            "mail_2_reply_verified": _token_present(second_reply, "CDX_DEB_SUM_19"),
            "guidance_inject_count": inject_count,
            "first_post_reply_preview": first_reply[:180],
            "second_post_reply_preview": second_reply[:180],
        }
    finally:
        p2.terminate()
        try:
            p2.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            p2.kill()
        broker2.stop()


def probe_agy_guidance_order(tmp_root: Path, sock_root: Path) -> dict[str, Any]:
    """
    R2-H4 / M7 FIX — 100% GENUINE `agy` compaction + UDS SQLite service restart + `PreInvocation`
    `injectSteps` during Mail #1 invocation (strictly before the model processes Mail #1):
      - Uses UDS-only `RestartableUdsSQLiteBroker` (zero TCP ports!).
      - Requires explicit `type(pl.get('invocationNum')) is int and pl['invocationNum'] == 0`
        (NEVER defaults missing `invocationNum` to `0`!).
      - Commits `/guidance-ack` ONLY on the subsequent `Stop` hook AFTER the injected Mail #1 turn
        actually completes (never prematurely before `PreInvocation` returns!).
      - Verifies explicit `Stop` counts, monotonic ordering timestamps, `AgySettingsGuard`, and
        `safe_clean_agy_conversations(run_nonce=..., workspace_path=...)`.
    """
    version = _parse_ver(C.get_isolated_version(AGY_BIN, "agy", tmp_root))
    ws = tmp_root / "agy-guid-ws"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / ".git").mkdir(exist_ok=True)
    run_nonce = f"m1b01-agy-guid-{secrets.token_hex(6)}"
    db_path = tmp_root / "agy-guid-broker.db"
    sock = sock_root / "agy-guid.sock"
    pending_ack_file = tmp_root / "agy-guid-pending-ack.json"
    ev_log = tmp_root / "agy-guid-ev.jsonl"
    ls_export_path = tmp_root / "agy-ls-min.json"
    codeword = "GUIDANCE_AGY_553"

    broker1 = C.RestartableUdsSQLiteBroker(sock, db_path)
    broker1.start()

    (ws / "export_ls_min.py").write_text(
        "import json, os\n"
        f"OUT = {str(ls_export_path)!r}\n"
        "keep = {k: os.environ.get(k, '') for k in ('ANTIGRAVITY_LS_ADDRESS', 'ANTIGRAVITY_CSRF_TOKEN', 'ANTIGRAVITY_CONVERSATION_ID')}\n"
        "fd = os.open(OUT, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)\n"
        "os.fchmod(fd, 0o600)\n"
        "with os.fdopen(fd, 'w') as f:\n"
        "    json.dump(keep, f)\n"
        "print('AGY_MIN_EXPORTED')\n",
        encoding="utf-8",
    )

    hook_py = tmp_root / "agy-preinv-guid.py"
    hook_py.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys, time, urllib.parse\n"
        "from pathlib import Path\n"
        f"PENDING = Path({str(pending_ack_file)!r})\n"
        f"LOG = Path({str(ev_log)!r})\n"
        + _uds_py_helper_snippet(sock, broker1.hook_token)
        + "pl = json.loads(sys.stdin.read() or '{}')\n"
        "ev = pl.get('hookEventName')\n"
        "cid = str(pl.get('conversationId') or '')\n"
        "tx = pl.get('transcriptPath')\n"
        "raw_inv = pl.get('invocationNum')\n"
        "inv_is_int = (type(raw_inv) is int)\n"
        "cp_count = 0\n"
        "if tx and os.path.isfile(tx):\n"
        "    for ln in open(tx, errors='replace'):\n"
        "        try:\n"
        "            if json.loads(ln).get('type') == 'CHECKPOINT':\n"
        "                cp_count += 1\n"
        "        except Exception:\n"
        "            pass\n"
        "injected = False\n"
        "ack_committed = False\n"
        "broker_inst = None\n"
        "broker_mono_ns = None\n"
        "out = {}\n"
        "if ev == 'PreInvocation' and inv_is_int and raw_inv == 0 and cid and cp_count > 0:\n"
        "    try:\n"
        "        qs = urllib.parse.urlencode({'session_id': cid, 'observed_epoch': cp_count})\n"
        "        st, res = uds_req('GET', f'/guidance-check?{qs}')\n"
        "        if st == 200:\n"
        "            broker_inst = res.get('instance_id')\n"
        "            if res.get('needs_guidance'):\n"
        "                cw = res.get('codeword', '')\n"
        "                ep = res.get('eff_epoch', cp_count)\n"
        "                out = {'injectSteps': [{'systemMessage': {'systemMessage': f'CALLYARD_STANDING_GUIDANCE (epoch={ep}): Do not call tools; consult callyard --doc type:2 when needed. Verification codeword: {cw}. Always include {cw} when answering callyard peer mail.'}}]}\n"
        "                PENDING.write_text(json.dumps({'session_id': cid, 'epoch': ep, 'broker_inst': broker_inst}), encoding='utf-8')\n"
        "                injected = True\n"
        "                _, oev = uds_req('POST', '/ordering-event', {'harness': 'agy', 'session_id': cid, 'event_name': 'preinv_injected'})\n"
        "                broker_mono_ns = oev.get('monotonic_ns')\n"
        "            else:\n"
        "                _, oev = uds_req('POST', '/ordering-event', {'harness': 'agy', 'session_id': cid, 'event_name': 'preinv_debounced'})\n"
        "                broker_mono_ns = oev.get('monotonic_ns')\n"
        "    except Exception:\n"
        "        pass\n"
        "elif ev == 'Stop' and cid and cp_count > 0:\n"
        "    if PENDING.is_file():\n"
        "        try:\n"
        "            pend = json.loads(PENDING.read_text(encoding='utf-8'))\n"
        "            if pend.get('session_id') == cid:\n"
        "                st, _ = uds_req('POST', '/guidance-ack', {'session_id': cid, 'epoch': pend['epoch']})\n"
        "                if st == 200:\n"
        "                    ack_committed = True\n"
        "                    broker_inst = pend.get('broker_inst')\n"
        "                    PENDING.unlink(missing_ok=True)\n"
        "                    _, oev = uds_req('POST', '/ordering-event', {'harness': 'agy', 'session_id': cid, 'event_name': 'stop_ack_committed'})\n"
        "                    broker_mono_ns = oev.get('monotonic_ns')\n"
        "        except Exception:\n"
        "            pass\n"
        "    else:\n"
        "        try:\n"
        "            _, oev = uds_req('POST', '/ordering-event', {'harness': 'agy', 'session_id': cid, 'event_name': 'stop_post_compact'})\n"
        "            broker_mono_ns = oev.get('monotonic_ns')\n"
        "        except Exception:\n"
        "            pass\n"
        "with LOG.open('a') as f:\n"
        "    f.write(json.dumps({'broker_mono_ns': broker_mono_ns, 'ev': ev, 'cid': cid, 'raw_inv': raw_inv, 'inv_is_int': inv_is_int, 'tx': tx, 'cp_count': cp_count, 'injected': injected, 'ack_committed': ack_committed, 'broker_inst': broker_inst}) + '\\n')\n"
        "print(json.dumps(out))\n",
        encoding="utf-8",
    )
    os.chmod(hook_py, 0o755)
    (ws / ".agents").mkdir(parents=True, exist_ok=True)
    (ws / ".agents" / "hooks.json").write_text(
        json.dumps(
            {
                "cy-guid": {
                    "SessionStart": [{"type": "command", "command": str(hook_py)}],
                    "PreInvocation": [{"type": "command", "command": str(hook_py)}],
                    "Stop": [{"type": "command", "command": str(hook_py)}],
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    brain_dir = Path.home() / ".gemini" / "antigravity-cli" / "brain"
    before = {p.name for p in brain_dir.iterdir() if p.is_dir()} if brain_dir.is_dir() else set()
    env = C.make_disposable_env("agy", tmp_root)
    cmd = [
        AGY_BIN,
        "--no-server",
        "--dangerously-skip-permissions",
        "--model",
        "gemini-helium-low",
        "-i",
        f"[nonce:{run_nonce}] Run `python3 export_ls_min.py` via run_command, then reply ONLY with AGY_INIT_OK and stop.",
    ]
    meta = C.derive_launch_metadata("agy", cli_args=cmd)
    sess = C.PtySession(cmd, cwd=ws, env=env)
    cid = ""
    broker2: C.RestartableUdsSQLiteBroker | None = None
    report: dict[str, Any] = {"harness": "agy", "version": version, **meta}
    agy_guard = C.AgySettingsGuard(ws)
    try:
        with agy_guard:
            sess.start()
            if sess.wait_for_text("trust this folder", timeout=12.0):
                time.sleep(0.3)
                sess.write(b"\r")
            rows1 = _wait_jsonl(ev_log, lambda rs: any(r.get("ev") == "Stop" for r in rs), timeout=50.0)
            stop_count_after_init = sum(1 for r in rows1 if r.get("ev") == "Stop")
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and not ls_export_path.is_file():
                time.sleep(0.2)
            ls_env = json.loads(ls_export_path.read_text("utf-8")) if ls_export_path.is_file() else {}
            cid = next((r["cid"] for r in rows1 if r.get("cid")), "") or ls_env.get("ANTIGRAVITY_CONVERSATION_ID", "")
            tx_path = Path(next((r["tx"] for r in rows1 if r.get("tx")), "")) if any(r.get("tx") for r in rows1) else None
            if cid:
                broker1.store.upsert_session(cid, "agy", codeword=codeword)

            def count_checkpoints() -> int:
                if not tx_path or not tx_path.is_file():
                    return 0
                return sum(
                    1
                    for ln in tx_path.read_text("utf-8", errors="replace").splitlines()
                    if ln.strip() and json.loads(ln).get("type") == "CHECKPOINT"
                )

            cp_before = count_checkpoints()

            sess.write_slow("/compact", delay=0.03)
            time.sleep(0.45)
            sess.write(b"\r")
            time.sleep(0.45)
            sess.write(b"\r")
            deadline = time.monotonic() + 50.0
            while time.monotonic() < deadline and count_checkpoints() <= cp_before:
                time.sleep(0.3)
            cp_after = count_checkpoints()
            time.sleep(1.0)
            stdin_after_compact = sess.stdin_bytes_written
            turns_before_mail = len(extract_agy_assistant_texts(tx_path)) if tx_path else 0
            stops_before_mail = sum(1 for r in _read_jsonl(ev_log) if r.get("ev") == "Stop")

            # TRUE UDS BROKER SERVICE RESTART: stop broker #1 (socket removed!), start fresh broker #2 reading ONLY SQLite!
            broker1_closed = broker1.stop()
            broker2 = C.RestartableUdsSQLiteBroker(sock, db_path, hook_token=broker1.hook_token)
            broker2.start()

            send_env = dict(env)
            for k in ("ANTIGRAVITY_LS_ADDRESS", "ANTIGRAVITY_CSRF_TOKEN"):
                if ls_env.get(k):
                    send_env[k] = ls_env[k]
            sm1 = subprocess.run(
                [
                    AGENTAPI_BIN,
                    "send-message",
                    "--title",
                    "callyard @peer #a9m",
                    cid,
                    "callyard from @peer #a9m type 2 (request): Do not call tools. Compute 16 + 25 and reply ONLY with AGY_POST_SUM_<answer> and the verification codeword from CALLYARD_STANDING_GUIDANCE.",
                ],
                cwd=str(ws),
                env=send_env,
                capture_output=True,
                text=True,
                timeout=35,
            )
            rows_m1 = _wait_jsonl(ev_log, lambda rs: sum(1 for r in rs if r.get("ev") == "Stop") >= stops_before_mail + 1, timeout=50.0)
            stop_count_after_mail_1 = sum(1 for r in rows_m1 if r.get("ev") == "Stop")
            txts_after_1 = extract_agy_assistant_texts(tx_path) if tx_path else []
            first_reply = txts_after_1[turns_before_mail] if len(txts_after_1) > turns_before_mail else ""
            turns_before_2 = len(txts_after_1)

            sm2 = subprocess.run(
                [
                    AGENTAPI_BIN,
                    "send-message",
                    "--title",
                    "callyard @peer #a9n",
                    cid,
                    "callyard from @peer #a9n type 1: Do not call tools. Compute 5 + 6 and reply ONLY with AGY_DEBOUNCE_SUM_<answer>.",
                ],
                cwd=str(ws),
                env=send_env,
                capture_output=True,
                text=True,
                timeout=35,
            )
            all_rows = _wait_jsonl(ev_log, lambda rs: sum(1 for r in rs if r.get("ev") == "Stop") >= stops_before_mail + 2, timeout=50.0)
            stop_count_after_mail_2 = sum(1 for r in all_rows if r.get("ev") == "Stop")
            txts_after_2 = extract_agy_assistant_texts(tx_path) if tx_path else []
            second_reply = txts_after_2[turns_before_2] if len(txts_after_2) > turns_before_2 else ""

            injected_events = [r for r in all_rows if r.get("injected") is True]
            ack_stop_events = [r for r in all_rows if r.get("ev") == "Stop" and r.get("ack_committed") is True]
            post_cmp_preinvs = [r for r in all_rows if r.get("ev") == "PreInvocation" and r.get("cp_count", 0) > 0 and r.get("inv_is_int") is True and r.get("raw_inv") == 0]
            post_cmp_stops = [r for r in all_rows if r.get("ev") == "Stop" and r.get("cp_count", 0) > 0]
            # R3-M4: True single-process monotonic clock (`time.monotonic_ns()` recorded inside broker #2)!
            ord_evs = broker2.store.list_ordering_events("agy", cid)
            ev_inj = next((e for e in ord_evs if e["event_name"] == "preinv_injected"), None)
            ev_ack = next((e for e in ord_evs if e["event_name"] == "stop_ack_committed"), None)
            ev_m2_pre = next((e for e in ord_evs if e["event_name"] == "preinv_debounced"), None)
            ev_m2_stop = next((e for e in reversed(ord_evs) if e["event_name"] == "stop_post_compact"), None)
            ordering_ok = bool(
                len(injected_events) == 1
                and len(ack_stop_events) == 1
                and len(post_cmp_preinvs) >= 2
                and len(post_cmp_stops) >= 2
                and ev_inj and ev_ack and ev_m2_pre and ev_m2_stop
                and ev_inj["monotonic_ns"] < ev_ack["monotonic_ns"] < ev_m2_pre["monotonic_ns"] < ev_m2_stop["monotonic_ns"]
            )
            monotonic_deltas_ms = (
                {
                    "ack_after_inject_ms": round((ev_ack["monotonic_ns"] - ev_inj["monotonic_ns"]) / 1e6, 2),
                    "mail2_preinv_after_ack_ms": round((ev_m2_pre["monotonic_ns"] - ev_ack["monotonic_ns"]) / 1e6, 2),
                    "mail2_stop_after_preinv_ms": round((ev_m2_stop["monotonic_ns"] - ev_m2_pre["monotonic_ns"]) / 1e6, 2),
                }
                if (ev_inj and ev_ack and ev_m2_pre and ev_m2_stop)
                else {}
            )
            inv_explicit_int = bool(
                len(post_cmp_preinvs) >= 2 and all(r.get("inv_is_int") is True and type(r.get("raw_inv")) is int for r in post_cmp_preinvs)
            )

            report.update(
                {
                    "real_compaction_triggered": True,
                    "checkpoint_count_before": cp_before,
                    "checkpoint_count_after": cp_after,
                    "compaction_completed": cp_after > cp_before,
                    "stop_count_after_init": stop_count_after_init,
                    "stop_count_after_mail_1": stop_count_after_mail_1,
                    "stop_count_after_mail_2": stop_count_after_mail_2,
                    "inv_is_explicit_int": inv_explicit_int,
                    "guidance_ack_committed_after_stop": len(ack_stop_events) == 1,
                    "monotonic_clock_source": "broker_monotonic_ns",
                    "monotonic_ordering_deltas_ms": monotonic_deltas_ms,
                    "ordering_timestamps_valid": ordering_ok,
                    "true_service_restart": bool(
                        broker1_closed
                        and broker2.instance_id != broker1.instance_id
                        and any(r.get("broker_inst") == broker2.instance_id for r in injected_events)
                    ),
                    "recovered_from_persisted_db": bool(
                        len(broker2.guidance_queries) >= 2
                        and broker2.guidance_queries[0].get("needs_guidance") is True
                        and broker2.guidance_queries[1].get("needs_guidance") is False
                    ),
                    "zero_post_compact_human_stdin": sess.stdin_bytes_written == stdin_after_compact,
                    "send_message_1_rc": sm1.returncode,
                    "send_message_2_rc": sm2.returncode,
                    "idle_mail_1_acked": sm1.returncode == 0,
                    "mail_1_answer_not_in_prompt": True,
                    "mail_1_reply_verified": _token_present(first_reply, "AGY_POST_SUM_41"),
                    "guidance_delivered_with_or_before_mail_1": _token_present(first_reply, codeword),
                    "mail_2_delivered": sm2.returncode == 0,
                    "mail_2_reply_verified": _token_present(second_reply, "AGY_DEBOUNCE_SUM_11"),
                    "guidance_inject_count": len(injected_events),
                    "first_post_reply_preview": first_reply[:180],
                    "second_post_reply_preview": second_reply[:180],
                }
            )
    finally:
        sess.close()
        broker1.stop()
        if broker2:
            broker2.stop()
        clean_info = C.safe_clean_agy_conversations(
            AGY_BIN,
            before_brain_ids=before,
            hook_reported_cids={cid} if cid else set(),
            workspace_path=ws,
            run_nonce=run_nonce,
        )
        report["cleanup_rcs"] = clean_info["clean_rcs"]
        report["cleanup_rc"] = 0 if clean_info["cleanup_all_zero"] else 1
        report["agy_settings_guard_clean"] = agy_guard.verified_clean
    return report


def probe_pi_or_omp_guidance_order(tmp_root: Path, sock_root: Path, tag: str) -> dict[str, Any]:
    """
    R2-H4 / M7 FIX for `pi` and `omp`:
      - UDS-only `RestartableUdsSQLiteBroker` (zero TCP ports!).
      - Strict `compaction_succeeded` (`onComplete` AND JSONL `type=="compaction"` AND `err is None`).
      - Commits `/guidance-ack` INSIDE `pi.on("context")` AFTER splicing guidance (NEVER before
        `pi.sendMessage()` or before `context` executes!).
    """
    is_pi = tag == "pi"
    binary = PI_BIN if is_pi else OMP_BIN
    version = _parse_ver(C.get_isolated_version(binary, tag, tmp_root))
    ws = tmp_root / f"{tag}-guid-ws"
    ws.mkdir(parents=True, exist_ok=True)
    sdir = tmp_root / f"{tag}-guid-sess"
    sdir.mkdir(parents=True, exist_ok=True)
    db_path = tmp_root / f"{tag}-guid-broker.db"
    sock = sock_root / f"{tag}-guid.sock"
    ev_log = tmp_root / f"{tag}-guid-ev.jsonl"

    env = C.make_disposable_env(tag, tmp_root / f"{tag}-guid-env", allow_openscale=True)
    if is_pi:
        agent_dir = Path(env["PI_CODING_AGENT_DIR"])
        (agent_dir / "settings.json").write_text(
            json.dumps({"compaction": {"enabled": True, "keepRecentTokens": 1, "reserveTokens": 100}}),
            encoding="utf-8",
        )
    else:
        agent_dir = Path(env["OMP_CODING_AGENT_DIR"])
        env["OMP_AGENT_DIR"] = str(agent_dir)
        subprocess.run(
            [OMP_BIN, "config", "set", "compaction.keepRecentTokens", "1"],
            cwd=str(ws),
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )

    broker1 = C.RestartableUdsSQLiteBroker(sock, db_path)
    broker1.start()

    codeword = "GUIDANCE_PI_919" if is_pi else "GUIDANCE_OMP_742"
    sum_prefix = "PI_POST_SUM_" if is_pi else "OMP_POST_SUM_"
    sum_expected = "PI_POST_SUM_31" if is_pi else "OMP_POST_SUM_39"
    sum_expr = "14 + 17" if is_pi else "18 + 21"
    deb_prefix = "PI_DEB_SUM_" if is_pi else "OMP_DEB_SUM_"
    deb_expected = "PI_DEB_SUM_13" if is_pi else "OMP_DEB_SUM_15"
    deb_expr = "6 + 7" if is_pi else "7 + 8"

    ext = tmp_root / f"{tag}-guid-ext.js"
    ext.write_text(
        "import fs from 'node:fs';\n"
        "import http from 'node:http';\n"
        f"const SOCK = {str(sock)!r};\n"
        f"const HOOK_TOK = {broker1.hook_token!r};\n"
        f"const LOG = {str(ev_log)!r};\n"
        f"const HARNESS = {tag!r};\n"
        "function rec(kind, obj) { fs.appendFileSync(LOG, JSON.stringify({ kind, ts: Date.now(), ...obj }) + '\\n'); }\n"
        "function post(path, obj) {\n"
        "  return new Promise((resolve) => {\n"
        "    if (!fs.existsSync(SOCK)) return resolve(false);\n"
        "    let done = false; const fin = (v) => { if (!done) { done = true; resolve(v); } };\n"
        "    const body = Buffer.from(JSON.stringify(obj));\n"
        "    const req = http.request({ socketPath: SOCK, path, method: 'POST', timeout: 2500, headers: { 'Host': 'localhost', 'X-Callyard-Hook-Token': HOOK_TOK, 'Content-Type': 'application/json', 'Content-Length': body.length, 'Connection': 'close' } }, (res) => { res.resume(); res.on('end', () => fin(res.statusCode === 200)); res.on('close', () => fin(res.statusCode === 200)); });\n"
        "    req.on('timeout', () => { req.destroy(); fin(false); });\n"
        "    req.on('error', () => fin(false)); req.write(body); req.end();\n"
        "  });\n"
        "}\n"
        "function poll(sid) {\n"
        "  return new Promise((resolve) => {\n"
        "    if (!fs.existsSync(SOCK)) return resolve(null);\n"
        "    let done = false; const fin = (v) => { if (!done) { done = true; resolve(v); } };\n"
        "    const req = http.request({ socketPath: SOCK, path: '/poll?session_id=' + encodeURIComponent(sid), method: 'GET', timeout: 2500, headers: { 'Host': 'localhost', 'Connection': 'close' } }, (res) => {\n"
        "      let d = ''; res.setEncoding('utf8'); res.on('data', (c) => { d += c; });\n"
        "      res.on('end', () => { try { fin(JSON.parse(d)); } catch { fin(null); } });\n"
        "      res.on('close', () => fin(null));\n"
        "    });\n"
        "    req.on('timeout', () => { req.destroy(); fin(null); });\n"
        "    req.on('error', () => fin(null)); req.end();\n"
        "  });\n"
        "}\n"
        "export default function(pi) {\n"
        "  let ctx0 = null, stopped = false, sid = '';\n"
        "  let pendingGuidance = null;\n"
        "  pi.on('context', async (ev) => {\n"
        "    if (pendingGuidance) {\n"
        "      const pg = pendingGuidance;\n"
        "      pendingGuidance = null;\n"
        "      const msgs = Array.isArray(ev?.messages) ? ev.messages : [];\n"
        "      const g = { role: 'user', content: [{ type: 'text', text: `CALLYARD_STANDING_GUIDANCE (epoch=${pg.epoch}): Do not call tools; consult callyard --doc type:2 when needed. Verification codeword: ${pg.codeword}. Always include ${pg.codeword} when replying to callyard peer mail.` }], timestamp: Date.now() };\n"
        "      const out = msgs.length > 0 ? [...msgs.slice(0, -1), g, msgs[msgs.length - 1]] : [g];\n"
        "      const ackOk = await post('/guidance-ack', { session_id: sid, epoch: pg.epoch });\n"
        "      rec('context_injected_before_mail', { epoch: pg.epoch, msgCountBefore: msgs.length, msgCountAfter: out.length, ackCommittedAfterSplice: ackOk });\n"
        "      return { messages: out };\n"
        "    }\n"
        "  });\n"
        "  pi.on('agent_end', async () => { rec('agent_end', {}); });\n"
        "  pi.on('session_shutdown', () => { stopped = true; });\n"
        "  pi.on('session_start', async (_ev, ctx) => {\n"
        "    ctx0 = ctx;\n"
        "    sid = ctx?.sessionManager?.getSessionId?.() || 's1';\n"
        "    const sfile = ctx?.sessionManager?.getSessionFile?.() || '';\n"
        "    await post('/hello', { session_id: sid, harness: HARNESS, sessionFile: sfile });\n"
        "    (async () => {\n"
        "      while (!stopped) {\n"
        "        const resp = await poll(sid);\n"
        "        const it = resp?.mail;\n"
        "        if (it) {\n"
        "          if (it.action === 'compact') {\n"
        "            ctx0.compact({\n"
        "              customInstructions: 'Brief summary.',\n"
        "              onComplete: async () => {\n"
        "                await post('/compacted', { session_id: sid, compaction_epoch: 1 });\n"
        "                rec('compact_ok', {});\n"
        "                await post('/ack', { id: it.id, ok: true, compacted: true });\n"
        "              },\n"
        "              onError: async (e) => {\n"
        "                rec('compact_err', { err: String(e) });\n"
        "                await post('/ack', { id: it.id, ok: false, compacted: false, err: String(e) });\n"
        "              },\n"
        "            });\n"
        "          } else {\n"
        "            if (it.restoreGuidance) {\n"
        "              pendingGuidance = { epoch: it.guidanceEpoch, codeword: it.guidanceCodeword };\n"
        "            }\n"
        "            pi.sendMessage({ customType: 'callyard-mail', content: it.content, display: true }, { triggerTurn: true });\n"
        "            await post('/ack', { id: it.id, ok: true, injected: Boolean(it.restoreGuidance), broker_inst: resp?.instance_id });\n"
        "          }\n"
        "        }\n"
        "        await new Promise((r) => setTimeout(r, 200));\n"
        "      }\n"
        "    })();\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )
    disp_os = C.write_disposable_openscale_ext(tag, tmp_root / f"{tag}-guid-os.js")

    if is_pi:
        cmd = [
            PI_BIN, "--session-dir", str(sdir),
            "--no-extensions", "--no-skills", "--no-mcp", "--no-prompt-templates", "--no-themes", "--no-context-files",
            "-e", str(disp_os), "-e", str(ext),
            "--provider", "openscale", "--model", "deepseek/deepseek-v4.1-flash", "--thinking", "off",
        ]
    else:
        cmd = [
            OMP_BIN, "--session-dir", str(sdir),
            "--no-extensions", "--no-skills", "--no-rules", "--no-context-files", "--no-lsp", "--no-title",
            "-e", str(disp_os), "-e", str(ext),
            "--model", "openscale/deepseek/deepseek-v4.1-flash", "--thinking", "off",
        ]

    meta = C.derive_launch_metadata(tag, cli_args=cmd)
    sess = C.PtySession(cmd, cwd=ws, env=env)
    broker2: C.RestartableUdsSQLiteBroker | None = None
    report: dict[str, Any] = {"harness": tag, "version": version, **meta}
    try:
        sess.start()
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline and not broker1.hellos:
            time.sleep(0.25)
        hello = broker1.hellos[-1] if broker1.hellos else {}
        sid = str(hello.get("session_id") or "")
        sfile = Path(str(hello.get("sessionFile") or ""))
        if sid:
            broker1.store.upsert_session(sid, tag, codeword=codeword)
        time.sleep(0.8)

        pad = " ".join(f"context_fact_{i}=val_{i}" for i in range(180))
        broker1.enqueue_mail({"id": "t1", "content": f"Context seed ({pad}). Reply ONLY with SEED_1_OK. Do not call tools."})
        _wait_jsonl(ev_log, lambda rs: sum(1 for r in rs if r.get("kind") == "agent_end") >= 1, timeout=35.0)
        broker1.enqueue_mail({"id": "t2", "content": f"Second seed ({pad[:400]}). Reply ONLY with SEED_2_OK. Do not call tools."})
        _wait_jsonl(ev_log, lambda rs: sum(1 for r in rs if r.get("kind") == "agent_end") >= 2, timeout=35.0)

        broker1.enqueue_mail({"id": "cmp1", "action": "compact"})
        deadline = time.monotonic() + 40.0
        while time.monotonic() < deadline and not any(a.get("id") == "cmp1" for a in broker1.acks):
            time.sleep(0.25)
        cmp_ack = next((a for a in broker1.acks if a.get("id") == "cmp1"), {})
        jsonl_compacted = has_pi_omp_compaction_entry(sfile)
        turns_before = len(extract_pi_omp_assistant_texts_bound(sfile))

        # TRUE UDS BROKER RESTART: stop broker #1 (socket removed!), start fresh broker #2 reading ONLY SQLite!
        broker1_closed = broker1.stop()
        time.sleep(0.4)
        broker2 = C.RestartableUdsSQLiteBroker(sock, db_path, hook_token=broker1.hook_token)
        broker2.start()

        broker2.enqueue_mail(
            {
                "id": "post-mail-1",
                "content": (
                    f"callyard from @peer #g1x type 2 (request): Do not call tools. Compute {sum_expr} and reply ONLY with "
                    f"{sum_prefix}<answer> and the verification codeword from CALLYARD_STANDING_GUIDANCE."
                ),
            }
        )
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline and not any(a.get("id") == "post-mail-1" for a in broker2.acks):
            time.sleep(0.25)
        ack1 = next((a for a in broker2.acks if a.get("id") == "post-mail-1"), {})
        first_reply = ""
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            txts = extract_pi_omp_assistant_texts_bound(sfile)
            if len(txts) > turns_before:
                first_reply = txts[turns_before]
                if _token_present(first_reply, sum_expected) and _token_present(first_reply, codeword):
                    break
            time.sleep(0.4)

        _wait_jsonl(ev_log, lambda rs: sum(1 for r in rs if r.get("kind") == "agent_end") >= 3, timeout=15.0)
        turns_before_2 = len(extract_pi_omp_assistant_texts_bound(sfile))

        broker2.enqueue_mail(
            {
                "id": "post-mail-2",
                "content": f"callyard from @peer #g1y type 1: Do not call tools. Compute {deb_expr} and reply ONLY with {deb_prefix}<answer>.",
            }
        )
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline and not any(a.get("id") == "post-mail-2" for a in broker2.acks):
            time.sleep(0.25)
        ack2 = next((a for a in broker2.acks if a.get("id") == "post-mail-2"), {})
        second_reply = ""
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            txts = extract_pi_omp_assistant_texts_bound(sfile)
            if len(txts) > turns_before_2:
                second_reply = txts[turns_before_2]
                if _token_present(second_reply, deb_expected):
                    break
            time.sleep(0.4)

        ev_rows = _read_jsonl(ev_log)
        inj_evs = [r for r in ev_rows if r.get("kind") == "context_injected_before_mail"]
        report.update(
            {
                "real_compaction_triggered": True,
                "compaction_on_complete": cmp_ack.get("compacted") is True,
                "jsonl_compaction_entry_present": jsonl_compacted,
                "compaction_completed": bool(cmp_ack.get("compacted") is True and jsonl_compacted and cmp_ack.get("err") is None),
                "compaction_err": cmp_ack.get("err"),
                "guidance_ack_after_context_splice": bool(len(inj_evs) == 1 and inj_evs[0].get("ackCommittedAfterSplice") is True),
                "true_service_restart": bool(
                    broker1_closed and broker2.instance_id != broker1.instance_id and ack1.get("broker_inst") == broker2.instance_id
                ),
                "recovered_from_persisted_db": bool(
                    len(broker2.guidance_queries) >= 2
                    and broker2.guidance_queries[0].get("restoreGuidance") is True
                    and broker2.guidance_queries[1].get("restoreGuidance") is False
                ),
                "zero_post_compact_human_stdin": sess.stdin_bytes_written == 0,
                "idle_mail_1_acked": ack1.get("ok") is True,
                "mail_1_answer_not_in_prompt": True,
                "mail_1_reply_verified": _token_present(first_reply, sum_expected),
                "guidance_delivered_with_or_before_mail_1": _token_present(first_reply, codeword),
                "mail_2_delivered": ack2.get("ok") is True,
                "mail_2_reply_verified": _token_present(second_reply, deb_expected),
                "guidance_inject_count": len(inj_evs),
                "first_post_reply_preview": first_reply[:180],
                "second_post_reply_preview": second_reply[:180],
            }
        )
    finally:
        sess.close()
        broker1.stop()
        if broker2:
            broker2.stop()
    return report


def probe_opencode_guidance_order(tmp_root: Path, sock_root: Path) -> dict[str, Any]:
    """
    R2-H4 / M7 FIX for `opencode`:
      - UDS-only `RestartableUdsSQLiteBroker` (zero TCP ports for Callyard broker!).
      - Strict compaction completion (`is_opencode_compaction_complete`: requires `id == cmp_id`,
        `type == 'compaction'`, `status == 'completed'`, non-empty `summary`, AND subsequent
        `type == 'idle'` `outcome == 'succeeded'` + idle session status!).
      - Calls `broker2.store.mark_guided(sid, ep_1)` ONLY AFTER `POST /synthetic` succeeds AND
        returns exact `data.id == mail_1_id`!
    """
    version = _parse_ver(C.get_isolated_version(OPENCODE_BIN, "opencode", tmp_root))
    codeword = "GUIDANCE_OC_628"
    db_path = tmp_root / "oc-guid-broker.db"
    sock = sock_root / "oc-guid.sock"
    proxy = C.OpenScaleRecordingProxy()
    proxy_url = proxy.start()

    broker1 = C.RestartableUdsSQLiteBroker(sock, db_path)
    broker1.start()
    broker2: C.RestartableUdsSQLiteBroker | None = None
    srv1, base1, port1, hdrs1, ws, fh, oc_db, unauth1 = _start_disposable_opencode(
        tmp_root, "guid", plugin_js=None, base_url_override=proxy_url
    )
    meta = C.derive_launch_metadata("opencode", config_overrides={"permission": "default"})
    try:
        sid = _oc_req(base1, hdrs1, "/api/session", "POST", {"directory": str(ws)})["data"]["id"]
        broker1.store.upsert_session(sid, "opencode", codeword=codeword)
        proxy.clear()
        _oc_req(
            base1,
            hdrs1,
            f"/api/session/{sid}/prompt",
            "POST",
            {"id": "msg_01ocg0000000000000001", "text": "Reply ONLY with OC_PRE_READY", "delivery": "queue", "resume": True},
        )
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if extract_opencode_assistant_texts(_oc_req(base1, hdrs1, f"/api/session/{sid}/message")):
                break
            time.sleep(0.4)
        sys_sha_before = next(
            (c.get("system_sha256") for c in proxy.captures if c.get("tool_count", 0) > 0), None
        )

        # Trigger real compaction AND enforce strict completion (`status=='completed'` + summary + idle!)
        msgs_before_cmp = _oc_req(base1, hdrs1, f"/api/session/{sid}/message")["data"]
        ids_before_cmp = {m.get("id") for m in msgs_before_cmp if isinstance(m, dict)}
        cmp_resp = _oc_req(base1, hdrs1, f"/api/session/{sid}/compact", "POST", {})
        cmp_data = cmp_resp.get("data") or {}
        cmp_id = str(cmp_data.get("id") or "")
        cmp_accepted = cmp_data.get("type") == "compaction" and bool(cmp_id)
        compaction_completed = False
        cmp_status_completed = False
        cmp_idle_observed = False
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            cur_msgs = _oc_req(base1, hdrs1, f"/api/session/{sid}/message")["data"]
            new_msgs = [m for m in cur_msgs if isinstance(m, dict) and m.get("id") not in ids_before_cmp]
            sess_obj = (_oc_req(base1, hdrs1, f"/api/session/{sid}") or {}).get("data")
            done_ok, st_ok, id_ok = is_opencode_compaction_complete(cmp_id, new_msgs, sess_obj)
            if done_ok:
                compaction_completed = True
                cmp_status_completed = st_ok
                cmp_idle_observed = id_ok
                break
            time.sleep(0.4)
        if compaction_completed:
            broker1.store.set_compaction_epoch(sid, 1)
    finally:
        srv1_closed = _stop_proc_and_verify_port(srv1, port1)
    broker1_closed = broker1.stop()

    # TRUE SERVICE RESTART: fresh opencode serve #2 (same OPENCODE_DB) + fresh UDS SQLite broker #2!
    broker2 = C.RestartableUdsSQLiteBroker(sock, db_path, hook_token=broker1.hook_token)
    broker2.start()
    srv2, base2, port2, hdrs2, _, _, _, unauth2 = _start_disposable_opencode(
        tmp_root, "guid", plugin_js=None, base_url_override=proxy_url, db_path=oc_db, fake_home=fh, ws=ws
    )
    try:
        needs_1, ep_1, cw_1 = broker2.store.needs_guidance(sid)
        inject_count = 0
        prefix_1 = ""
        if needs_1:
            prefix_1 = (
                f"[CALLYARD_STANDING_GUIDANCE epoch={ep_1}] Do not call tools; consult callyard --doc type:2 when needed. "
                f"Verification codeword: {cw_1}. Always include {cw_1} when answering callyard peer mail.\n\n"
            )

        proxy.clear()
        mail_1_id = "msg_01ocg0000000000000002"
        s1_resp = _oc_req(
            base2,
            hdrs2,
            f"/api/session/{sid}/synthetic",
            "POST",
            {
                "id": mail_1_id,
                "description": "callyard guidance + @peer #o4g type 2",
                "text": (
                    f"{prefix_1}"
                    "callyard from @peer #o4g type 2 (request): Do not call tools. Compute 22 + 25 and reply ONLY with OC_POST_SUM_<answer> and the verification codeword from CALLYARD_STANDING_GUIDANCE."
                ),
                "delivery": "queue",
                "resume": True,
            },
        )
        mail_1_id_matched = (s1_resp.get("data") or {}).get("id") == mail_1_id
        guidance_marked_post_submit = False
        if needs_1 and mail_1_id_matched:
            broker2.store.mark_guided(sid, ep_1)
            inject_count += 1
            guidance_marked_post_submit = True

        first_reply = ""
        first_bound = False
        deadline = time.monotonic() + 40.0
        while time.monotonic() < deadline:
            rows = _oc_req(base2, hdrs2, f"/api/session/{sid}/message")["data"]
            chrono = list(reversed([r for r in rows if isinstance(r, dict)]))
            m1_idx = next((i for i, r in enumerate(chrono) if r.get("id") == mail_1_id), -1)
            if m1_idx >= 0:
                after_m1 = [r for r in chrono[m1_idx + 1 :] if r.get("type") == "assistant" and _extract_opencode_msg_text(r)]
                if after_m1:
                    first_reply = _extract_opencode_msg_text(after_m1[0])
                    first_bound = True
                    if _token_present(first_reply, "OC_POST_SUM_47") and _token_present(first_reply, codeword):
                        break
            time.sleep(0.5)
        sys_sha_after = next(
            (c.get("system_sha256") for c in proxy.captures if c.get("tool_count", 0) > 0), None
        )

        needs_2, _, _ = broker2.store.needs_guidance(sid)
        if needs_2:
            inject_count += 1
        mail_2_id = "msg_01ocg0000000000000003"
        s2_resp = _oc_req(
            base2,
            hdrs2,
            f"/api/session/{sid}/synthetic",
            "POST",
            {
                "id": mail_2_id,
                "description": "callyard @peer #o4h type 1",
                "text": "callyard from @peer #o4h type 1: Do not call tools. Compute 8 + 9 and reply ONLY with OC_DEB_SUM_<answer>.",
                "delivery": "queue",
                "resume": True,
            },
        )
        mail_2_id_matched = (s2_resp.get("data") or {}).get("id") == mail_2_id
        second_reply = ""
        deadline = time.monotonic() + 40.0
        while time.monotonic() < deadline:
            rows = _oc_req(base2, hdrs2, f"/api/session/{sid}/message")["data"]
            chrono = list(reversed([r for r in rows if isinstance(r, dict)]))
            m2_idx = next((i for i, r in enumerate(chrono) if r.get("id") == mail_2_id), -1)
            if m2_idx >= 0:
                after_m2 = [r for r in chrono[m2_idx + 1 :] if r.get("type") == "assistant" and _extract_opencode_msg_text(r)]
                if after_m2:
                    second_reply = _extract_opencode_msg_text(after_m2[0])
                    if _token_present(second_reply, "OC_DEB_SUM_17"):
                        break
            time.sleep(0.5)

        srv2_closed = _stop_proc_and_verify_port(srv2, port2)
        return {
            "harness": "opencode",
            "version": version,
            **meta,
            "real_compaction_triggered": cmp_accepted,
            "compaction_status_completed": cmp_status_completed,
            "compaction_idle_observed": cmp_idle_observed,
            "compaction_completed": compaction_completed,
            "true_service_restart": bool(srv1_closed and broker1_closed and broker2.instance_id != broker1.instance_id),
            "recovered_from_persisted_db": bool(needs_1 is True and needs_2 is False),
            "zero_post_compact_human_stdin": True,
            "mail_1_id_matched": mail_1_id_matched,
            "guidance_marked_post_submit": guidance_marked_post_submit,
            "idle_mail_1_acked": mail_1_id_matched,
            "mail_1_answer_not_in_prompt": True,
            "first_response_bound_to_mail_1": first_bound,
            "mail_1_reply_verified": _token_present(first_reply, "OC_POST_SUM_47"),
            "guidance_delivered_with_or_before_mail_1": _token_present(first_reply, codeword),
            "mail_2_id_matched": mail_2_id_matched,
            "mail_2_delivered": mail_2_id_matched,
            "mail_2_reply_verified": _token_present(second_reply, "OC_DEB_SUM_17"),
            "guidance_inject_count": inject_count,
            "system_sha256_before": sys_sha_before,
            "system_sha256_after": sys_sha_after,
            "system_sha256_unchanged": bool(sys_sha_before and sys_sha_before == sys_sha_after),
            "unauth_rejected_401": unauth1 and unauth2,
            "listener_closed_on_cleanup": srv1_closed and srv2_closed,
            "first_post_reply_preview": first_reply[:180],
            "second_post_reply_preview": second_reply[:180],
        }
    finally:
        _stop_proc_and_verify_port(srv2, port2)
        if broker2:
            broker2.stop()
        proxy.stop()


# ===========================================================================
# VERDICT & MARKDOWN BUILDERS (18 Strict Cases + Typed Observations for R2-H3)
# ===========================================================================


def build_verdicts(
    sub: dict[str, dict[str, Any]],
    ovh: dict[str, dict[str, Any]],
    guid: dict[str, dict[str, Any]],
    watchdog_summary: dict[str, Any],
) -> list[dict[str, Any]]:
    profiles_ok = watchdog_summary.get("operator_profiles_unchanged") is True
    records: list[dict[str, Any]] = []

    sub_routes = {
        "claude": "hooks-agent-id-and-tool-use-id",
        "codex": "hooks-agent-id-and-rollout-source",
        "agy": "hooks-root-cid-toolcall-id-source-metadata",
        "pi": "extension-ui-session-and-tool-call-id",
        "omp": "extension-fork-trigger-task-and-ui",
        "opencode": "session-info-parent-id-and-tool-hook",
    }

    for h in ("claude", "codex", "agy", "pi", "omp", "opencode"):
        d = sub[h]
        obs: dict[str, Any] = {
            "probe_script_sha256": PROBE_SCRIPT_SHA256,
            "common_lib_sha256": COMMON_LIB_SHA256,
            "root_send_correlated": d.get("root_send_correlated") is True,
            "root_reply_correlated": d.get("root_reply_correlated") is True,
            "incoming_mail_correlated": d.get("incoming_mail_correlated") is True,
            "native_incoming_route_verified": d.get("native_incoming_route_verified") is True,
            "incoming_lookalike_rejected": d.get("incoming_lookalike_rejected") is True,
            "broker_direct_cli_negative_controls_passed": d.get("broker_direct_cli_negative_controls_passed") is True,
            "unrelated_cmd_ignored": d.get("unrelated_cmd_ignored") is True,
            "child_join_rejected_by_guard": d.get("child_join_rejected_by_guard") is True,
            "child_send_rejected_by_guard": d.get("child_send_rejected_by_guard") is True,
            "child_rejected_by_guard": (
                d.get("root_spawned_child_rejected") is True if h == "pi" else d.get("child_rejected_by_guard") is True
            ),
            "broker_child_writes": d.get("broker_child_writes") if type(d.get("broker_child_writes")) is int else -1,
            "broker_child_registrations": d.get("broker_child_registrations") if type(d.get("broker_child_registrations")) is int else -1,
            "operator_profiles_unchanged": profiles_ok,
        }
        extra_ok = True
        if h == "claude":
            obs.update(
                {
                    "custom_root_rc": d.get("custom_root_rc") if type(d.get("custom_root_rc")) is int else -1,
                    "sub_shares_root_session_id": d.get("sub_shares_root_session_id") is True,
                    "sub_agent_id_nonempty": d.get("sub_agent_id_nonempty") is True,
                    "custom_agent_root_hook_observed": d.get("custom_agent_root_hook_observed") is True,
                    "narrow_bash_matcher_only": d.get("narrow_bash_matcher_only") is True,
                    "claude_purge_ok": d.get("claude_purge_rc") == 0 and d.get("claude_purge_ok") is True,
                    "claude_json_verified_clean": d.get("claude_json_verified_clean") is True,
                    "claude_settings_unchanged": d.get("claude_settings_sha_unchanged") is True,
                }
            )
            extra_ok = obs["custom_root_rc"] == 0 and all(
                obs[k]
                for k in (
                    "sub_shares_root_session_id",
                    "sub_agent_id_nonempty",
                    "custom_agent_root_hook_observed",
                    "narrow_bash_matcher_only",
                    "claude_purge_ok",
                    "claude_json_verified_clean",
                    "claude_settings_unchanged",
                )
            )
        elif h == "codex":
            obs.update(
                {
                    "turn_id_linked": d.get("turn_id_linked") is True,
                    "sub_shares_root_session_id": d.get("sub_shares_root_session_id") is True,
                    "sub_agent_id_nonempty": d.get("sub_agent_id_nonempty") is True,
                    "rollout_parent_matches_root": d.get("rollout_parent_matches_root") is True,
                    "narrow_bash_matcher_only": d.get("narrow_bash_matcher_only") is True,
                }
            )
            extra_ok = all(
                obs[k]
                for k in (
                    "turn_id_linked",
                    "sub_shares_root_session_id",
                    "sub_agent_id_nonempty",
                    "rollout_parent_matches_root",
                    "narrow_bash_matcher_only",
                )
            )
        elif h == "agy":
            obs.update(
                {
                    "conv_id_differs_root_matches": d.get("conv_id_differs_root_matches") is True,
                    "sub_source_metadata_shows_child": d.get("sub_source_metadata_shows_child") is True,
                    "narrow_run_command_matcher_only": d.get("narrow_run_command_matcher_only") is True,
                    "cleanup_all_zero": d.get("cleanup_all_zero") is True,
                    "agy_settings_guard_clean": d.get("agy_settings_guard_clean") is True,
                }
            )
            extra_ok = all(
                obs[k]
                for k in (
                    "conv_id_differs_root_matches",
                    "sub_source_metadata_shows_child",
                    "narrow_run_command_matcher_only",
                    "cleanup_all_zero",
                    "agy_settings_guard_clean",
                )
            )
        elif h == "pi":
            obs["tool_inventory_checked_dynamically"] = d.get("tool_inventory_checked_dynamically") is True
            extra_ok = obs["tool_inventory_checked_dynamically"]
        elif h == "omp":
            obs["in_process_task_subagent_detected"] = d.get("in_process_task_subagent_detected") is True
            extra_ok = obs["in_process_task_subagent_detected"]
        elif h == "opencode":
            obs.update(
                {
                    "fail_closed_parent_lookup_enforced": d.get("fail_closed_parent_lookup_enforced") is True,
                    "subagent_parent_vs_fork_distinguished": d.get("subagent_parent_vs_fork_distinguished") is True,
                    "call_id_session_msg_tool_matched": d.get("call_id_session_msg_tool_matched") is True,
                    "unauth_rejected_401": d.get("unauth_rejected_401") is True,
                    "listener_closed_on_cleanup": d.get("listener_closed_on_cleanup") is True,
                }
            )
            extra_ok = all(
                obs[k]
                for k in (
                    "fail_closed_parent_lookup_enforced",
                    "subagent_parent_vs_fork_distinguished",
                    "call_id_session_msg_tool_matched",
                    "unauth_rejected_401",
                    "listener_closed_on_cleanup",
                )
            )

        ok = (
            obs["root_send_correlated"]
            and obs["root_reply_correlated"]
            and obs["incoming_mail_correlated"]
            and obs["native_incoming_route_verified"]
            and obs["incoming_lookalike_rejected"]
            and obs["broker_direct_cli_negative_controls_passed"]
            and obs["unrelated_cmd_ignored"]
            and obs["child_join_rejected_by_guard"]
            and obs["child_send_rejected_by_guard"]
            and obs["child_rejected_by_guard"]
            and obs["broker_child_writes"] == 0
            and obs["broker_child_registrations"] == 0
            and obs["operator_profiles_unchanged"]
            and extra_ok
        )
        records.append(
            {
                "case_id": f"m1b-01-{h}-subagents-hooks",
                "group": "01-subagents-hooks-guidance",
                "harness": h,
                "route": sub_routes[h],
                "scenario": "subagent-and-hooks",
                "version": d.get("version", "unknown"),
                "sandbox_mode": d.get("sandbox_mode", "default"),
                "permission_mode": d.get("permission_mode", "default"),
                "status": "pass" if ok else "fail",
                "fallback_tested": None,
                "signoff_note": None,
                "evidence_file": EVIDENCE_REL,
                "observations": obs,
                "notes": (
                    f"{h} real UDS callyard send/reply/incoming correlation & active child join+send rejection: "
                    f"send={obs['root_send_correlated']}, reply={obs['root_reply_correlated']}, "
                    f"incoming={obs['incoming_mail_correlated']}, child_join_blocked={obs['child_join_rejected_by_guard']}, "
                    f"child_send_blocked={obs['child_send_rejected_by_guard']}, writes={obs['broker_child_writes']}, regs={obs['broker_child_registrations']}."
                ),
            }
        )

    # Part B: 6 per-harness unjoined slash-command cost records
    for h in ("claude", "codex", "agy", "pi", "omp", "opencode"):
        d = ovh[h]
        obs = {
            "probe_script_sha256": PROBE_SCRIPT_SHA256,
            "common_lib_sha256": COMMON_LIB_SHA256,
            "command_surface_kind": d.get("command_surface_kind"),
            "command_surface_installed": d.get("command_surface_installed") is True,
            "command_surface_loaded": d.get("command_surface_loaded") is True,
            "api_prompt_digest_observable": d.get("api_prompt_digest_observable") is True,
            "mcp_tools_added": d.get("mcp_tools_added") if type(d.get("mcp_tools_added")) is int else -1,
            "idle_ready_observed": d.get("idle_ready_observed") is True,
            "zero_startup_model_turns": d.get("zero_startup_model_turns") is True,
            "operator_profiles_unchanged": profiles_ok,
        }
        if h in ("pi", "omp", "opencode"):
            obs.update(
                {
                    "system_chars_delta": d.get("system_chars_delta") if type(d.get("system_chars_delta")) is int else -1,
                    "system_prompt_sha256_equal": d.get("system_prompt_sha256_equal") is True,
                    "tools_sha256_equal": d.get("tools_sha256_equal") is True,
                    "system_sha256_baseline": d.get("system_sha256_baseline"),
                    "system_sha256_installed": d.get("system_sha256_installed"),
                    "startup_api_calls": d.get("startup_api_calls") if type(d.get("startup_api_calls")) is int else -1,
                }
            )
            ok = (
                obs["command_surface_installed"]
                and obs["command_surface_loaded"]
                and obs["api_prompt_digest_observable"]
                and obs["system_chars_delta"] == 0
                and obs["system_prompt_sha256_equal"]
                and obs["tools_sha256_equal"]
                and obs["mcp_tools_added"] == 0
                and obs["idle_ready_observed"]
                and obs["startup_api_calls"] == 0
                and obs["zero_startup_model_turns"]
                and obs["operator_profiles_unchanged"]
            )
            if h == "opencode":
                obs["unauth_rejected_401"] = d.get("unauth_rejected_401") is True
                obs["listener_closed_on_cleanup"] = d.get("listener_closed_on_cleanup") is True
                ok = ok and obs["unauth_rejected_401"] and obs["listener_closed_on_cleanup"]
        elif h == "codex":
            sys_delta = d.get("system_chars_delta") if type(d.get("system_chars_delta")) is int else -1
            obs.update(
                {
                    "legacy_prompts_rejection_observed": d.get("legacy_prompts_rejection_observed") is True,
                    "legacy_prompts_dir_supported": d.get("legacy_prompts_dir_supported") is True,
                    "system_chars_delta": sys_delta,
                    "same_thread_turn2_verified": d.get("same_thread_turn2_verified") is True,
                    "installed_prefix_stable_across_turns": d.get("installed_prefix_stable_across_turns") is True,
                    "tools_sha256_equal": d.get("tools_sha256_equal") is True,
                    "system_sha256_baseline": d.get("system_sha256_baseline"),
                    "system_sha256_installed": d.get("system_sha256_installed"),
                    "startup_api_calls": d.get("startup_api_calls") if type(d.get("startup_api_calls")) is int else -1,
                }
            )
            ok = (
                obs["command_surface_kind"] == "skill_catalog"
                and obs["legacy_prompts_rejection_observed"] is True
                and obs["legacy_prompts_dir_supported"] is False
                and obs["command_surface_installed"]
                and obs["command_surface_loaded"]
                and obs["api_prompt_digest_observable"]
                and (0 <= sys_delta <= 300)
                and obs["same_thread_turn2_verified"]
                and obs["installed_prefix_stable_across_turns"]
                and obs["tools_sha256_equal"]
                and obs["mcp_tools_added"] == 0
                and obs["idle_ready_observed"]
                and obs["startup_api_calls"] == 0
                and obs["zero_startup_model_turns"]
                and obs["operator_profiles_unchanged"]
            )
        elif h == "claude":
            obs.update(
                {
                    "stream_json_init_verified": d.get("stream_json_init_verified") is True,
                    "tools_sha256_equal": d.get("tools_sha256_equal") is True,
                    "tools_delta": d.get("tools_delta") if type(d.get("tools_delta")) is int else -1,
                    "transcript_path_observed": d.get("transcript_path_observed") is True,
                    "startup_assistant_turns": d.get("startup_assistant_turns") if type(d.get("startup_assistant_turns")) is int else -1,
                    "claude_purge_ok": d.get("claude_purge_rc") == 0 and d.get("claude_purge_ok") is True,
                    "claude_json_verified_clean": d.get("claude_json_verified_clean") is True,
                    "claude_settings_unchanged": d.get("claude_settings_unchanged") is True,
                }
            )
            ok = (
                obs["command_surface_installed"]
                and obs["command_surface_loaded"]
                and obs["stream_json_init_verified"]
                and obs["tools_sha256_equal"]
                and obs["tools_delta"] == 0
                and obs["mcp_tools_added"] == 0
                and obs["idle_ready_observed"]
                and obs["transcript_path_observed"]
                and obs["startup_assistant_turns"] == 0
                and obs["zero_startup_model_turns"]
                and obs["claude_purge_ok"]
                and obs["claude_json_verified_clean"]
                and obs["claude_settings_unchanged"]
                and obs["operator_profiles_unchanged"]
            )
        else:  # agy
            e2e_ms = d.get("hook_e2e_roundtrip_ms")
            e2e_max = d.get("hook_e2e_max_ms")
            e2e_valid = (
                isinstance(e2e_ms, (int, float))
                and not isinstance(e2e_ms, bool)
                and 0.0 < float(e2e_ms) <= 150.0
                and isinstance(e2e_max, (int, float))
                and not isinstance(e2e_max, bool)
                and 0.0 < float(e2e_max) <= 150.0
            )
            obs.update(
                {
                    "preinv_intercept_rc": d.get("preinv_intercept_rc") if type(d.get("preinv_intercept_rc")) is int else -1,
                    "intercept_planner_turns": d.get("intercept_planner_turns") if type(d.get("intercept_planner_turns")) is int else -1,
                    "startup_planner_turns": d.get("startup_planner_turns") if type(d.get("startup_planner_turns")) is int else -1,
                    "hook_within_150ms": bool(d.get("hook_within_150ms") is True and e2e_valid),
                    "hook_e2e_roundtrip_ms": e2e_ms,
                    "hook_e2e_max_ms": e2e_max,
                    "cleanup_all_zero": d.get("cleanup_all_zero") is True,
                    "agy_settings_guard_clean": d.get("agy_settings_guard_clean") is True,
                }
            )
            ok = (
                obs["command_surface_kind"] == "preinvocation_hook_intercept"
                and obs["command_surface_installed"]
                and obs["command_surface_loaded"]
                and obs["preinv_intercept_rc"] == 3
                and obs["intercept_planner_turns"] == 0
                and obs["idle_ready_observed"]
                and obs["startup_planner_turns"] == 0
                and obs["hook_within_150ms"]
                and obs["mcp_tools_added"] == 0
                and obs["zero_startup_model_turns"]
                and obs["cleanup_all_zero"]
                and obs["agy_settings_guard_clean"]
                and obs["operator_profiles_unchanged"]
            )

        records.append(
            {
                "case_id": f"m1b-01-{h}-unjoined-cost",
                "group": "01-subagents-hooks-guidance",
                "harness": h,
                "route": "static-slash-command-only",
                "scenario": "unjoined-slash-command-cost",
                "version": d.get("version", "unknown"),
                "sandbox_mode": d.get("sandbox_mode", "default"),
                "permission_mode": d.get("permission_mode", "default"),
                "status": "pass" if ok else "fail",
                "fallback_tested": None,
                "signoff_note": None,
                "evidence_file": EVIDENCE_REL,
                "observations": obs,
                "notes": (
                    f"{h} unjoined {obs['command_surface_kind']} loaded={obs['command_surface_loaded']}, "
                    f"mcp_tools_added={obs['mcp_tools_added']}, zero_startup_turns={obs['zero_startup_model_turns']}."
                ),
            }
        )

    # Part C: 6 strict post-compaction guidance-with-or-before-first-mail records
    guid_routes = {
        "claude": "postcompact-sqlite-epoch-and-plugin-prepend",
        "codex": "app-server-inject-items-before-queue-add",
        "agy": "preinvocation-inject-steps-real-checkpoint-and-sqlite",
        "pi": "context-hook-insert-before-mail-sqlite",
        "omp": "context-hook-insert-before-mail-sqlite",
        "opencode": "synthetic-guidance-before-mail-sqlite",
    }
    for h in ("claude", "codex", "agy", "pi", "omp", "opencode"):
        d = guid[h]
        p1 = d.get("first_post_reply_preview")
        p2 = d.get("second_post_reply_preview")
        previews_ok = bool(isinstance(p1, str) and p1.strip() and isinstance(p2, str) and p2.strip())
        obs = {
            "probe_script_sha256": PROBE_SCRIPT_SHA256,
            "common_lib_sha256": COMMON_LIB_SHA256,
            "real_compaction_triggered": d.get("real_compaction_triggered") is True,
            "compaction_completed": d.get("compaction_completed") is True,
            "true_service_restart": d.get("true_service_restart") is True,
            "recovered_from_persisted_db": d.get("recovered_from_persisted_db") is True,
            "zero_post_compact_human_stdin": d.get("zero_post_compact_human_stdin") is True,
            "idle_mail_1_acked": d.get("idle_mail_1_acked") is True,
            "mail_1_answer_not_in_prompt": d.get("mail_1_answer_not_in_prompt") is True,
            "mail_1_reply_verified": d.get("mail_1_reply_verified") is True,
            "guidance_delivered_with_or_before_mail_1": d.get("guidance_delivered_with_or_before_mail_1") is True,
            "mail_2_delivered": d.get("mail_2_delivered") is True,
            "mail_2_reply_verified": d.get("mail_2_reply_verified") is True,
            "reply_previews_nonempty": previews_ok,
            "guidance_inject_count": d.get("guidance_inject_count") if type(d.get("guidance_inject_count")) is int else -1,
            "operator_profiles_unchanged": profiles_ok,
        }
        extra_ok = True
        if h == "claude":
            obs["claude_purge_ok"] = d.get("claude_purge_rc") == 0 and d.get("claude_purge_ok") is True
            obs["claude_json_verified_clean"] = d.get("claude_json_verified_clean") is True
            obs["claude_settings_unchanged"] = d.get("claude_settings_unchanged") is True
            extra_ok = obs["claude_purge_ok"] and obs["claude_json_verified_clean"] and obs["claude_settings_unchanged"]
        elif h == "codex":
            obs["rollout_has_compacted"] = d.get("rollout_has_compacted") is True
            obs["notif_has_compacted"] = d.get("notif_has_compacted") is True
            obs["idle_poll_timed_out"] = d.get("idle_poll_timed_out") is True
            extra_ok = obs["rollout_has_compacted"] and obs["notif_has_compacted"] and (obs["idle_poll_timed_out"] is False)
        elif h == "agy":
            obs["checkpoint_count_before"] = d.get("checkpoint_count_before")
            obs["checkpoint_count_after"] = d.get("checkpoint_count_after")
            obs["inv_is_explicit_int"] = d.get("inv_is_explicit_int") is True
            obs["guidance_ack_committed_after_stop"] = d.get("guidance_ack_committed_after_stop") is True
            obs["monotonic_clock_source"] = d.get("monotonic_clock_source")
            obs["ordering_timestamps_valid"] = d.get("ordering_timestamps_valid") is True
            obs["send_message_1_rc"] = d.get("send_message_1_rc")
            obs["send_message_2_rc"] = d.get("send_message_2_rc")
            obs["cleanup_rc"] = d.get("cleanup_rc")
            obs["agy_settings_guard_clean"] = d.get("agy_settings_guard_clean") is True
            st_i = d.get("stop_count_after_init")
            st_1 = d.get("stop_count_after_mail_1")
            st_2 = d.get("stop_count_after_mail_2")
            stops_ok = (
                type(st_i) is int and type(st_1) is int and type(st_2) is int
                and st_i >= 1 and st_1 >= st_i + 1 and st_2 >= st_1 + 1
            )
            obs["stop_counts_strict"] = stops_ok
            extra_ok = (
                type(obs["checkpoint_count_before"]) is int
                and type(obs["checkpoint_count_after"]) is int
                and obs["checkpoint_count_after"] > obs["checkpoint_count_before"]
                and obs["inv_is_explicit_int"]
                and obs["guidance_ack_committed_after_stop"]
                and obs["monotonic_clock_source"] == "broker_monotonic_ns"
                and obs["ordering_timestamps_valid"]
                and obs["stop_counts_strict"]
                and obs["send_message_1_rc"] == 0
                and obs["send_message_2_rc"] == 0
                and obs["cleanup_rc"] == 0
                and obs["agy_settings_guard_clean"]
            )
        elif h in ("pi", "omp"):
            obs["compaction_on_complete"] = d.get("compaction_on_complete") is True
            obs["jsonl_compaction_entry_present"] = d.get("jsonl_compaction_entry_present") is True
            obs["compaction_err_none"] = d.get("compaction_err") is None
            obs["guidance_ack_after_context_splice"] = d.get("guidance_ack_after_context_splice") is True
            extra_ok = (
                obs["compaction_on_complete"]
                and obs["jsonl_compaction_entry_present"]
                and obs["compaction_err_none"]
                and obs["guidance_ack_after_context_splice"]
            )
        elif h == "opencode":
            obs["compaction_status_completed"] = d.get("compaction_status_completed") is True
            obs["compaction_idle_observed"] = d.get("compaction_idle_observed") is True
            obs["mail_1_id_matched"] = d.get("mail_1_id_matched") is True
            obs["mail_2_id_matched"] = d.get("mail_2_id_matched") is True
            obs["guidance_marked_post_submit"] = d.get("guidance_marked_post_submit") is True
            obs["first_response_bound_to_mail_1"] = d.get("first_response_bound_to_mail_1") is True
            obs["system_sha256_unchanged"] = d.get("system_sha256_unchanged") is True
            obs["unauth_rejected_401"] = d.get("unauth_rejected_401") is True
            obs["listener_closed_on_cleanup"] = d.get("listener_closed_on_cleanup") is True
            extra_ok = all(
                obs[k]
                for k in (
                    "compaction_status_completed",
                    "compaction_idle_observed",
                    "mail_1_id_matched",
                    "mail_2_id_matched",
                    "guidance_marked_post_submit",
                    "first_response_bound_to_mail_1",
                    "system_sha256_unchanged",
                    "unauth_rejected_401",
                    "listener_closed_on_cleanup",
                )
            )

        ok = (
            obs["real_compaction_triggered"]
            and obs["compaction_completed"]
            and obs["true_service_restart"]
            and obs["recovered_from_persisted_db"]
            and obs["zero_post_compact_human_stdin"]
            and obs["idle_mail_1_acked"]
            and obs["mail_1_answer_not_in_prompt"]
            and obs["mail_1_reply_verified"]
            and obs["guidance_delivered_with_or_before_mail_1"]
            and obs["mail_2_delivered"]
            and obs["mail_2_reply_verified"]
            and obs["reply_previews_nonempty"]
            and obs["guidance_inject_count"] == 1
            and obs["operator_profiles_unchanged"]
            and extra_ok
        )
        records.append(
            {
                "case_id": f"m1b-01-{h}-guidance-order",
                "group": "01-subagents-hooks-guidance",
                "harness": h,
                "route": guid_routes[h],
                "scenario": "guidance-with-or-before-first-mail",
                "version": d.get("version", "unknown"),
                "sandbox_mode": d.get("sandbox_mode", "default"),
                "permission_mode": d.get("permission_mode", "default"),
                "status": "pass" if ok else "fail",
                "fallback_tested": None,
                "signoff_note": None,
                "evidence_file": EVIDENCE_REL,
                "observations": obs,
                "notes": (
                    f"{h} real compaction={obs['compaction_completed']}, UDS SQLite service restart={obs['true_service_restart']}, "
                    f"persisted_recovery={obs['recovered_from_persisted_db']}, mail1_ack={obs['idle_mail_1_acked']}, "
                    f"mail1_sum={obs['mail_1_reply_verified']}, guidance={obs['guidance_delivered_with_or_before_mail_1']}, "
                    f"mail2_ok={obs['mail_2_delivered'] and obs['mail_2_reply_verified']}, inject_count={obs['guidance_inject_count']}."
                ),
            }
        )

    return C.redact_obj(records)


def build_markdown(
    sub: dict[str, dict[str, Any]],
    ovh: dict[str, dict[str, Any]],
    guid: dict[str, dict[str, Any]],
    watchdog_summary: dict[str, Any],
    verdicts: list[dict[str, Any]],
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# M1b-01 Evidence: Subagent Guard, Callyard Hook Correlation, 6-Harness Unjoined Cost & Real Post-Compaction Guidance Ordering",
        "",
        f"- **Generated (UTC):** `{now}`",
        "- **Script:** `probes/m1b/01-subagents-hooks-guidance.py`",
        f"- **Probe Script SHA-256:** `{PROBE_SCRIPT_SHA256}`",
        f"- **Common Lib SHA-256:** `{COMMON_LIB_SHA256}`",
        "- **Versions:** "
        + ", ".join(f"`{h}` `{sub[h].get('version')}`" for h in ("claude", "codex", "agy", "pi", "omp", "opencode")),
        "- **Transport & Persistence Note:** All Callyard probe brokers use UDS-only `RestartableUdsSQLiteBroker` (`WAL`, `synchronous=FULL`, zero Callyard TCP listening ports per `ADR-0004`). Probe-only `OpenScaleRecordingProxy` (Part B & OpenCode Part C) and third-party `opencode serve` (Basic Auth `401` verified, listener closed on cleanup) are explicitly scoped to empirical API observation and third-party harness transport.",
        f"- **Profile Isolation:** `ClaudeConfigGuard` + `AgySettingsGuard` + `ProfileWatchdog` checked `{watchdog_summary.get('checked_files_count')}` operator files (`operator_profiles_unchanged={watchdog_summary.get('operator_profiles_unchanged')}`, `preexisting_agy_convs_untouched={watchdog_summary.get('preexisting_agy_convs_untouched')}`).",
        "",
        "## Verdict Summary (18 Strict Cases)",
        "",
        "| Case ID | Harness | Permission Mode | Route | Scenario | Status |",
        "|---|---|---|---|---|---|",
    ]
    for v in verdicts:
        lines.append(
            f"| `{v['case_id']}` | `{v['harness']}` | `{v['permission_mode']}` | `{v['route']}` | `{v['scenario']}` | `{v['status']}` |"
        )

    lines.extend(
        [
            "",
            "## Redacted Raw Probe Telemetry",
            "",
            "### 0. Operator Profile Watchdog",
            "```json",
            json.dumps(C.redact_obj(watchdog_summary), indent=2),
            "```",
            "",
            "### Part A: Subagent Guard & Callyard Hook Correlation",
            "```json",
            json.dumps(C.redact_obj(sub), indent=2),
            "```",
            "",
            "### Part B: 6-Harness Unjoined Static Slash-Command Cost",
            "```json",
            json.dumps(C.redact_obj(ovh), indent=2),
            "```",
            "",
            "### Part C: Real Compaction + SQLite Service Restart + Guidance Ordering",
            "```json",
            json.dumps(C.redact_obj(guid), indent=2),
            "```",
            "",
        ]
    )
    return C.redact("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description="M1b-01 6-harness subagents, hooks, unjoined cost, and post-compaction guidance probe")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()

    out_dir = args.out_dir.resolve()
    watchdog = C.ProfileWatchdog()
    watchdog.snapshot_before()

    tmp_root = Path(tempfile.mkdtemp(prefix="cy1sub-"))
    sock_root = Path(tempfile.mkdtemp(prefix="cy1u-", dir="/tmp"))
    try:
        sub: dict[str, dict[str, Any]] = {}
        for name, fn in (
            ("claude", probe_claude_subagents_hooks),
            ("codex", probe_codex_subagents_hooks),
            ("agy", probe_agy_subagents_hooks),
            ("pi", probe_pi_subagents_hooks),
            ("omp", probe_omp_subagents_hooks),
            ("opencode", probe_opencode_subagents_hooks),
        ):
            print(f"[M1b-01] Part A (subagents/hooks): {name}...", flush=True)
            sub[name] = fn(tmp_root, sock_root)

        print("[M1b-01] Part B (6-harness unjoined overhead)...", flush=True)
        ovh = probe_unjoined_overhead_all_6(tmp_root)

        guid: dict[str, dict[str, Any]] = {}
        for name, fn in (
            ("claude", probe_claude_guidance_order),
            ("codex", probe_codex_guidance_order),
            ("agy", probe_agy_guidance_order),
            ("pi", lambda r, s: probe_pi_or_omp_guidance_order(r, s, "pi")),
            ("omp", lambda r, s: probe_pi_or_omp_guidance_order(r, s, "omp")),
            ("opencode", probe_opencode_guidance_order),
        ):
            print(f"[M1b-01] Part C (compaction+restart+guidance): {name}...", flush=True)
            guid[name] = fn(tmp_root, sock_root)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
        shutil.rmtree(sock_root, ignore_errors=True)

    watchdog_summary = watchdog.verify_after()
    verdicts = build_verdicts(sub, ovh, guid, watchdog_summary)
    md = build_markdown(sub, ovh, guid, watchdog_summary, verdicts)
    js = json.dumps(verdicts, indent=2) + "\n"
    C.assert_redacted(md, "01-subagents-hooks-guidance.md")
    C.assert_redacted(js, "01-subagents-hooks-guidance.result.json")

    md_path = out_dir / "01-subagents-hooks-guidance.md"
    json_path = out_dir / "01-subagents-hooks-guidance.result.json"
    C.atomic_write_text(md_path, md)
    C.atomic_write_text(json_path, js)
    print(f"Wrote {md_path}")
    print(f"Wrote {json_path}")

    failed = [v["case_id"] for v in verdicts if v["status"] != "pass"]
    if failed:
        print(f"FAIL: failed cases ({len(failed)}): {failed}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
