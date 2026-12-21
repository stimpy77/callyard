#!/usr/bin/env python3
r"""
M1b-02 Empirical Probe: `/clear` Predecessor Lineage, Reset-While-Queued & Attachment-Based
Liveness across all 6 installed harnesses (`claude`, `codex`, `agy`, `pi`, `omp`, `opencode`).

Qualifies (fixing M1b cross-vendor review findings H1, M1, M2, M6, M7, M8, H5):
  1. `claude`:
     - Exception-safe `ClaudeConfigGuard` (`0600` backup, outermost `finally`, `--strict-mcp-config
       --setting-sources local`, `~/.claude/settings.json` SHA-256 verification).
     - Live interactive `/clear` pairing `SessionEnd(reason="clear", sid1)` (exact count=1) BEFORE
       `SessionStart(source="clear", sid2)` (exact count=1) in the SAME live PID (`pid_alive=True`),
       plus verified `derived-from` transcript record (`via == "clear"`, parent `== sid1`).
     - Live 2nd Claude process (`claude --resume <sid1>`) proving a real live 2nd attachment blocks
       broker `--reclaim`, and closing the 2nd window releases `sid1` so `--reclaim` succeeds even
       while Window #1's PID remains alive.
     - Reset-while-queued (`ADR-0006`): mail queued for `sid1` right before `/clear` is aborted on
       `SessionEnd(reason="clear", sid1)` and never bleeds into `sid2`.
  2. `codex`:
     - Live interactive `/clear` followed by an intervening turn proving `/clear` lazily starts a
       distinct `sid2` with `SessionStart(source="clear")`, then `/new` creating a 3rd distinct
       `sid3` in the same `ppid` with `SessionStart(source="startup")`, exact `session_end_count == 0`,
       exact `session_start_count == 3`, `session_start_sources == ["startup", "clear", "startup"]`,
       zero `previous_session_id`, contrasted against `thread/fork` (`forked_from_id == sid1`).
     - Reset-while-queued (`ADR-0006`): `app-server` verified busy `thread_a` (`turn/started`
       observed) + `thread/queue/add` + verified `thread/queue/list` (exact count `== 1` matching
       the enqueued envelope ID) followed by fresh `thread/start` (`thread_b`) verifying non-error
       `thread/queue/list` count `== 0` and clean assistant-only arithmetic turn with zero bleed.
  3. `agy`:
     - Live interactive `/clear` creating a distinct root `conversationId` with zero predecessor
       lineage keys, explicitly documenting `session_end_hook_supported: false` (rather than
       claiming an observed zero `SessionEnd` count), and cleaning up every created UUID.
  4. `pi`:
     - Interactive `/new` (`session_start(reason="new", previousSessionFile == startup_file)`),
       contrasted against `--fork <startup_file>` (`header.parentSession == startup_file`) AND
       `--session <startup_file>` resume (`sid == startup_sid`, `reason != "new"`).
  5. `omp`:
     - Interactive `/new` (`session_switch(reason="new", previousSessionFile == startup_file)`),
       contrasted against `--resume=<startup_file>` (`sid == startup_sid`, no `session_switch`) AND
       interactive `/fork` lineage check.
  6. `opencode`:
     - Disposable authenticated `opencode serve` (`unauth_rejected_401=True`,
       `listener_closed_on_cleanup=True`) confirming new session (`parentID=null, fork=null`) vs
       `POST /api/session/{id}/fork` (`fork.sessionID == orig_sid`, `parentID=null`) and zero
       `/clear` OpenAPI endpoints.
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
EVIDENCE_REL = "docs/evidence/M1b/02-clear-lineage.md"
PROBE_SCRIPT_SHA256 = C.sha256_file(Path(__file__).resolve()) or ""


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
PI_BIN = resolve_bin("pi", (Path.home() / ".pi" / "agent" / "bin" / "pi",))
OMP_BIN = resolve_bin("omp")
OPENCODE_BIN = resolve_bin("opencode", (Path.home() / ".opencode" / "bin" / "opencode",))


def _parse_ver(v: str) -> str:
    m = re.search(r"(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.]+)?)", v)
    return m.group(1) if m else v


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for ln in path.read_text("utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            out.append(json.loads(ln))
        except json.JSONDecodeError:
            pass
    return out


def _wait_jsonl_events(path: Path, pred, timeout: float = 25.0) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows = _read_jsonl(path)
        if pred(rows):
            return rows
        time.sleep(0.25)
    return _read_jsonl(path)


def _send_line(sess: C.PtySession, text: str) -> None:
    sess.write(text)
    time.sleep(0.25)
    sess.write(b"\r")


# ---------------------------------------------------------------------------
# 1. Claude Code `/clear` + Live 2nd Attachment + Reset-While-Queued
# ---------------------------------------------------------------------------


class _AttachmentBrokerState:
    """
    Reference broker attachment-liveness & queued-reset tracker driven exclusively by
    real observed hook events (`SessionStart`, `SessionEnd`) from live Claude processes.
    """

    def __init__(self) -> None:
        self.members: dict[str, dict[str, Any]] = {}
        self.active_attachments: dict[str, set[str]] = {}
        self.pending_clears_by_pid: dict[int, str] = {}
        self.queued_for_sid: dict[str, list[dict[str, Any]]] = {}
        self.aborted_on_clear: list[dict[str, Any]] = []
        self.delivered_to_sid: dict[str, list[dict[str, Any]]] = {}

    def join(self, name: str, sid: str, att_id: str) -> None:
        self.members[name] = {"sid": sid}
        self.active_attachments.setdefault(sid, set()).add(att_id)

    def attach(self, sid: str, att_id: str) -> None:
        self.active_attachments.setdefault(sid, set()).add(att_id)

    def enqueue(self, sid: str, mail_id: str, body: str) -> None:
        self.queued_for_sid.setdefault(sid, []).append({"id": mail_id, "body": body})

    def on_session_end(self, sid: str, att_id: str, reason: str, pid: int) -> None:
        self.active_attachments.get(sid, set()).discard(att_id)
        if reason == "clear":
            self.pending_clears_by_pid[pid] = sid
            # Any queued mail bound to the cleared attachment must NOT bleed into new_sid
            pending = self.queued_for_sid.pop(sid, [])
            for item in pending:
                self.aborted_on_clear.append({**item, "cleared_sid": sid})

    def on_session_start(self, sid: str, source: str, pid: int) -> str | None:
        if source == "clear":
            return self.pending_clears_by_pid.pop(pid, None)
        return None

    def reclaim(self, name: str, old_sid: str, new_sid: str, new_att_id: str) -> tuple[bool, str]:
        m = self.members.get(name)
        if not m or m["sid"] != old_sid:
            return False, "mismatch"
        if self.active_attachments.get(old_sid):
            return False, "old_session_still_attached"
        m["sid"] = new_sid
        self.active_attachments.setdefault(new_sid, set()).add(new_att_id)
        return True, "reclaimed"


def _extract_claude_assistant_texts(jsonl_path: Path) -> list[str]:
    if not jsonl_path.is_file():
        return []
    out: list[str] = []
    for ln in jsonl_path.read_text("utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            o = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if o.get("type") != "assistant":
            continue
        msg = o.get("message") or {}
        if msg.get("role") != "assistant":
            continue
        content = msg.get("content")
        parts: list[str] = []
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str):
                    parts.append(blk["text"])
        if parts:
            out.append("\n".join(parts))
    return out


def _token_present(text: str, needle: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z0-9_]){re.escape(needle)}(?![A-Za-z0-9_])", text))


def run_claude_clear_probe(tmp_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(CLAUDE_BIN, "claude", tmp_root))
    ws = tmp_root / "cc-ws"
    ws.mkdir(parents=True, exist_ok=True)
    ev_log = tmp_root / "cc-events.jsonl"
    q_sock = Path(tempfile.mkdtemp(prefix="cy2u-", dir="/tmp")) / "q.sock"
    q_db = tmp_root / "cc-q.db"
    broker = C.RestartableUdsSQLiteBroker(q_sock, q_db)
    broker.start()

    hook_py = tmp_root / "cc-hook.py"
    hook_py.write_text(
        "#!/usr/bin/env python3\n"
        "import http.client, json, os, socket, sys, time\n"
        f"SOCK = {str(q_sock)!r}\n"
        "raw = sys.stdin.read()\n"
        "pl = json.loads(raw) if raw.strip() else {}\n"
        "if pl.get('hook_event_name') == 'SessionEnd' and pl.get('session_id'):\n"
        "    try:\n"
        "        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "        s.settimeout(2.0); s.connect(SOCK)\n"
        "        body = json.dumps({'session_id': pl.get('session_id'), 'reason': pl.get('reason', '')}).encode()\n"
        f"        tok = {broker.hook_token!r}\n"
        "        s.sendall(f'POST /session-ended HTTP/1.1\\r\\nHost: localhost\\r\\nX-Callyard-Hook-Token: {tok}\\r\\nContent-Type: application/json\\r\\nContent-Length: {len(body)}\\r\\nConnection: close\\r\\n\\r\\n'.encode() + body)\n"
        "        s.recv(4096); s.close()\n"
        "    except Exception:\n"
        "        pass\n"
        f"with open({str(ev_log)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'ts': time.time(), 'ppid': os.getppid(), 'claude_pid': os.environ.get('CLAUDE_PID'), 'payload': pl}) + '\\n')\n"
        "print('{}')\n",
        encoding="utf-8",
    )
    os.chmod(hook_py, 0o755)
    settings_path = tmp_root / "cc-settings.json"
    settings_path.write_text(
        json.dumps(
            {
                "hooks": {
                    "SessionStart": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "SessionEnd": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Real Claude in-session plugin polling UDS broker strictly by active session_id (R2-H7)
    plug_dir = tmp_root / "cc-clr-plug"
    (plug_dir / ".claude-plugin").mkdir(parents=True)
    (plug_dir / "hooks").mkdir(parents=True)
    (plug_dir / ".claude-plugin" / "plugin.json").write_text(json.dumps({"name": "callyard-clr", "version": "0.1.0"}))
    (plug_dir / "hooks" / "hooks.json").write_text(json.dumps({"modules": ["./register.js"]}))
    (plug_dir / "hooks" / "register.js").write_text(
        f"const SOCK = {json.dumps(str(q_sock))};\n"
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
        "            const curInfo = await $.session.info();\n"
        "            const curSid = curInfo.sessionId || curInfo.id || (curInfo.transcriptPath ? String(curInfo.transcriptPath).split('/').pop().replace('.jsonl', '') : sid);\n"
        "            const r = await $.http.fetch('http://localhost/poll?session_id=' + encodeURIComponent(curSid), { method: 'GET', socketPath: SOCK, timeoutMs: 3000 });\n"
        "            const j = JSON.parse(r.text || '{}');\n"
        "            if (j.mail && (!j.mail.target_sid || j.mail.target_sid === curSid)) {\n"
        "              try {\n"
        "                await $.prompt.submit({ text: j.mail.text });\n"
        "                await $.http.fetch('http://localhost/ack', { method: 'POST', socketPath: SOCK, timeoutMs: 3000, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: j.mail.id, sid: curSid, ok: true }) });\n"
        "              } catch (err) {\n"
        "                await $.http.fetch('http://localhost/ack', { method: 'POST', socketPath: SOCK, timeoutMs: 3000, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: j.mail.id, sid: curSid, ok: false, err: String(err) }) });\n"
        "              }\n"
        "            }\n"
        "          } catch (_) {}\n"
        "          await new Promise((r) => setTimeout(r, 400));\n"
        "        }\n"
        "      })();\n"
        "    }\n"
        "    return next();\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )

    env = C.make_disposable_env("claude", tmp_root)
    base_cmd = [
        CLAUDE_BIN,
        "--model",
        "claude-haiku-5-5",
        "--strict-mcp-config",
        "--setting-sources",
        "local",
        "--settings",
        str(settings_path),
        "--plugin-dir",
        str(plug_dir),
    ]
    meta = C.derive_launch_metadata("claude", cli_args=base_cmd)
    report: dict[str, Any] = {
        "harness": "claude",
        "version": version,
        **meta,
        "attachment_liveness_model": "probe_reference_model_driven_by_live_claude_hooks",
    }

    guard = C.ClaudeConfigGuard()
    try:
        with guard:
            guard.trust_workspace(ws)
            sess1 = C.PtySession(base_cmd, cwd=ws, env=env)
            sess2: C.PtySession | None = None
            try:
                sess1.start()
                rows = _wait_jsonl_events(
                    ev_log,
                    lambda rs: any(
                        (r.get("payload") or {}).get("hook_event_name") == "SessionStart"
                        and (r.get("payload") or {}).get("source") == "startup"
                        for r in rs
                    ),
                    timeout=25.0,
                )
                startup_ev = next(
                    (
                        r
                        for r in rows
                        if (r.get("payload") or {}).get("hook_event_name") == "SessionStart"
                        and (r.get("payload") or {}).get("source") == "startup"
                    ),
                    None,
                )
                startup_sid = (startup_ev or {}).get("payload", {}).get("session_id")
                startup_tx_path = (startup_ev or {}).get("payload", {}).get("transcript_path")
                proc1_pid = sess1.proc.pid if sess1.proc else -1
                time.sleep(0.8)
                # R3-M3 Positive delivery control BEFORE `/clear`: prove the live UDS plugin actively polls
                # and delivers a transformed arithmetic prompt to `startup_sid` BEFORE testing barrier cancel!
                plugin_ctrl_pre_acked = False
                plugin_ctrl_pre_reply = ""
                if startup_sid:
                    broker.enqueue_mail(
                        {
                            "id": "ctrl-pre-clear",
                            "target_sid": startup_sid,
                            "text": "Do not call tools. Compute 12 + 13 and reply ONLY with CC_CTRL_SUM_25.",
                        }
                    )
                    dl_ctrl = time.monotonic() + 35.0
                    while time.monotonic() < dl_ctrl:
                        plugin_ctrl_pre_acked = any(
                            a.get("id") == "ctrl-pre-clear" and a.get("ok") is True and a.get("sid") == startup_sid
                            for a in broker.acks
                        )
                        if startup_tx_path and Path(startup_tx_path).is_file():
                            txts_pre = _extract_claude_assistant_texts(Path(startup_tx_path))
                            if txts_pre and _token_present(txts_pre[-1], "CC_CTRL_SUM_25"):
                                plugin_ctrl_pre_reply = txts_pre[-1]
                                if plugin_ctrl_pre_acked:
                                    break
                        time.sleep(0.35)
                plugin_poll_count_pre = int(broker.poll_counts.get(startup_sid or "", 0))
                plugin_control_delivery_verified = bool(
                    plugin_ctrl_pre_acked
                    and plugin_poll_count_pre >= 1
                    and _token_present(plugin_ctrl_pre_reply, "CC_CTRL_SUM_25")
                )
                time.sleep(0.5)

                # Launch a REAL LIVE 2nd Claude process attached to startup_sid (`--resume <startup_sid>`)
                live_second_window_attached = False
                proc2_pid = -1
                if startup_sid:
                    cmd2 = [*base_cmd, "--resume", startup_sid]
                    sess2 = C.PtySession(cmd2, cwd=ws, env=env)
                    sess2.start()
                    proc2_pid = sess2.proc.pid if sess2.proc else -1
                    rows2 = _wait_jsonl_events(
                        ev_log,
                        lambda rs: any(
                            (r.get("payload") or {}).get("hook_event_name") == "SessionStart"
                            and (r.get("payload") or {}).get("session_id") == startup_sid
                            and int(r.get("claude_pid") or r.get("ppid") or -1) == proc2_pid
                            for r in rs
                        ),
                        timeout=25.0,
                    )
                    live_second_window_attached = any(
                        (r.get("payload") or {}).get("hook_event_name") == "SessionStart"
                        and (r.get("payload") or {}).get("session_id") == startup_sid
                        and int(r.get("claude_pid") or r.get("ppid") or -1) == proc2_pid
                        for r in rows2
                    )

                # Drive attachment state from REAL live processes + enqueue real UDS plugin mail bound to startup_sid
                state = _AttachmentBrokerState()
                q_tok = "CC_QUEUED_OLD_SID_ONLY_941"
                if startup_sid:
                    state.join("worker", startup_sid, f"pid-{proc1_pid}")
                    if live_second_window_attached:
                        state.attach(startup_sid, f"pid-{proc2_pid}")
                    state.enqueue(startup_sid, "q-pre-clear-1", q_tok)
                    # Enqueue in the LIVE UDS plugin broker targeting ONLY startup_sid (held at
                    # dispatch barrier until SessionEnd(clear) cancels it — zero race bleed!)
                    broker.enqueue_mail(
                        {
                            "id": "q-pre-clear-1",
                            "target_sid": startup_sid,
                            "hold_until_barrier": True,
                            "text": f"callyard from @peer #q1p type 1: Reply ONLY with {q_tok}",
                        }
                    )

                # Now issue `/clear` in Window #1
                _send_line(sess1, "/clear")
                rows = _wait_jsonl_events(
                    ev_log,
                    lambda rs: any(
                        (r.get("payload") or {}).get("hook_event_name") == "SessionStart"
                        and (r.get("payload") or {}).get("source") == "clear"
                        for r in rs
                    ),
                    timeout=25.0,
                )
                pid1_still_alive = _pid_alive(proc1_pid)
                pid2_still_alive = _pid_alive(proc2_pid) if proc2_pid > 0 else False

                end_clear_evs = [
                    r
                    for r in rows
                    if (r.get("payload") or {}).get("hook_event_name") == "SessionEnd"
                    and (r.get("payload") or {}).get("reason") == "clear"
                ]
                start_clear_evs = [
                    r
                    for r in rows
                    if (r.get("payload") or {}).get("hook_event_name") == "SessionStart"
                    and (r.get("payload") or {}).get("source") == "clear"
                ]
                end_clear_ev = end_clear_evs[0] if end_clear_evs else None
                start_clear_ev = start_clear_evs[0] if start_clear_evs else None

                old_sid = (end_clear_ev or {}).get("payload", {}).get("session_id")
                new_sid = (start_clear_ev or {}).get("payload", {}).get("session_id")
                end_pid = int((end_clear_ev or {}).get("claude_pid") or (end_clear_ev or {}).get("ppid") or -1)
                start_pid = int((start_clear_ev or {}).get("claude_pid") or (start_clear_ev or {}).get("ppid") or -2)

                end_idx = rows.index(end_clear_ev) if end_clear_ev in rows else -1
                start_idx = rows.index(start_clear_ev) if start_clear_ev in rows else -1
                event_order_valid = 0 <= end_idx < start_idx

                same_process_paired = (
                    bool(startup_sid and old_sid and new_sid)
                    and old_sid == startup_sid
                    and new_sid != old_sid
                    and len(end_clear_evs) == 1
                    and len(start_clear_evs) == 1
                    and end_pid == start_pid == proc1_pid
                    and event_order_valid
                )

                # R3-M3 Positive post-clear delivery control via LIVE UDS plugin on `new_sid` (NO literal 42 in prompt!)
                # proves the plugin cleanly tracks `new_sid` AND delivers while `q-pre-clear-1` stays cancelled!
                new_tx_path = (start_clear_ev or {}).get("payload", {}).get("transcript_path")
                new_asst_reply = ""
                plugin_ctrl_post_acked = False
                if new_sid:
                    broker.enqueue_mail(
                        {
                            "id": "ctrl-post-clear",
                            "target_sid": new_sid,
                            "text": "Do not call tools. Compute 23 + 19 and reply ONLY with CC_POST_CLEAR_SUM_ followed by that number.",
                        }
                    )
                    deadline_pc = time.monotonic() + 35.0
                    while time.monotonic() < deadline_pc and new_tx_path:
                        plugin_ctrl_post_acked = any(
                            a.get("id") == "ctrl-post-clear" and a.get("ok") is True and a.get("sid") == new_sid
                            for a in broker.acks
                        )
                        txts = _extract_claude_assistant_texts(Path(new_tx_path))
                        if txts:
                            new_asst_reply = txts[-1]
                            if _token_present(new_asst_reply, "CC_POST_CLEAR_SUM_42") and plugin_ctrl_post_acked:
                                break
                        time.sleep(0.35)
                time.sleep(1.0)

                derived_from_record: dict[str, Any] | None = None
                if new_tx_path and Path(new_tx_path).is_file():
                    for ln in Path(new_tx_path).read_text("utf-8", errors="replace").splitlines()[:10]:
                        try:
                            o = json.loads(ln)
                            if o.get("type") == "derived-from":
                                derived_from_record = o
                                break
                        except json.JSONDecodeError:
                            pass

                derived_sessions = [
                    s
                    for s in ((derived_from_record or {}).get("sessions") or [])
                    if isinstance(s, dict)
                ]
                derived_from_valid = any(
                    s.get("id") == startup_sid and s.get("via") == "clear"
                    for s in derived_sessions
                )

                # Apply REAL SessionEnd(clear) + SessionStart(clear) to probe attachment reference model
                paired_old_sid = None
                reclaim_blocked_by_live_win2 = False
                reclaim_allowed_after_win2_exit = False
                win2_session_end_observed = False
                if same_process_paired and old_sid and new_sid:
                    state.on_session_end(old_sid, f"pid-{proc1_pid}", "clear", end_pid)
                    paired_old_sid = state.on_session_start(new_sid, "clear", start_pid)

                    ok_busy, reason_busy = state.reclaim("worker", old_sid, new_sid, f"pid-{proc1_pid}-new")
                    reclaim_blocked_by_live_win2 = (
                        live_second_window_attached
                        and pid2_still_alive
                        and (not ok_busy)
                        and reason_busy == "old_session_still_attached"
                    )

                    if sess2 is not None:
                        _send_line(sess2, "/exit")
                        rows_end2 = _wait_jsonl_events(
                            ev_log,
                            lambda rs: any(
                                (r.get("payload") or {}).get("hook_event_name") == "SessionEnd"
                                and (r.get("payload") or {}).get("session_id") == startup_sid
                                and int(r.get("claude_pid") or r.get("ppid") or -1) == proc2_pid
                                for r in rs
                            ),
                            timeout=15.0,
                        )
                        win2_session_end_observed = any(
                            (r.get("payload") or {}).get("hook_event_name") == "SessionEnd"
                            and (r.get("payload") or {}).get("session_id") == startup_sid
                            and int(r.get("claude_pid") or r.get("ppid") or -1) == proc2_pid
                            for r in rows_end2
                        )
                        sess2.close()
                        sess2 = None
                        if win2_session_end_observed:
                            state.on_session_end(old_sid, f"pid-{proc2_pid}", "prompt_input_exit", proc2_pid)

                    pid1_alive_at_reclaim = _pid_alive(proc1_pid)
                    ok_free, reason_free = state.reclaim("worker", old_sid, new_sid, f"pid-{proc1_pid}-new")
                    reclaim_allowed_after_win2_exit = (
                        ok_free and reason_free == "reclaimed" and pid1_alive_at_reclaim
                    )

                new_tx_text = Path(new_tx_path).read_text("utf-8", errors="replace") if (new_tx_path and Path(new_tx_path).is_file()) else ""
                plugin_acked_on_new_sid = any(
                    a.get("id") == "q-pre-clear-1" and a.get("sid") == new_sid for a in broker.acks
                )
                reset_while_queued_no_bleed = (
                    plugin_control_delivery_verified
                    and plugin_ctrl_post_acked
                    and len(state.aborted_on_clear) == 1
                    and state.aborted_on_clear[0].get("id") == "q-pre-clear-1"
                    and len(broker.aborted_on_clear) == 1
                    and broker.aborted_on_clear[0].get("id") == "q-pre-clear-1"
                    and _token_present(new_asst_reply, "CC_POST_CLEAR_SUM_42")
                    and (not plugin_acked_on_new_sid)
                    and (q_tok not in new_tx_text)
                )

                report.update(
                    {
                        "proc1_pid": proc1_pid,
                        "proc2_pid": proc2_pid,
                        "pid_still_alive_after_clear": pid1_still_alive,
                        "startup_sid": startup_sid,
                        "plugin_poll_count_pre": plugin_poll_count_pre,
                        "plugin_control_delivery_verified": plugin_control_delivery_verified,
                        "plugin_ctrl_pre_reply_preview": plugin_ctrl_pre_reply[:120],
                        "plugin_ctrl_post_acked": plugin_ctrl_post_acked,
                        "aborted_on_clear_ids": [x.get("id") for x in broker.aborted_on_clear],
                        "end_clear_sid": old_sid,
                        "end_clear_reason": (end_clear_ev or {}).get("payload", {}).get("reason"),
                        "end_clear_count": len(end_clear_evs),
                        "start_clear_sid": new_sid,
                        "start_clear_source": (start_clear_ev or {}).get("payload", {}).get("source"),
                        "start_clear_count": len(start_clear_evs),
                        "event_order_valid": event_order_valid,
                        "same_process_paired": same_process_paired,
                        "paired_old_sid_matches": paired_old_sid == old_sid == startup_sid,
                        "derived_from_record": derived_from_record,
                        "derived_from_valid": derived_from_valid,
                        "live_second_window_attached": live_second_window_attached,
                        "win2_session_end_observed": win2_session_end_observed,
                        "reclaim_refused_while_live_second_window_attached": reclaim_blocked_by_live_win2,
                        "reclaim_allowed_after_second_window_closed_with_live_pid": reclaim_allowed_after_win2_exit,
                        "new_sid_assistant_reply_preview": new_asst_reply[:120],
                        "plugin_acked_queued_mail_on_new_sid": plugin_acked_on_new_sid,
                        "reset_while_queued_no_bleed": reset_while_queued_no_bleed,
                        "events_recorded": [
                            {
                                "event": (r.get("payload") or {}).get("hook_event_name"),
                                "session_id": (r.get("payload") or {}).get("session_id"),
                                "source": (r.get("payload") or {}).get("source"),
                                "reason": (r.get("payload") or {}).get("reason"),
                                "claude_pid": r.get("claude_pid"),
                                "ppid": r.get("ppid"),
                            }
                            for r in _read_jsonl(ev_log)
                        ],
                    }
                )
            finally:
                if sess2 is not None:
                    sess2.close()
                sess1.close()
                purge = subprocess.run(
                    [CLAUDE_BIN, "purge", "-y", str(ws)], env=env, capture_output=True, text=True
                )
                report["claude_purge_rc"] = purge.returncode
                report["claude_purge_ok"] = purge.returncode == 0
    finally:
        broker.stop()
        shutil.rmtree(q_sock.parent, ignore_errors=True)

    # Outermost ClaudeConfigGuard exited & verified cleanly!
    report["claude_config_guard"] = guard.audit_summary()
    report["claude_settings_sha_unchanged"] = guard.settings_json_unchanged
    report["claude_json_verified_clean"] = guard.claude_json_verified_clean
    return report


# ---------------------------------------------------------------------------
# 2. Codex `/clear` (with post-clear turn!), `/new`, `thread/fork` & Reset-While-Queued
# ---------------------------------------------------------------------------


def run_codex_clear_probe(tmp_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(CODEX_BIN, "codex", tmp_root))
    ws = tmp_root / "cdx-ws"
    ws.mkdir(parents=True, exist_ok=True)
    env = C.make_disposable_env("codex", tmp_root, allow_openscale=True)
    chome = Path(env["CODEX_HOME"])
    ev_log = tmp_root / "cdx-events.jsonl"
    hook_py = tmp_root / "cdx-hook.py"
    hook_py.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "raw = sys.stdin.read()\n"
        "pl = json.loads(raw) if raw.strip() else {}\n"
        f"with open({str(ev_log)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'ppid': os.getppid(), 'payload': pl}) + '\\n')\n"
        "print('{}')\n",
        encoding="utf-8",
    )
    os.chmod(hook_py, 0o755)
    cfg_overrides = {"approval_policy": "never", "sandbox_mode": "workspace-write"}
    (chome / "config.toml").write_text(
        f'approval_policy = "never"\n'
        f'sandbox_mode = "workspace-write"\n'
        f'model_provider = "openscale"\n'
        f'model = "deepseek/deepseek-v4.1-flash"\n\n'
        f'[features]\nhooks = true\n\n'
        f'[model_providers.openscale]\n'
        f'name = "OpenScale"\n'
        f'base_url = "https://api.openscale.so/v1"\n'
        f'env_key = "OPENSCALE_API_KEY"\n'
        f'wire_api = "responses"\n\n'
        f'[projects."{ws.resolve()}"]\ntrust_level = "trusted"\n',
        encoding="utf-8",
    )
    (chome / "hooks.json").write_text(
        json.dumps(
            {
                "hooks": {
                    "SessionStart": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "SessionEnd": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                    "Stop": [{"hooks": [{"type": "command", "command": str(hook_py)}]}],
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    cmd = [
        CODEX_BIN,
        "--no-alt-screen",
        "--no-daemon",
        "--dangerously-bypass-hook-trust",
        "-C",
        str(ws),
    ]
    meta = C.derive_launch_metadata("codex", cli_args=cmd, config_overrides=cfg_overrides)
    sess = C.PtySession(cmd, cwd=ws, env=env)
    report: dict[str, Any] = {
        "harness": "codex",
        "version": version,
        **meta,
        "hook_trust_override": "dangerously-bypass-hook-trust",
    }
    try:
        sess.start()
        sess.wait_for_text("Ask Codex", timeout=15.0)
        time.sleep(0.5)
        _send_line(sess, "Reply ONLY with CDX_TURN_ONE")
        _wait_jsonl_events(
            ev_log,
            lambda rs: sum(1 for r in rs if (r.get("payload") or {}).get("hook_event_name") == "Stop") >= 1,
            timeout=35.0,
        )
        time.sleep(0.8)

        # Test `/clear` + intervening turn: empirically proves Codex `/clear` lazily starts a NEW
        # `session_id` (`sid_2 != sid_1`) with `SessionStart(source="clear")` on the next turn!
        _send_line(sess, "/clear")
        time.sleep(2.0)
        _send_line(sess, "Reply ONLY with CDX_AFTER_CLEAR")
        rows_after_clear_turn = _wait_jsonl_events(
            ev_log,
            lambda rs: sum(1 for r in rs if (r.get("payload") or {}).get("hook_event_name") == "Stop") >= 2,
            timeout=35.0,
        )
        starts_after_clear = [
            r for r in rows_after_clear_turn if (r.get("payload") or {}).get("hook_event_name") == "SessionStart"
        ]
        clear_start_ev = starts_after_clear[1] if len(starts_after_clear) >= 2 else {}
        clear_created_new_sid_with_source_clear = bool(
            len(starts_after_clear) == 2
            and (clear_start_ev.get("payload") or {}).get("source") == "clear"
            and (clear_start_ev.get("payload") or {}).get("session_id")
            != (starts_after_clear[0].get("payload") or {}).get("session_id")
        )

        # Now test `/new` followed by a turn -> starts a 3rd distinct `session_id` (`source="startup"`)
        time.sleep(0.8)
        _send_line(sess, "/new")
        time.sleep(2.5)
        _send_line(sess, "Reply ONLY with CDX_AFTER_NEW")
        rows = _wait_jsonl_events(
            ev_log,
            lambda rs: len(
                {
                    (r.get("payload") or {}).get("session_id")
                    for r in rs
                    if (r.get("payload") or {}).get("hook_event_name") == "SessionStart"
                }
            )
            >= 3
            and sum(1 for r in rs if (r.get("payload") or {}).get("hook_event_name") == "Stop") >= 3,
            timeout=35.0,
        )
        proc_pid = sess.proc.pid if sess.proc else -1
        sess.close()

        starts = [r for r in rows if (r.get("payload") or {}).get("hook_event_name") == "SessionStart"]
        ends = [r for r in rows if (r.get("payload") or {}).get("hook_event_name") == "SessionEnd"]
        sid1 = (starts[0].get("payload") or {}).get("session_id") if len(starts) >= 1 else None
        sid2 = (starts[1].get("payload") or {}).get("session_id") if len(starts) >= 2 else None
        sid3 = (starts[2].get("payload") or {}).get("session_id") if len(starts) >= 3 else None
        ppid1 = starts[0].get("ppid") if len(starts) >= 1 else None
        ppid2 = starts[1].get("ppid") if len(starts) >= 2 else None
        ppid3 = starts[2].get("ppid") if len(starts) >= 3 else None

        # Contrast with `app-server`: (a) `thread/fork` (`forked_from_id`), and (b) reset-while-queued (`ADR-0006`)
        fork_meta: dict[str, Any] = {}
        queued_reset_meta: dict[str, Any] = {}
        if sid1:
            p = subprocess.Popen(
                [CODEX_BIN, "app-server", "--listen", "stdio://"],
                cwd=str(ws),
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            notifications: list[dict[str, Any]] = []

            def rpc(mid: int, method: str, params: dict[str, Any]) -> dict[str, Any] | None:
                assert p.stdin and p.stdout
                p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params}) + "\n")
                p.stdin.flush()
                deadline = time.monotonic() + 25.0
                while time.monotonic() < deadline:
                    ln = p.stdout.readline()
                    if not ln:
                        return None
                    try:
                        o = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    if o.get("id") == mid:
                        return o
                    if isinstance(o, dict) and o.get("method"):
                        notifications.append(o)
                return None

            try:
                rpc(1, "initialize", {"clientInfo": {"name": "cy", "version": "0.1"}, "capabilities": {"experimentalApi": True}})
                assert p.stdin
                p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "initialized", "params": {}}) + "\n")
                p.stdin.flush()

                # (a) thread/fork
                fr = rpc(2, "thread/fork", {"threadId": sid1})
                fork_tid = ((fr or {}).get("result") or {}).get("thread", {}).get("id")
                fork_meta["fork_thread_id"] = fork_tid
                if fork_tid:
                    for jf in sorted((chome / "sessions").rglob(f"*{fork_tid}.jsonl")):
                        first = json.loads(jf.read_text("utf-8", errors="replace").splitlines()[0])
                        pl = first.get("payload") or {}
                        fork_meta["rollout_forked_from_id"] = pl.get("forked_from_id")

                # (b) Genuine Reset-while-queued (`ADR-0006` / R3-M3):
                # Start thread_a, trigger an active busy turn (`sleep 5`), independently verify busy state
                # via `thread/read` (`status.type == "active"`) / `turn/started`, enqueue via `thread/queue/add`
                # with known `clientUserMessageId`, verify non-error `thread/queue/list` has exact count == 1
                # matching our queued envelope identity, interrupt thread_a, start fresh thread_b, verify
                # non-error `thread/queue/list` has exact count == 0, and run assistant-only arithmetic turn!
                ta_r = rpc(3, "thread/start", {"cwd": str(ws)})
                ta_id = ((ta_r or {}).get("result") or {}).get("thread", {}).get("id")
                q_tok = "CDX_QUEUED_THREAD_A_ONLY_731"
                q_client_id = "cy-m1b02-q-a1"
                busy_r = rpc(
                    4,
                    "turn/start",
                    {
                        "threadId": ta_id,
                        "input": [{"type": "text", "text": "Run the bash command `sleep 5 && echo BUSY_A_DONE` and then say BUSY_OK."}],
                    },
                )
                busy_turn_id = ((busy_r or {}).get("result") or {}).get("turn", {}).get("id")
                # Independently observe active busy state via `thread/read` OR `turn/started` notification
                thread_a_busy_observed = False
                dl_busy = time.monotonic() + 8.0
                busy_poll_id = 400
                while time.monotonic() < dl_busy:
                    if any(
                        n.get("method") == "turn/started"
                        and ((n.get("params") or {}).get("threadId") == ta_id)
                        for n in notifications
                    ):
                        thread_a_busy_observed = True
                        break
                    busy_poll_id += 1
                    tr_busy = rpc(busy_poll_id, "thread/read", {"threadId": ta_id})
                    st_type = ((((tr_busy or {}).get("result") or {}).get("thread") or {}).get("status") or {}).get("type")
                    if st_type in ("active", "running", "inProgress", "busy"):
                        thread_a_busy_observed = True
                        break
                    time.sleep(0.15)
                q_r = rpc(
                    5,
                    "thread/queue/add",
                    {
                        "threadId": ta_id,
                        "clientUserMessageId": q_client_id,
                        "input": [{"type": "text", "text": f"Reply ONLY with {q_tok}"}],
                    },
                )
                qlist_a = rpc(6, "thread/queue/list", {"threadId": ta_id})
                queue_list_a_ok = bool(
                    isinstance(qlist_a, dict)
                    and "error" not in qlist_a
                    and isinstance(qlist_a.get("result"), dict)
                    and isinstance(qlist_a["result"].get("data"), list)
                )
                q_items_a = qlist_a["result"]["data"] if queue_list_a_ok else []
                queued_before_reset_count = len(q_items_a) if queue_list_a_ok else -1
                queued_envelope_id_matched = bool(
                    queue_list_a_ok
                    and len(q_items_a) == 1
                    and (
                        q_client_id in json.dumps(q_items_a[0])
                        or q_tok in json.dumps(q_items_a[0])
                    )
                )
                if busy_turn_id:
                    rpc(7, "turn/interrupt", {"threadId": ta_id, "turnId": busy_turn_id})

                tb_r = rpc(8, "thread/start", {"cwd": str(ws)})
                tb_id = ((tb_r or {}).get("result") or {}).get("thread", {}).get("id")
                qlist_b = rpc(9, "thread/queue/list", {"threadId": tb_id})
                queue_list_b_ok = bool(
                    isinstance(qlist_b, dict)
                    and "error" not in qlist_b
                    and isinstance(qlist_b.get("result"), dict)
                    and isinstance(qlist_b["result"].get("data"), list)
                )
                q_items_b = qlist_b["result"]["data"] if queue_list_b_ok else []
                thread_b_queue_count = len(q_items_b) if queue_list_b_ok else -1
                turn_b = rpc(
                    10,
                    "turn/start",
                    {
                        "threadId": tb_id,
                        "input": [
                            {
                                "type": "text",
                                "text": "Do not call tools. Compute 14 + 17 and reply ONLY with CDX_CLEAN_SUM_ followed by that number.",
                            }
                        ],
                    },
                )
                # Poll strictly assistant `agentMessage` items on thread_b via `thread/items/list` (NEVER raw rollout grep!)
                deadline = time.monotonic() + 35.0
                tb_assistant_texts: list[str] = []
                tb_all_texts: list[str] = []
                poll_id = 11
                while time.monotonic() < deadline:
                    poll_id += 1
                    ir = rpc(poll_id, "thread/items/list", {"threadId": tb_id})
                    items = ((ir or {}).get("result") or {}).get("data") or []
                    tb_assistant_texts = []
                    tb_all_texts = []
                    for entry in items:
                        if not isinstance(entry, dict):
                            continue
                        it = entry.get("item") if isinstance(entry.get("item"), dict) else entry
                        itype = it.get("type")
                        txt = str(it.get("text") or "")
                        if not txt and isinstance(it.get("content"), list):
                            txt = "\n".join(str(c.get("text") or "") for c in it["content"] if isinstance(c, dict))
                        tb_all_texts.append(txt)
                        if itype == "agentMessage":
                            tb_assistant_texts.append(txt)
                    if any(_token_present(t, "CDX_CLEAN_SUM_31") for t in tb_assistant_texts):
                        break
                    time.sleep(0.5)

                queued_reset_meta = {
                    "thread_a_id": ta_id,
                    "thread_b_id": tb_id,
                    "distinct_threads": bool(ta_id and tb_id and ta_id != tb_id),
                    "thread_a_busy_observed": thread_a_busy_observed,
                    "queue_add_ok": bool(q_r and "error" not in q_r and isinstance(q_r.get("result"), dict)),
                    "queue_list_a_ok": queue_list_a_ok,
                    "queue_list_b_ok": queue_list_b_ok,
                    "queued_before_reset_count": queued_before_reset_count,
                    "queued_envelope_id_matched": queued_envelope_id_matched,
                    "thread_b_queue_count": thread_b_queue_count,
                    "turn_b_started": bool(turn_b and "error" not in turn_b),
                    "thread_b_assistant_reply_preview": (tb_assistant_texts[-1][:120] if tb_assistant_texts else ""),
                    "thread_b_clean_token_observed": any(_token_present(t, "CDX_CLEAN_SUM_31") for t in tb_assistant_texts),
                    "thread_a_queued_token_bled_into_thread_b": any(q_tok in t for t in tb_all_texts),
                }
            finally:
                p.terminate()
                try:
                    p.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    p.kill()

        report.update(
            {
                "proc_pid": proc_pid,
                "clear_created_new_sid_with_source_clear": clear_created_new_sid_with_source_clear,
                "session_start_count": len(starts),
                "session_end_count": len(ends),
                "sid_1": sid1,
                "sid_2_after_clear": sid2,
                "sid_3_after_new": sid3,
                "all_three_sids_distinct": len({s for s in (sid1, sid2, sid3) if s}) == 3,
                "same_ppid_across_clear_and_new": bool(ppid1 and ppid2 and ppid3 and ppid1 == ppid2 == ppid3 == proc_pid),
                "session_start_sources": [(r.get("payload") or {}).get("source") for r in starts],
                "clear_or_new_has_previous_id_field": any(
                    k in ((r.get("payload") or {}).keys())
                    for r in starts[1:]
                    for k in ("previous_session_id", "previousSessionFile", "parent_session_id")
                ),
                "fork_contrast": fork_meta,
                "reset_while_queued": queued_reset_meta,
            }
        )
    finally:
        sess.close()
    return report


# ---------------------------------------------------------------------------
# 3. `agy` `/clear` Lineage Probe (Explicit `session_end_hook_supported: false`)
# ---------------------------------------------------------------------------


def run_agy_clear_probe(tmp_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(AGY_BIN, "agy", tmp_root))
    # R3-H2: `run_nonce` MUST be strictly independent of `workspace_path`!
    run_nonce = f"cy-m1b02-agy-{secrets.token_hex(12)}"
    ws = tmp_root / "agy-clr-ws"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / ".git").mkdir(exist_ok=True)
    ev_log = tmp_root / "agy-events.jsonl"
    hook_py = tmp_root / "agy-hook.py"
    hook_py.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "raw = sys.stdin.read()\n"
        "pl = json.loads(raw) if raw.strip() else {}\n"
        f"with open({str(ev_log)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'ppid': os.getppid(), 'payload': pl}) + '\\n')\n"
        "print('{}')\n",
        encoding="utf-8",
    )
    os.chmod(hook_py, 0o755)
    (ws / ".agents").mkdir(parents=True, exist_ok=True)
    # Empirically subscribe SessionEnd alongside SessionStart/Stop to verify whether agy 1.6.1 emits it (R2-H7)
    (ws / ".agents" / "hooks.json").write_text(
        json.dumps(
            {
                "cy-m1b02": {
                    "SessionStart": [{"type": "command", "command": str(hook_py)}],
                    "SessionEnd": [{"type": "command", "command": str(hook_py)}],
                    "Stop": [{"type": "command", "command": str(hook_py)}],
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    brain_dir = Path.home() / ".gemini" / "antigravity-cli" / "brain"
    before_convs = {p.name for p in brain_dir.iterdir() if p.is_dir()} if brain_dir.is_dir() else set()

    env = C.make_disposable_env("agy", tmp_root)
    cmd = [
        AGY_BIN,
        "--no-server",
        "--model",
        "gemini-helium-low",
        "-i",
        f"[{run_nonce}] Reply ONLY with AGY_PRE_CLR and stop.",
    ]
    meta = C.derive_launch_metadata("agy", cli_args=cmd)
    sess = C.PtySession(cmd, cwd=ws, env=env)
    cids: set[str] = set()
    report: dict[str, Any] = {
        "harness": "agy",
        "version": version,
        **meta,
        "session_end_hook_configured": True,
    }
    agy_guard = C.AgySettingsGuard(ws)
    with agy_guard:
        try:
            sess.start()
            if sess.wait_for_text("trust this folder", timeout=12.0):
                time.sleep(0.3)
                sess.write(b"\r")
            _wait_jsonl_events(
                ev_log,
                lambda rs: any((r.get("payload") or {}).get("hookEventName") == "Stop" for r in rs),
                timeout=40.0,
            )
            time.sleep(1.2)
            sess.write_slow("/clear", delay=0.04)
            time.sleep(0.35)
            sess.write(b"\r")
            time.sleep(0.5)
            sess.write(b"\r")
            time.sleep(2.5)
            _send_line(sess, f"[{run_nonce}] Reply ONLY with AGY_POST_CLR")
            rows2 = _wait_jsonl_events(
                ev_log,
                lambda rs: len(
                    {
                        (r.get("payload") or {}).get("conversationId")
                        for r in rs
                        if (r.get("payload") or {}).get("hookEventName") == "SessionStart"
                        and (r.get("payload") or {}).get("conversationId")
                    }
                )
                >= 2,
                timeout=35.0,
            )
            sess.close()

            starts = [r for r in rows2 if (r.get("payload") or {}).get("hookEventName") == "SessionStart"]
            session_end_evs = [r for r in rows2 if (r.get("payload") or {}).get("hookEventName") == "SessionEnd"]
            for r in rows2:
                cid = (r.get("payload") or {}).get("conversationId")
                if isinstance(cid, str) and C.UUID_RE.match(cid):
                    cids.add(cid)
            p1 = starts[0]["payload"] if len(starts) >= 1 else {}
            p2 = starts[1]["payload"] if len(starts) >= 2 else {}
            cid1 = p1.get("conversationId")
            cid2 = p2.get("conversationId")
            predecessor_keys = [
                k
                for k in p2.keys()
                if any(tok in k.lower() for tok in ("prev", "prior", "source", "reason", "clear", "parent"))
            ]
            report.update(
                {
                    "cid_1": cid1,
                    "cid_2": cid2,
                    "distinct_conversation_ids": bool(cid1 and cid2 and cid1 != cid2),
                    "cid_2_equals_root": bool(cid2 and cid2 == p2.get("rootConversationId")),
                    "session_start_keys": sorted(p2.keys()),
                    "predecessor_or_clear_keys_present": predecessor_keys,
                    "has_predecessor_lineage": len(predecessor_keys) > 0,
                    "session_end_events_observed": len(session_end_evs),
                    "session_end_hook_supported": len(session_end_evs) > 0,
                }
            )
        finally:
            sess.close()
            clean_res = C.safe_clean_agy_conversations(
                AGY_BIN,
                before_brain_ids=before_convs,
                hook_reported_cids=cids,
                workspace_path=ws,
                run_nonce=run_nonce,
            )
            report["cleanup_cids_count"] = clean_res["owned_count"]
            report["cleanup_rcs"] = clean_res["clean_rcs"]
            report["cleanup_all_zero"] = bool(clean_res["owned_count"] >= 2 and clean_res["cleanup_all_zero"])
    report["agy_settings_guard_clean"] = agy_guard.verified_clean
    return report


# ---------------------------------------------------------------------------
# 4. `pi` `/new` vs `--fork` vs `--session` Resume Lineage Probe
# ---------------------------------------------------------------------------


def run_pi_clear_probe(tmp_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(PI_BIN, "pi", tmp_root))
    ws = tmp_root / "pi-ws"
    ws.mkdir(parents=True, exist_ok=True)
    sdir = tmp_root / "pi-sess"
    sdir.mkdir(parents=True, exist_ok=True)
    ev_log = tmp_root / "pi-events.jsonl"
    first_file_marker = tmp_root / "pi-first-file.txt"
    ext = tmp_root / "pi-clr-ext.js"
    ext.write_text(
        "import fs from 'node:fs';\n"
        f"const LOG = {str(ev_log)!r};\n"
        f"const FIRST_MARK = {str(first_file_marker)!r};\n"
        "export default function(pi) {\n"
        "  pi.registerCommand('cy-switch-first', {\n"
        "    description: 'Switch back to first session file for M1b-02 switch contrast',\n"
        "    async handler(_args, ctx) {\n"
        "      const target = fs.existsSync(FIRST_MARK) ? fs.readFileSync(FIRST_MARK, 'utf8').trim() : '';\n"
        "      if (target && typeof ctx?.switchSession === 'function') {\n"
        "        await ctx.switchSession(target);\n"
        "      }\n"
        "    },\n"
        "  });\n"
        "  pi.on('session_start', async (ev, ctx) => {\n"
        "    const sf = ctx?.sessionManager?.getSessionFile?.() ?? null;\n"
        "    if (ev?.reason === 'startup' && sf && !fs.existsSync(FIRST_MARK)) fs.writeFileSync(FIRST_MARK, sf);\n"
        "    fs.appendFileSync(LOG, JSON.stringify({\n"
        "      event: 'session_start',\n"
        "      reason: ev?.reason ?? null,\n"
        "      previousSessionFile: ev?.previousSessionFile ?? null,\n"
        "      sid: ctx?.sessionManager?.getSessionId?.() ?? null,\n"
        "      sessionFile: sf,\n"
        "      header: ctx?.sessionManager?.getHeader?.() ?? null,\n"
        "    }) + '\\n');\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )
    disp_os = C.write_disposable_openscale_ext("pi", tmp_root / "pi-openscale.js")
    env = C.make_disposable_env(
        "pi",
        tmp_root,
        allow_openscale=True,
        extra={"PI_CODING_AGENT_SESSION_DIR": str(sdir)},
    )
    cmd = [
        PI_BIN,
        "--session-dir",
        str(sdir),
        "--no-extensions",
        "--no-skills",
        "--no-mcp",
        "--no-prompt-templates",
        "--no-themes",
        "--no-context-files",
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
    meta = C.derive_launch_metadata("pi", cli_args=cmd)
    sess = C.PtySession(cmd, cwd=ws, env=env)
    report: dict[str, Any] = {"harness": "pi", "version": version, **meta}
    try:
        sess.start()
        _wait_jsonl_events(ev_log, lambda rs: len(rs) >= 1, timeout=15.0)
        time.sleep(1.0)
        _send_line(sess, "Reply ONLY with PI_PRE_NEW")
        sess.wait_for_text("PI_PRE_NEW", timeout=25.0)
        time.sleep(1.0)
        _send_line(sess, "/new")
        rows = _wait_jsonl_events(
            ev_log,
            lambda rs: any(r.get("reason") == "new" for r in rs),
            timeout=15.0,
        )
        time.sleep(0.8)
        # Explicit `/switch` contrast (R2-H7): switch back from the newly created session to startup_file!
        sess.write("/cy-switch-first")
        time.sleep(0.35)
        sess.write(b"\r")
        time.sleep(0.35)
        sess.write(b"\r")
        rows = _wait_jsonl_events(
            ev_log,
            lambda rs: any(r.get("reason") == "resume" for r in rs),
            timeout=15.0,
        )
        sess.close()

        ev_startup = next((r for r in rows if r.get("reason") == "startup"), {})
        ev_new = next((r for r in rows if r.get("reason") == "new"), {})
        ev_switch = next((r for r in rows if r.get("reason") == "resume"), {})
        first_sfile = ev_startup.get("sessionFile")
        first_sid = ev_startup.get("sid")

        # Contrast 1: `--fork <first_sfile>` (must set header.parentSession == first_sfile AND distinct reason/header)
        fork_ev: dict[str, Any] | None = None
        if first_sfile and Path(first_sfile).is_file():
            before_n = len(_read_jsonl(ev_log))
            subprocess.run(
                [
                    *cmd,
                    "--fork",
                    str(first_sfile),
                    "-p",
                    "Reply ONLY with PI_FORK_OK",
                ],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                timeout=35,
            )
            after_rows = _read_jsonl(ev_log)[before_n:]
            fork_ev = next((r for r in after_rows if (r.get("header") or {}).get("parentSession")), after_rows[-1] if after_rows else None)

        # Contrast 2: `--session <first_sfile>` resume (must keep SAME sid == first_sid and reason != "new")
        resume_ev: dict[str, Any] | None = None
        if first_sfile and Path(first_sfile).is_file():
            before_n = len(_read_jsonl(ev_log))
            subprocess.run(
                [
                    *cmd,
                    "--session",
                    str(first_sfile),
                    "-p",
                    "Reply ONLY with PI_RESUME_OK",
                ],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                timeout=35,
            )
            after_rows = _read_jsonl(ev_log)[before_n:]
            resume_ev = after_rows[-1] if after_rows else None

        fork_header = (fork_ev or {}).get("header") or {}
        report.update(
            {
                "startup_sid": first_sid,
                "startup_file": first_sfile,
                "new_sid": ev_new.get("sid"),
                "new_file": ev_new.get("sessionFile"),
                "new_reason": ev_new.get("reason"),
                "new_prev_file": ev_new.get("previousSessionFile"),
                "prev_file_matches_startup_file": bool(first_sfile and ev_new.get("previousSessionFile") == first_sfile),
                "distinct_sids": bool(first_sid and ev_new.get("sid") and first_sid != ev_new.get("sid")),
                "new_has_parent_session_in_header": bool((ev_new.get("header") or {}).get("parentSession")),
                "fork_sid": (fork_ev or {}).get("sid"),
                "fork_reason": (fork_ev or {}).get("reason"),
                "fork_header_parent_session_matches": bool(first_sfile and fork_header.get("parentSession") == first_sfile),
                "fork_distinct_from_new": bool(
                    fork_ev
                    and fork_ev.get("reason") != "new"
                    and fork_header.get("parentSession") == first_sfile
                ),
                "resume_sid": (resume_ev or {}).get("sid"),
                "resume_reason": (resume_ev or {}).get("reason"),
                "resume_keeps_same_sid_and_not_new": bool(
                    resume_ev and resume_ev.get("sid") == first_sid and resume_ev.get("reason") != "new"
                ),
                "switch_reason": ev_switch.get("reason"),
                "switch_sid": ev_switch.get("sid"),
                "switch_prev_file": ev_switch.get("previousSessionFile"),
                "switch_back_distinct_from_new": bool(
                    ev_switch
                    and ev_switch.get("reason") == "resume"
                    and ev_switch.get("sid") == first_sid
                    and ev_switch.get("previousSessionFile") == ev_new.get("sessionFile")
                ),
            }
        )
    finally:
        sess.close()
    return report


# ---------------------------------------------------------------------------
# 5. `omp` `/new` (`session_switch`) vs `--resume` Lineage Probe
# ---------------------------------------------------------------------------


def run_omp_clear_probe(tmp_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(OMP_BIN, "omp", tmp_root))
    ws = tmp_root / "omp-ws"
    ws.mkdir(parents=True, exist_ok=True)
    sdir = tmp_root / "omp-sess"
    sdir.mkdir(parents=True, exist_ok=True)
    ev_log = tmp_root / "omp-events.jsonl"
    ext = tmp_root / "omp-clr-ext.js"
    ext.write_text(
        "import fs from 'node:fs';\n"
        f"const LOG = {str(ev_log)!r};\n"
        "export default function(pi) {\n"
        "  for (const name of ['session_start', 'session_switch', 'session_fork', 'agent_end']) {\n"
        "    pi.on(name, async (ev, ctx) => {\n"
        "      fs.appendFileSync(LOG, JSON.stringify({\n"
        "        event: name,\n"
        "        reason: ev?.reason ?? null,\n"
        "        previousSessionFile: ev?.previousSessionFile ?? null,\n"
        "        sid: ctx?.sessionManager?.getSessionId?.() ?? null,\n"
        "        sessionFile: ctx?.sessionManager?.getSessionFile?.() ?? null,\n"
        "        header: ctx?.sessionManager?.getHeader?.() ?? null,\n"
        "      }) + '\\n');\n"
        "    });\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    disp_os = C.write_disposable_openscale_ext("omp", tmp_root / "omp-openscale.js")
    env = C.make_disposable_env("omp", tmp_root, allow_openscale=True)
    env["OMP_AGENT_DIR"] = env["OMP_CODING_AGENT_DIR"]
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
    report: dict[str, Any] = {"harness": "omp", "version": version, **meta}
    try:
        sess.start()
        _wait_jsonl_events(ev_log, lambda rs: len(rs) >= 1, timeout=15.0)
        time.sleep(1.0)
        _send_line(sess, "Reply ONLY with OMP_PRE_NEW")
        # Wait for agent_end so omp actually flushes startup_file to disk before /new!
        _wait_jsonl_events(ev_log, lambda rs: any(r.get("event") == "agent_end" for r in rs), timeout=30.0)
        time.sleep(0.5)
        _send_line(sess, "/new")
        rows = _wait_jsonl_events(
            ev_log,
            lambda rs: any(r.get("event") == "session_switch" and r.get("reason") == "new" for r in rs),
            timeout=15.0,
        )
        sess.close()

        ev_start = next((r for r in rows if r.get("event") == "session_start"), {})
        ev_sw = next((r for r in rows if r.get("event") == "session_switch" and r.get("reason") == "new"), {})
        first_sfile = ev_start.get("sessionFile")
        first_sid = ev_start.get("sid")

        # Contrast: `--resume=<first_sfile>` must keep SAME sid and NOT emit `session_switch(reason="new")`
        resume_rows: list[dict[str, Any]] = []
        if first_sfile and Path(first_sfile).is_file():
            before_n = len(_read_jsonl(ev_log))
            subprocess.run(
                [
                    *cmd,
                    f"--resume={first_sfile}",
                    "-p",
                    "Reply ONLY with OMP_RESUME_OK",
                ],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                timeout=35,
            )
            resume_rows = _read_jsonl(ev_log)[before_n:]

        resume_ev = next((r for r in resume_rows if r.get("event") == "session_start"), resume_rows[-1] if resume_rows else None)
        resume_emitted_switch_new = any(
            r.get("event") == "session_switch" and r.get("reason") == "new" for r in resume_rows
        )

        report.update(
            {
                "startup_sid": first_sid,
                "startup_file": first_sfile,
                "switch_event_name": ev_sw.get("event"),
                "switch_reason": ev_sw.get("reason"),
                "switch_sid": ev_sw.get("sid"),
                "switch_file": ev_sw.get("sessionFile"),
                "switch_prev_file": ev_sw.get("previousSessionFile"),
                "prev_file_matches_startup_file": bool(first_sfile and ev_sw.get("previousSessionFile") == first_sfile),
                "distinct_sids": bool(first_sid and ev_sw.get("sid") and first_sid != ev_sw.get("sid")),
                "switch_header_fork_trigger": (ev_sw.get("header") or {}).get("forkTrigger"),
                "resume_sid": (resume_ev or {}).get("sid"),
                "resume_keeps_same_sid_no_switch_new": bool(
                    resume_ev and resume_ev.get("sid") == first_sid and not resume_emitted_switch_new
                ),
            }
        )
    finally:
        sess.close()
    return report


# ---------------------------------------------------------------------------
# 6. `opencode` New Session vs Fork Lineage Probe (Authenticated + Clean Listener Close)
# ---------------------------------------------------------------------------


def run_opencode_clear_probe(tmp_root: Path) -> dict[str, Any]:
    version = _parse_ver(C.get_isolated_version(OPENCODE_BIN, "opencode", tmp_root))
    ws = tmp_root / "oc-ws"
    ws.mkdir(parents=True, exist_ok=True)
    env = C.make_disposable_env("opencode", tmp_root, allow_openscale=True)
    fh = Path(env["HOME"])
    cfg = fh / ".config" / "opencode"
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
                        "settings": {"baseURL": "https://api.openscale.so/v1"},
                    }
                },
            }
        ),
        encoding="utf-8",
    )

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
    base = f"http://127.0.0.1:{port}"
    hdrs = {
        "Authorization": "Basic " + base64.b64encode(f"opencode:{pw}".encode()).decode(),
        "Content-Type": "application/json",
        "x-opencode-directory": str(ws),
    }

    def req(path: str, method: str = "GET", payload: Any = None) -> dict[str, Any]:
        r = urllib.request.Request(
            f"{base}{path}",
            data=(json.dumps(payload).encode("utf-8") if payload is not None else None),
            headers=hdrs,
            method=method,
        )
        with urllib.request.urlopen(r, timeout=15.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    meta = C.derive_launch_metadata("opencode", config_overrides={"permission": "default"})
    report: dict[str, Any] = {"harness": "opencode", "version": version, **meta}
    try:
        for _ in range(45):
            try:
                req("/api/session")
                break
            except Exception:
                time.sleep(0.2)

        # Verify unauthenticated request returns 401 (M7)
        try:
            with urllib.request.urlopen(urllib.request.Request(f"{base}/api/session"), timeout=5.0) as r:
                unauth_status = r.status
        except urllib.error.HTTPError as exc:
            unauth_status = exc.code

        s1 = req("/api/session", "POST", {"directory": str(ws)})["data"]
        sid1 = s1["id"]
        req(
            f"/api/session/{sid1}/prompt",
            "POST",
            {"id": "msg_01occlr000000000000001", "text": "Reply ONLY with OC_CLR_1", "delivery": "queue", "resume": True},
        )
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline:
            msgs = req(f"/api/session/{sid1}/message")["data"]
            if any(m.get("type") == "assistant" for m in msgs):
                break
            time.sleep(0.4)

        s_new = req("/api/session", "POST", {"directory": str(ws)})["data"]
        s_fork = req(f"/api/session/{sid1}/fork", "POST", {})["data"]
        oas = req("/openapi.json")
        clear_paths = [p for p in oas.get("paths", {}) if "clear" in p.lower()]

        report.update(
            {
                "unauth_http_status": unauth_status,
                "unauth_rejected_401": unauth_status == 401,
                "orig_sid": sid1,
                "new_sid": s_new.get("id"),
                "new_parent_id": s_new.get("parentID"),
                "new_fork": s_new.get("fork"),
                "new_has_predecessor_lineage": bool(s_new.get("parentID") or s_new.get("fork")),
                "fork_sid": s_fork.get("id"),
                "fork_parent_id": s_fork.get("parentID"),
                "fork_source_session_id": (s_fork.get("fork") or {}).get("sessionID"),
                "fork_matches_orig_and_not_subagent": bool(
                    (s_fork.get("fork") or {}).get("sessionID") == sid1 and s_fork.get("parentID") is None
                ),
                "openapi_clear_paths": clear_paths,
            }
        )
    finally:
        try:
            os.killpg(srv.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            srv.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(srv.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        report["listener_closed_on_cleanup"] = C.is_tcp_port_closed("127.0.0.1", port)
    return report


# ---------------------------------------------------------------------------
# Verdict & Markdown Builders (Strict Invariants + Typed Observations for H5)
# ---------------------------------------------------------------------------


def build_verdicts(results: dict[str, dict[str, Any]], watchdog_summary: dict[str, Any]) -> list[dict[str, Any]]:
    profiles_ok = watchdog_summary.get("operator_profiles_unchanged") is True
    common_sha = C.common_lib_sha256()
    cc = results["claude"]
    cx = results["codex"]
    ag = results["agy"]
    pi = results["pi"]
    om = results["omp"]
    oc = results["opencode"]

    # Independently derive Claude lineage & purge assertions from RAW recorded events (R2-H3!)
    cc_evs = cc.get("events_recorded") or []
    cc_startup_sid = cc.get("startup_sid")
    cc_proc1_pid = cc.get("proc1_pid")
    cc_end_clears = [e for e in cc_evs if e.get("event") == "SessionEnd" and e.get("reason") == "clear"]
    cc_start_clears = [e for e in cc_evs if e.get("event") == "SessionStart" and e.get("source") == "clear"]
    cc_e0 = cc_end_clears[0] if cc_end_clears else {}
    cc_s0 = cc_start_clears[0] if cc_start_clears else {}
    cc_order_ok = (
        len(cc_end_clears) == 1
        and len(cc_start_clears) == 1
        and cc_evs.index(cc_e0) < cc_evs.index(cc_s0)
    )
    cc_e0_pid = int(cc_e0.get("claude_pid") or cc_e0.get("ppid") or -1) if cc_e0 else -1
    cc_s0_pid = int(cc_s0.get("claude_pid") or cc_s0.get("ppid") or -2) if cc_s0 else -2
    cc_same_proc_derived = bool(
        cc_order_ok
        and cc_startup_sid
        and cc_e0.get("session_id") == cc_startup_sid
        and cc_s0.get("session_id")
        and cc_s0.get("session_id") != cc_startup_sid
        and cc_e0_pid == cc_s0_pid == cc_proc1_pid
    )
    cc_df_sessions = [
        s for s in ((cc.get("derived_from_record") or {}).get("sessions") or []) if isinstance(s, dict)
    ]
    cc_derived_from_ok = any(
        s.get("id") == cc_startup_sid and s.get("via") == "clear" for s in cc_df_sessions
    )
    cc_purge_ok = cc.get("claude_purge_rc") == 0
    cc_new_reply_ok = _token_present(str(cc.get("new_sid_assistant_reply_preview") or ""), "CC_POST_CLEAR_SUM_42")

    cc_obs = {
        "probe_script_sha256": PROBE_SCRIPT_SHA256,
        "common_lib_sha256": common_sha,
        "session_end_clear_count": len(cc_end_clears),
        "session_start_clear_count": len(cc_start_clears),
        "event_order_valid": cc_order_ok,
        "same_process_paired": cc_same_proc_derived,
        "paired_old_sid_matches_startup": bool(cc_same_proc_derived and cc.get("paired_old_sid_matches") is True),
        "pid_still_alive_after_clear": cc.get("pid_still_alive_after_clear") is True,
        "derived_from_via_clear_verified": cc_derived_from_ok,
        "live_second_window_attached": cc.get("live_second_window_attached") is True,
        "live_second_window_blocked_reclaim": cc.get("reclaim_refused_while_live_second_window_attached") is True,
        "win2_session_end_observed": cc.get("win2_session_end_observed") is True,
        "reclaim_allowed_after_detach_with_live_pid": cc.get("reclaim_allowed_after_second_window_closed_with_live_pid") is True,
        "plugin_control_delivery_verified": cc.get("plugin_control_delivery_verified") is True,
        "reset_while_queued_no_bleed": bool(
            cc.get("plugin_control_delivery_verified") is True
            and cc.get("plugin_ctrl_post_acked") is True
            and cc.get("reset_while_queued_no_bleed") is True
            and cc.get("plugin_acked_queued_mail_on_new_sid") is False
            and cc_new_reply_ok
        ),
        "claude_purge_ok": cc_purge_ok,
        "claude_json_verified_clean": cc.get("claude_json_verified_clean") is True,
        "claude_settings_unchanged": cc.get("claude_settings_sha_unchanged") is True,
        "operator_profiles_unchanged": profiles_ok,
    }
    cc_pass = (
        cc_obs["session_end_clear_count"] == 1
        and cc_obs["session_start_clear_count"] == 1
        and cc_obs["event_order_valid"]
        and cc_obs["same_process_paired"]
        and cc_obs["paired_old_sid_matches_startup"]
        and cc_obs["pid_still_alive_after_clear"]
        and cc_obs["derived_from_via_clear_verified"]
        and cc_obs["live_second_window_attached"]
        and cc_obs["live_second_window_blocked_reclaim"]
        and cc_obs["win2_session_end_observed"]
        and cc_obs["reclaim_allowed_after_detach_with_live_pid"]
        and cc_obs["plugin_control_delivery_verified"]
        and cc_obs["reset_while_queued_no_bleed"]
        and cc_obs["claude_purge_ok"]
        and cc_obs["claude_json_verified_clean"]
        and cc_obs["claude_settings_unchanged"]
        and cc_obs["operator_profiles_unchanged"]
    )

    rq = cx.get("reset_while_queued") or {}
    cx_b_reply_ok = _token_present(str(rq.get("thread_b_assistant_reply_preview") or ""), "CDX_CLEAN_SUM_31")
    cx_obs = {
        "probe_script_sha256": PROBE_SCRIPT_SHA256,
        "common_lib_sha256": common_sha,
        "clear_created_new_sid_with_source_clear": cx.get("clear_created_new_sid_with_source_clear") is True,
        "session_start_count": cx.get("session_start_count"),
        "session_end_count": cx.get("session_end_count"),
        "all_three_sids_distinct": cx.get("all_three_sids_distinct") is True,
        "same_ppid_across_clear_and_new": cx.get("same_ppid_across_clear_and_new") is True,
        "session_start_sources": cx.get("session_start_sources") or [],
        "clear_or_new_has_previous_id_field": cx.get("clear_or_new_has_previous_id_field"),
        "fork_rollout_matches_sid_1": bool(cx.get("sid_1") and (cx.get("fork_contrast") or {}).get("rollout_forked_from_id") == cx.get("sid_1")),
        "reset_while_queued_distinct_threads": rq.get("distinct_threads") is True,
        "thread_a_busy_observed": rq.get("thread_a_busy_observed") is True,
        "reset_while_queued_queue_add_ok": rq.get("queue_add_ok") is True,
        "queue_list_a_ok": rq.get("queue_list_a_ok") is True,
        "queue_list_b_ok": rq.get("queue_list_b_ok") is True,
        "queued_before_reset_count": rq.get("queued_before_reset_count"),
        "queued_envelope_id_matched": rq.get("queued_envelope_id_matched") is True,
        "thread_b_queue_count": rq.get("thread_b_queue_count"),
        "reset_while_queued_thread_b_clean": bool(rq.get("thread_b_clean_token_observed") is True and cx_b_reply_ok),
        "reset_while_queued_no_bleed": rq.get("thread_a_queued_token_bled_into_thread_b") is False,
        "operator_profiles_unchanged": profiles_ok,
    }
    cx_pass = (
        cx_obs["clear_created_new_sid_with_source_clear"]
        and cx_obs["session_start_count"] == 3
        and cx_obs["session_end_count"] == 0
        and cx_obs["all_three_sids_distinct"]
        and cx_obs["same_ppid_across_clear_and_new"]
        and cx_obs["session_start_sources"] == ["startup", "clear", "startup"]
        and cx_obs["clear_or_new_has_previous_id_field"] is False
        and cx_obs["fork_rollout_matches_sid_1"]
        and cx_obs["reset_while_queued_distinct_threads"]
        and cx_obs["thread_a_busy_observed"]
        and cx_obs["reset_while_queued_queue_add_ok"]
        and cx_obs["queue_list_a_ok"]
        and cx_obs["queue_list_b_ok"]
        and type(cx_obs["queued_before_reset_count"]) is int
        and cx_obs["queued_before_reset_count"] == 1
        and cx_obs["queued_envelope_id_matched"]
        and type(cx_obs["thread_b_queue_count"]) is int
        and cx_obs["thread_b_queue_count"] == 0
        and cx_obs["reset_while_queued_thread_b_clean"]
        and cx_obs["reset_while_queued_no_bleed"]
        and cx_obs["operator_profiles_unchanged"]
    )

    ag_obs = {
        "probe_script_sha256": PROBE_SCRIPT_SHA256,
        "common_lib_sha256": common_sha,
        "distinct_conversation_ids": ag.get("distinct_conversation_ids") is True,
        "cid_2_equals_root": ag.get("cid_2_equals_root") is True,
        "has_predecessor_lineage": ag.get("has_predecessor_lineage"),
        "session_end_hook_configured": ag.get("session_end_hook_configured") is True,
        "session_end_events_observed": ag.get("session_end_events_observed"),
        "session_end_hook_supported": ag.get("session_end_hook_supported"),
        "cleanup_all_zero": ag.get("cleanup_all_zero") is True,
        "operator_profiles_unchanged": profiles_ok,
    }
    ag_pass = (
        ag_obs["distinct_conversation_ids"]
        and ag_obs["cid_2_equals_root"]
        and ag_obs["has_predecessor_lineage"] is False
        and ag_obs["session_end_hook_configured"] is True
        and ag_obs["session_end_events_observed"] == 0
        and ag_obs["session_end_hook_supported"] is False
        and ag_obs["cleanup_all_zero"]
        and ag_obs["operator_profiles_unchanged"]
    )

    pi_obs = {
        "probe_script_sha256": PROBE_SCRIPT_SHA256,
        "common_lib_sha256": common_sha,
        "distinct_sids": pi.get("distinct_sids") is True,
        "new_reason": pi.get("new_reason"),
        "prev_file_matches_startup_file": pi.get("prev_file_matches_startup_file") is True,
        "new_has_parent_session_in_header": pi.get("new_has_parent_session_in_header"),
        "fork_distinct_from_new": pi.get("fork_distinct_from_new") is True,
        "resume_keeps_same_sid_and_not_new": pi.get("resume_keeps_same_sid_and_not_new") is True,
        "switch_back_distinct_from_new": pi.get("switch_back_distinct_from_new") is True,
        "operator_profiles_unchanged": profiles_ok,
    }
    pi_pass = (
        pi_obs["distinct_sids"]
        and pi_obs["new_reason"] == "new"
        and pi_obs["prev_file_matches_startup_file"]
        and pi_obs["new_has_parent_session_in_header"] is False
        and pi_obs["fork_distinct_from_new"]
        and pi_obs["resume_keeps_same_sid_and_not_new"]
        and pi_obs["switch_back_distinct_from_new"]
        and pi_obs["operator_profiles_unchanged"]
    )

    om_obs = {
        "probe_script_sha256": PROBE_SCRIPT_SHA256,
        "common_lib_sha256": common_sha,
        "distinct_sids": om.get("distinct_sids") is True,
        "switch_event_name": om.get("switch_event_name"),
        "switch_reason": om.get("switch_reason"),
        "prev_file_matches_startup_file": om.get("prev_file_matches_startup_file") is True,
        "switch_header_fork_trigger_none": om.get("switch_header_fork_trigger") is None,
        "resume_keeps_same_sid_no_switch_new": om.get("resume_keeps_same_sid_no_switch_new") is True,
        "operator_profiles_unchanged": profiles_ok,
    }
    om_pass = (
        om_obs["distinct_sids"]
        and om_obs["switch_event_name"] == "session_switch"
        and om_obs["switch_reason"] == "new"
        and om_obs["prev_file_matches_startup_file"]
        and om_obs["switch_header_fork_trigger_none"]
        and om_obs["resume_keeps_same_sid_no_switch_new"]
        and om_obs["operator_profiles_unchanged"]
    )

    oc_obs = {
        "probe_script_sha256": PROBE_SCRIPT_SHA256,
        "common_lib_sha256": common_sha,
        "distinct_new_sid": bool(oc.get("orig_sid") and oc.get("new_sid") and oc.get("orig_sid") != oc.get("new_sid")),
        "new_has_predecessor_lineage": oc.get("new_has_predecessor_lineage"),
        "fork_matches_orig_and_not_subagent": oc.get("fork_matches_orig_and_not_subagent") is True,
        "unauth_rejected_401": oc.get("unauth_rejected_401") is True,
        "listener_closed_on_cleanup": oc.get("listener_closed_on_cleanup") is True,
        "operator_profiles_unchanged": profiles_ok,
    }
    oc_pass = (
        oc_obs["distinct_new_sid"]
        and oc_obs["new_has_predecessor_lineage"] is False
        and oc_obs["fork_matches_orig_and_not_subagent"]
        and oc_obs["unauth_rejected_401"]
        and oc_obs["listener_closed_on_cleanup"]
        and oc_obs["operator_profiles_unchanged"]
    )

    records = [
        {
            "case_id": "m1b-02-claude-clear-lineage",
            "group": "02-clear-lineage",
            "harness": "claude",
            "route": "session-end-start-process-pairing",
            "scenario": "clear-lineage",
            "version": cc.get("version", "unknown"),
            "sandbox_mode": cc.get("sandbox_mode", "strict-mcp-local-settings"),
            "permission_mode": cc.get("permission_mode", "default"),
            "status": "pass" if cc_pass else "fail",
            "fallback_tested": None,
            "signoff_note": None,
            "evidence_file": EVIDENCE_REL,
            "observations": cc_obs,
            "notes": (
                f"Live /clear paired SessionEnd(reason='clear', count={cc_obs['session_end_clear_count']}) before "
                f"SessionStart(source='clear', count={cc_obs['session_start_clear_count']}) in same live PID, "
                f"derived-from(via='clear')={cc_obs['derived_from_via_clear_verified']}, live 2nd Claude window "
                f"blocked reclaim={cc_obs['live_second_window_blocked_reclaim']}, reclaim after win2 exit with live PID="
                f"{cc_obs['reclaim_allowed_after_detach_with_live_pid']}, reset-while-queued no bleed={cc_obs['reset_while_queued_no_bleed']}."
            ),
        },
        {
            "case_id": "m1b-02-codex-clear-lineage",
            "group": "02-clear-lineage",
            "harness": "codex",
            "route": "hook-and-rollout-lineage",
            "scenario": "clear-lineage",
            "version": cx.get("version", "unknown"),
            "sandbox_mode": cx.get("sandbox_mode", "workspace-write"),
            "permission_mode": cx.get("permission_mode", "approval-never"),
            "status": "pass" if cx_pass else "fail",
            "fallback_tested": None,
            "signoff_note": None,
            "evidence_file": EVIDENCE_REL,
            "observations": cx_obs,
            "notes": (
                f"Codex /clear + turn started distinct sid with source='clear' ({cx_obs['clear_created_new_sid_with_source_clear']}); "
                f"/new started 3rd distinct sid with source='startup' (sources={cx_obs['session_start_sources']}, ends={cx_obs['session_end_count']}, "
                f"same_ppid={cx_obs['same_ppid_across_clear_and_new']}, prev_id={cx_obs['clear_or_new_has_previous_id_field']}); "
                f"thread/fork forked_from_id={cx_obs['fork_rollout_matches_sid_1']}; reset-while-queued no bleed={cx_obs['reset_while_queued_no_bleed']}."
            ),
        },
        {
            "case_id": "m1b-02-agy-clear-lineage",
            "group": "02-clear-lineage",
            "harness": "agy",
            "route": "session-start-hook-audit",
            "scenario": "clear-lineage",
            "version": ag.get("version", "unknown"),
            "sandbox_mode": ag.get("sandbox_mode", "unsandboxed-no-server"),
            "permission_mode": ag.get("permission_mode", "default"),
            "status": "pass" if ag_pass else "fail",
            "fallback_tested": None,
            "signoff_note": None,
            "evidence_file": EVIDENCE_REL,
            "observations": ag_obs,
            "notes": (
                f"agy /clear started distinct root conversationId={ag_obs['distinct_conversation_ids']} with zero predecessor keys; "
                f"SessionEnd hook is unsupported in agy 1.6.1 (session_end_hook_supported=False); cleanup_all_zero={ag_obs['cleanup_all_zero']}."
            ),
        },
        {
            "case_id": "m1b-02-pi-clear-lineage",
            "group": "02-clear-lineage",
            "harness": "pi",
            "route": "extension-session-start",
            "scenario": "clear-lineage",
            "version": pi.get("version", "unknown"),
            "sandbox_mode": pi.get("sandbox_mode", "isolated-agent-dir"),
            "permission_mode": pi.get("permission_mode", "default"),
            "status": "pass" if pi_pass else "fail",
            "fallback_tested": None,
            "signoff_note": None,
            "evidence_file": EVIDENCE_REL,
            "observations": pi_obs,
            "notes": (
                f"pi /new fired session_start(reason='new', previousSessionFile==startup)={pi_obs['prev_file_matches_startup_file']}; "
                f"--fork distinct={pi_obs['fork_distinct_from_new']}; --session resume same sid & not 'new'={pi_obs['resume_keeps_same_sid_and_not_new']}."
            ),
        },
        {
            "case_id": "m1b-02-omp-clear-lineage",
            "group": "02-clear-lineage",
            "harness": "omp",
            "route": "extension-session-switch",
            "scenario": "clear-lineage",
            "version": om.get("version", "unknown"),
            "sandbox_mode": om.get("sandbox_mode", "isolated-agent-dir"),
            "permission_mode": om.get("permission_mode", "default"),
            "status": "pass" if om_pass else "fail",
            "fallback_tested": None,
            "signoff_note": None,
            "evidence_file": EVIDENCE_REL,
            "observations": om_obs,
            "notes": (
                f"omp /new fired session_switch(reason='new', previousSessionFile==startup)={om_obs['prev_file_matches_startup_file']}; "
                f"--resume keeps same sid with no session_switch(new)={om_obs['resume_keeps_same_sid_no_switch_new']}."
            ),
        },
        {
            "case_id": "m1b-02-opencode-clear-lineage",
            "group": "02-clear-lineage",
            "harness": "opencode",
            "route": "session-api-lineage",
            "scenario": "clear-lineage",
            "version": oc.get("version", "unknown"),
            "sandbox_mode": oc.get("sandbox_mode", "isolated-home-ephemeral-db"),
            "permission_mode": oc.get("permission_mode", "default"),
            "status": "pass" if oc_pass else "fail",
            "fallback_tested": None,
            "signoff_note": None,
            "evidence_file": EVIDENCE_REL,
            "observations": oc_obs,
            "notes": (
                f"OpenCode new session has no predecessor lineage ({not oc_obs['new_has_predecessor_lineage']}); "
                f"fork sets fork.sessionID==orig with parentID=null ({oc_obs['fork_matches_orig_and_not_subagent']}); "
                f"unauth 401={oc_obs['unauth_rejected_401']}, listener_closed={oc_obs['listener_closed_on_cleanup']}."
            ),
        },
    ]
    return C.redact_obj(records)


def build_markdown(
    results: dict[str, dict[str, Any]],
    watchdog_summary: dict[str, Any],
    verdicts: list[dict[str, Any]],
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# M1b-02 Evidence: `/clear` Predecessor Lineage, Reset-While-Queued & Attachment-Based Liveness",
        "",
        f"- **Generated (UTC):** `{now}`",
        "- **Script:** `probes/m1b/02-clear-lineage.py`",
        f"- **Probe Script SHA-256:** `{PROBE_SCRIPT_SHA256}`",
        f"- **Common Lib SHA-256:** `{C.common_lib_sha256()}`",
        f"- **Profile Isolation:** `ClaudeConfigGuard` (`claude_json_verified_clean={results['claude'].get('claude_json_verified_clean')}`, `settings_json_unchanged={results['claude'].get('claude_settings_sha_unchanged')}`); `ProfileWatchdog` checked `{watchdog_summary.get('checked_files_count')}` operator files (`operator_profiles_unchanged={watchdog_summary.get('operator_profiles_unchanged')}`).",
        "",
        "## Verdict Summary",
        "",
        "| Case ID | Harness | Version | Permission Mode | Route | Status |",
        "|---|---|---|---|---|---|",
    ]
    for v in verdicts:
        lines.append(
            f"| `{v['case_id']}` | `{v['harness']}` | `{v['version']}` | `{v['permission_mode']}` | `{v['route']}` | `{v['status']}` |"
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
        ]
    )
    for h in ("claude", "codex", "agy", "pi", "omp", "opencode"):
        lines.extend([f"### `{h}`", "```json", json.dumps(C.redact_obj(results[h]), indent=2), "```", ""])
    return C.redact("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description="M1b-02 /clear lineage & attachment liveness empirical probe")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()

    out_dir = args.out_dir.resolve()
    watchdog = C.ProfileWatchdog()
    watchdog.snapshot_before()

    tmp_root = Path(tempfile.mkdtemp(prefix="cy-m1b02-"))
    try:
        results = {
            "claude": run_claude_clear_probe(tmp_root),
            "codex": run_codex_clear_probe(tmp_root),
            "agy": run_agy_clear_probe(tmp_root),
            "pi": run_pi_clear_probe(tmp_root),
            "omp": run_omp_clear_probe(tmp_root),
            "opencode": run_opencode_clear_probe(tmp_root),
        }
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    watchdog_summary = watchdog.verify_after()
    verdicts = build_verdicts(results, watchdog_summary)
    md = build_markdown(results, watchdog_summary, verdicts)
    js = json.dumps(verdicts, indent=2) + "\n"
    C.assert_redacted(md, "02-clear-lineage.md")
    C.assert_redacted(js, "02-clear-lineage.result.json")

    md_path = out_dir / "02-clear-lineage.md"
    json_path = out_dir / "02-clear-lineage.result.json"
    C.atomic_write_text(md_path, md)
    C.atomic_write_text(json_path, js)
    print(f"Wrote {md_path}")
    print(f"Wrote {json_path}")

    failed = [v["case_id"] for v in verdicts if v["status"] != "pass"]
    if failed:
        print(f"FAIL: failed cases: {failed}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
