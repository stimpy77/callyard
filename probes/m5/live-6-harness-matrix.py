#!/usr/bin/env python3
"""Milestone M5-06 — Full 6-Harness Live Qualification Matrix (Round 2 Hardened).

Exercises the compiled release `callyard` binary (`target/release/callyard`) and the
exact shipped production M5 adapter bundles (`adapters/agy-plugin`, `adapters/pi-extension`,
`adapters/omp-extension`, `adapters/opencode-plugin`) alongside live requalified `claude`
and `codex` against a real `callyard daemon` using 100% disposable workspaces, disposable
profiles, disposable `tmux -L` operator & host panes, `ProfileWatchdog` (verified in
`finally:`), `ClaudeConfigGuard`, `AgySettingsGuard`, and `.db`/`.pb`-distinct
`probes/m5/_common.py` cleanup.

Produces:
  - docs/evidence/M5/live-results.json
  - docs/evidence/M5/live-6-harness-matrix.md (redacted, with dynamically generated capability table)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "probes" / "m5"))
import _common as M5C  # noqa: E402

CALLYARD_BIN = REPO_ROOT / "target" / "release" / "callyard"
PI_EXT_DIR = REPO_ROOT / "adapters" / "pi-extension"
PI_EXT_PATH = PI_EXT_DIR / "src" / "index.ts"
OMP_EXT_DIR = REPO_ROOT / "adapters" / "omp-extension"
OMP_EXT_PATH = OMP_EXT_DIR / "src" / "index.ts"
OC_PLUGIN_DIR = REPO_ROOT / "adapters" / "opencode-plugin"
OC_PLUGIN_SRC = OC_PLUGIN_DIR / "src"
AGY_PLUGIN_DIR = REPO_ROOT / "adapters" / "agy-plugin"

def _find_real_bin(name: str, fallback: str) -> str:
    """Resolve the real binary on PATH, skipping cmux-tui wrapper shims that alter CODEX_HOME/hooks."""
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry or "cmux-tui" in entry:
            continue
        cand = Path(entry) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return shutil.which(name) or fallback


PI_BIN = _find_real_bin("pi", "/opt/homebrew/bin/pi")
OMP_BIN = _find_real_bin("omp", "/Users/jon/.local/bin/omp")
OPENCODE_BIN = _find_real_bin("opencode", "/Users/jon/.opencode/bin/opencode")
AGY_BIN = _find_real_bin("agy", "/Users/jon/.local/bin/agy")
CLAUDE_BIN = _find_real_bin("claude", "/Users/jon/.local/bin/claude")
CODEX_BIN = _find_real_bin("codex", "/Users/jon/.local/bin/codex")
TMUX_BIN = _find_real_bin("tmux", "/opt/homebrew/bin/tmux")
BUN_BIN = _find_real_bin("bun", "/Users/jon/.bun/bin/bun")

EVIDENCE_DIR = REPO_ROOT / "docs" / "evidence" / "M5"
RESULTS_JSON = EVIDENCE_DIR / "live-results.json"
REPORT_MD = EVIDENCE_DIR / "live-6-harness-matrix.md"
PROBE_PATH = Path(__file__).resolve()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compute_rust_sources_sha256(repo_root: Path) -> str:
    """Deterministic SHA-256 over Cargo.toml, Cargo.lock, and all crates/**/*.rs + Cargo.toml."""
    h = hashlib.sha256()
    files: list[Path] = []
    for top in ("Cargo.toml", "Cargo.lock"):
        p = repo_root / top
        if p.is_file():
            files.append(p)
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for p in sorted(crates_dir.rglob("*")):
            if p.is_file() and (p.suffix == ".rs" or p.name == "Cargo.toml"):
                files.append(p)
    for p in sorted(set(files)):
        rel = p.relative_to(repo_root).as_posix()
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(p.read_bytes())
        h.update(b"\x00")
    return h.hexdigest()


def run_cmd(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    stdin_text: str | None = None,
    timeout: float = 20.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        env=env,
        cwd=str(cwd) if cwd else None,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def parse_version_line(raw: str) -> str:
    for line in (raw or "").splitlines():
        s = line.strip()
        if s:
            return s
    return "unknown"


def check_zero_tcp_listeners(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    r = run_cmd(["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), "-iTCP", "-sTCP:LISTEN"], timeout=5.0)
    # Fail closed on ANY diagnostic stderr or invocation error (`Astra R13-L1`): on macOS/BSD,
    # `lsof` exits 1 with empty stdout AND empty stderr when zero matching sockets exist, exits 0
    # when matching rows exist, and exits >= 2 (or emits stderr) on inspection failure.
    if r.stderr.strip():
        return False
    if r.returncode == 1:
        return not r.stdout.strip()
    if r.returncode == 0:
        lines = [ln for ln in r.stdout.splitlines() if ln.strip() and not ln.startswith("COMMAND")]
        return len(lines) == 0
    return False


def check_port_closed(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        return s.connect_ex(("127.0.0.1", port)) != 0
    finally:
        s.close()


class DisposableTmux:
    """Isolated `tmux -L` server hosting both a genuine outside operator pane and disposable harness panes."""

    def __init__(self, label: str, work_dir: Path, base_env: dict[str, str]) -> None:
        self.label = label
        self.work_dir = work_dir
        self.base_env = dict(base_env)
        self.op_pane_id = ""
        self.op_target = "op:0.0"

    def _clean_env(self) -> dict[str, str]:
        env = os.environ.copy()
        for k in list(env):
            if k == "AI_AGENT" or any(
                k.startswith(p)
                for p in (
                    "CLAUDE",
                    "CODEX",
                    "ANTIGRAVITY",
                    "PI_",
                    "OMP_",
                    "OPENCODE",
                    "CMUX_",
                    "REX_",
                    "TMUX",
                )
            ):
                env.pop(k, None)
        env.update(self.base_env)
        return env

    def start(self) -> None:
        r = run_cmd(
            [
                TMUX_BIN,
                "-L",
                self.label,
                "new-session",
                "-d",
                "-x",
                "220",
                "-y",
                "50",
                "-s",
                "op",
                "-c",
                str(self.work_dir),
                "/bin/zsh",
                "-f",
            ],
            env=self._clean_env(),
        )
        if r.returncode != 0:
            raise RuntimeError(f"tmux start failed: {r.stderr}")
        time.sleep(0.35)
        self.op_pane_id = self.tmux(["display-message", "-p", "-t", self.op_target, "#{pane_id}"]).strip()
        exports = " ".join(f"{k}={shlex.quote(v)}" for k, v in self.base_env.items())
        self.op_run(f"export {exports}", timeout=5.0)

    def tmux(self, args: list[str], timeout: float = 10.0) -> str:
        r = run_cmd([TMUX_BIN, "-L", self.label, *args], timeout=timeout)
        if r.returncode != 0:
            raise RuntimeError(f"tmux {args} failed: {r.stderr}")
        return r.stdout

    def active_pane_id(self) -> str:
        return self.tmux(["display-message", "-p", "-t", "op:0", "#{pane_id}"]).strip()

    def select_pane(self, pane_id: str) -> None:
        self.tmux(["select-pane", "-t", pane_id])

    def new_pane(self, cwd: Path, env: dict[str, str], cmd: list[str]) -> str:
        script = cwd / f".launch_{secrets.token_hex(4)}.sh"
        lines = ["#!/bin/sh"]
        for k, v in env.items():
            if k in ("TMUX", "TMUX_PANE", "TMUX_PANE_PID"):
                continue
            lines.append(f"export {k}={shlex.quote(v)}")
        lines.append("exec " + " ".join(shlex.quote(a) for a in cmd))
        script.write_text("\n".join(lines) + "\n", encoding="utf-8")
        script.chmod(0o700)
        pane_id = self.tmux(
            [
                "split-window",
                "-d",
                "-P",
                "-F",
                "#{pane_id}",
                "-t",
                self.op_target,
                "-c",
                str(cwd),
                str(script),
            ]
        ).strip()
        return pane_id

    def capture_pane(self, pane_id: str, lines: int = 200) -> str:
        return self.tmux(["capture-pane", "-t", pane_id, "-p", "-J", "-S", f"-{lines}"])

    def send_text(self, pane_id: str, text: str) -> None:
        self.tmux(["send-keys", "-t", pane_id, "-l", text])
        time.sleep(0.08)
        self.tmux(["send-keys", "-t", pane_id, "Enter"])

    def kill_pane(self, pane_id: str) -> None:
        run_cmd([TMUX_BIN, "-L", self.label, "kill-pane", "-t", pane_id], timeout=5.0)

    def op_run(self, cmd: str, timeout: float = 25.0) -> tuple[int, str]:
        tag = f"M5OP_{int(time.time() * 1000)}_{secrets.token_hex(3)}"
        s_mark = f"__S_{tag}__"
        e_mark = f"__E_{tag}__"
        pane_cmd = f"printf '{s_mark}\\n'; {cmd}; printf '\\n{e_mark}:%s\\n' $?"
        self.tmux(["send-keys", "-t", self.op_pane_id, pane_cmd, "Enter"])
        dl = time.monotonic() + timeout
        while time.monotonic() < dl:
            cap = self.capture_pane(self.op_pane_id, 600)
            m = re.search(rf"{re.escape(e_mark)}:(\d+)", cap)
            if m:
                rc = int(m.group(1))
                si = cap.rfind(s_mark)
                body = cap[si + len(s_mark) : m.start()].strip() if si >= 0 else cap[: m.start()].strip()
                return rc, body
            time.sleep(0.1)
        raise TimeoutError(f"OperatorTmux command timed out: {cmd}")

    def close(self) -> None:
        run_cmd([TMUX_BIN, "-L", self.label, "kill-server"], timeout=5.0)


class ManagedDaemon:
    """Runs the real production `target/release/callyard daemon` against disposable runtime/state dirs."""

    def __init__(self, runtime_dir: Path, state_dir: Path, log_dir: Path) -> None:
        self.runtime_dir = runtime_dir
        self.state_dir = state_dir
        self.log_dir = log_dir
        self.proc: subprocess.Popen[str] | None = None
        self.start_count = 0

    @property
    def db_path(self) -> Path:
        return self.state_dir / "callyard.db"

    def start(self) -> int:
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.runtime_dir, 0o700)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        env = os.environ.copy()
        env["CALLYARD_RUNTIME_DIR"] = str(self.runtime_dir)
        env["CALLYARD_STATE_DIR"] = str(self.state_dir)
        self.start_count += 1
        log_f = (self.log_dir / f"daemon-{self.start_count}.log").open("w", encoding="utf-8")
        self.proc = subprocess.Popen(
            [str(CALLYARD_BIN), "daemon"],
            env=env,
            stdout=log_f,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        dl = time.monotonic() + 10.0
        while time.monotonic() < dl:
            if (
                (self.runtime_dir / "broker.sock").exists()
                and (self.runtime_dir / "hook.sock").exists()
                and (self.runtime_dir / "plugin.sock").exists()
            ):
                return self.proc.pid
            if self.proc.poll() is not None:
                raise RuntimeError(f"callyard daemon exited early with {self.proc.returncode}")
            time.sleep(0.05)
        raise TimeoutError("callyard daemon sockets did not appear in time")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3.0)
        self.proc = None

    def restart(self) -> int:
        self.stop()
        time.sleep(0.3)
        return self.start()


def db_query(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def has_correlated_tool_completion(
    db_path: Path,
    conv_id: str,
    harness: str,
    expected_outcome: str = "ok",
) -> bool:
    rows = db_query(
        db_path,
        "SELECT payload_json FROM event_log WHERE event_kind='tool_call_completed' ORDER BY seq DESC LIMIT 80",
    )
    for r in rows:
        try:
            p = json.loads(r["payload_json"])
        except Exception:
            continue
        if (
            p.get("conversation_id") == conv_id
            and p.get("harness") == harness
            and p.get("ticket_matched") is True
            and bool(p.get("tool_use_id"))
            and p.get("outcome") == expected_outcome
        ):
            return True
    return False


def _new_agent_tmux(tmp_root: Path, tag: str, daemon: ManagedDaemon) -> DisposableTmux:
    """Spawns a dedicated disposable `tmux` server for a single harness suite, isolated from the
    outside operator's `tmux` server so real `tmux` host quits (`agent_tmux.close()`) can be
    tested end-to-end during `brb` planned restarts without disturbing the operator terminal."""
    at = DisposableTmux(
        f"cy-m5-{tag}-{secrets.token_hex(3)}",
        tmp_root,
        {
            "CALLYARD_RUNTIME_DIR": str(daemon.runtime_dir),
            "CALLYARD_STATE_DIR": str(daemon.state_dir),
        },
    )
    at.start()
    return at


def verify_brb_welcome_back(
    db_path: Path,
    brb_short: str,
    conv_id: str,
    resume_note: str,
) -> bool:
    """Strictly resolves `brb_responses.welcome_back_msg_id` (`Astra H1`) on a real `HostQuit` /
    planned-restart transition so an instruction message (`msg_type=1`, `brb_run_id IS NULL`) can
    NEVER produce a false positive."""
    rows = db_query(
        db_path,
        """SELECT br.welcome_back_msg_id, m.body, d.status
           FROM brb_responses br
           JOIN brb_runs r ON r.run_id = br.run_id
           JOIN messages m ON m.msg_id = br.welcome_back_msg_id
           JOIN deliveries d
             ON d.msg_id = br.welcome_back_msg_id
            AND d.recipient_conv_id = br.conversation_id
           WHERE r.short_id = ?
             AND br.conversation_id = ?
             AND br.welcome_back_msg_id IS NOT NULL
             AND m.sender_conv_id IS NULL
             AND m.msg_type = 5
             AND d.status IN ('accepted', 'replied')""",
        (brb_short, conv_id),
    )
    return any(resume_note in (row.get("body") or "") for row in rows)


def verify_alert_click_to_focus(
    db_path: Path,
    op_tmux: DisposableTmux,
    agent_tmux: DisposableTmux,
    conv_id: str,
    member_name: str,
    expected_pane: str,
    alert_marker: str,
    tool_label: str = "bash",
) -> bool:
    """Has the joined harness emit a genuine `callyard alert`, then runs the REAL
    `CallyardNotifier` click-to-focus callback `callyard focus-alert <alert_id>` (`Astra H1`, `Opus H6`).
    In a detached disposable tmux server (zero OS terminal clients attached so operator desktop
    focus is never disturbed), `TmuxHost::focus_validated` selects the target window/pane and
    honestly reports `selected_window_not_raised`; we verify BOTH the RPC outcome AND that the
    agent's tmux server active pane switched from its idle pane to `expected_pane`."""
    existing_ids = {
        r["alert_id"]
        for r in db_query(db_path, "SELECT alert_id FROM alerts WHERE sender_conv_id=?", (conv_id,))
    }
    rc_s, _ = op_cli(
        op_tmux,
        f"send @{member_name} 'Use your {tool_label} tool to run ONLY this bare single command (no semicolon, pipe, or &&): callyard alert {alert_marker}'",
    )
    if rc_s != 0:
        print(f"    [debug focus-alert {member_name}] send rc={rc_s}")
        return False
    alert_row = wait_for(
        lambda: next(
            (
                r
                for r in db_query(
                    db_path,
                    "SELECT alert_id, message FROM alerts WHERE sender_conv_id=? ORDER BY created_at DESC LIMIT 10",
                    (conv_id,),
                )
                if r["alert_id"] not in existing_ids and alert_marker in (r.get("message") or "")
            ),
            None,
        ),
        timeout=45.0,
    )
    if not alert_row:
        print(f"    [debug focus-alert {member_name}] no alert row with marker {alert_marker}")
        return False
    alert_id = alert_row["alert_id"]
    agent_tmux.select_pane(agent_tmux.op_pane_id)
    time.sleep(0.15)
    rc_fa, out_fa = op_cli(op_tmux, f"focus-alert {shlex.quote(alert_id)} --json")
    time.sleep(0.2)
    active_after = agent_tmux.active_pane_id()
    agent_tmux.select_pane(agent_tmux.op_pane_id)
    try:
        parsed = json.loads(out_fa) if rc_fa == 0 and out_fa.strip().startswith("{") else {}
    except Exception:
        parsed = {}
    data = parsed.get("data", parsed) if isinstance(parsed, dict) else {}
    ok = bool(
        rc_fa == 0
        and data.get("outcome") in ("focused", "selected_window_not_raised")
        and active_after == expected_pane
    )
    if not ok:
        print(
            f"    [debug focus-alert {member_name}] rc={rc_fa} outcome={data.get('outcome')!r} "
            f"active={active_after!r} expected={expected_pane!r} detail={data.get('detail')!r}"
        )
    return ok


def _normalize_short_id(raw: str) -> str:
    return raw.strip().lstrip("#").lower()


def canonical_rpc_digest_for_argv(args: list[str]) -> str:
    """Computes `callyard_protocol::canonical_request_digest(&RpcMethod)` byte-for-byte
    for the exact agent CLI commands verified by the M5 matrix (`show`, `brb --status`, `reply`).
    Matches `crates/callyard-protocol/src/rpc.rs::canonical_request_digest` (sorted-key compact
    UTF-8 JSON over the internally tagged `RpcMethod` enum, omitting `None`/empty skipped fields)."""
    if not args:
        raise ValueError("empty callyard argv")
    sub = args[0].lower()
    if sub == "show" and len(args) == 2:
        rpc_obj: dict[str, Any] = {
            "method": "show",
            "params": {"short_id": _normalize_short_id(args[1])},
        }
    elif sub in ("brb", "prepare-restart") and len(args) >= 2 and args[1] == "--status":
        params: dict[str, Any] = {}
        if len(args) >= 3 and args[2] != "active":
            params["run_id"] = _normalize_short_id(args[2])
        rpc_obj = {"method": "brb_status", "params": params}
    elif sub == "reply" and len(args) >= 3:
        rpc_obj = {
            "method": "reply",
            "params": {
                "target_short_id": _normalize_short_id(args[1]),
                "body": " ".join(args[2:]),
            },
        }
    else:
        raise ValueError(f"unsupported argv for canonical_rpc_digest_for_argv: {args!r}")
    encoded = json.dumps(
        rpc_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def has_consumed_ticket_for_argv(
    db_path: Path,
    conv_id: str,
    argv: list[str],
    min_created_at: int = 0,
) -> dict[str, Any] | None:
    """Cryptographically proves `conv_id` consumed a single-use call ticket for the EXACT
    `callyard` RPC payload (`canonical_request_digest(&RpcMethod)`) (`Astra B2`, `Astra M2`)."""
    cmd_sha = canonical_rpc_digest_for_argv(argv)
    rows = db_query(
        db_path,
        "SELECT ticket_hash, tool_use_id, command_sha256, created_at FROM call_tickets "
        "WHERE conversation_id=? AND command_sha256=? AND consumed=1 AND created_at>=? "
        "ORDER BY created_at DESC LIMIT 1",
        (conv_id, cmd_sha, min_created_at),
    )
    return rows[0] if rows else None


def _cmd_matches_needle(cmd: str, cmd_needle: str) -> bool:
    if cmd_needle in cmd:
        return True
    # Also tolerate `#<short_id>`, `--flag=<val>`, and single-quoted rewritten args.
    norm_cmd = re.sub(r"['\"#]", "", cmd).replace("=", " ")
    norm_cmd = " ".join(norm_cmd.split())
    norm_needle = " ".join(re.sub(r"['\"#]", "", cmd_needle).replace("=", " ").split())
    return norm_needle in norm_cmd


def _exact_token_match(body: str | None, expected_token: str) -> bool:
    """Strictly matches `expected_token` on alphanumeric/underscore token boundaries so
    `CC_LIVE_221` NEVER matches `CC_LIVE_2210` and `CDX_LIVE_224` NEVER matches `CDX_LIVE_2240`
    (`Astra R5-B2`)."""
    return bool(
        re.search(
            rf"(?<![A-Za-z0-9_]){re.escape(expected_token)}(?![A-Za-z0-9_])",
            body or "",
        )
    )


def _is_yard_paused(db_path: Path) -> bool:
    rows = db_query(db_path, "SELECT value FROM meta WHERE key='paused'")
    return bool(rows and str(rows[0].get("value") or "") == "1")


def _count_operator_gating_denials(text: str | None) -> int:
    """Counts exact broker operator-gating denial notices (`requires a verified human operator`),
    NEVER matching bare `'operator'` from earlier `callyard operator #...` peer mail (`Opus R6-M2`)."""
    norm = " ".join((text or "").lower().split())
    return norm.count("requires a verified human operator")


def _is_operator_gating_denial_text(text: str | None) -> bool:
    return _count_operator_gating_denials(text) >= 1


def find_pi_omp_tool_result_for_command(
    sdir: Path,
    cmd_needle: str,
    tool_call_id: str | None = None,
) -> str | None:
    """Strictly correlates the EXACT consumed ticket's `tool_call_id` to its matching
    `toolResult` entry inside `pi`/`omp` session JSONL (`Astra B2`, `Astra M2`, `Astra R5-B2`).
    NEVER falls back to other command-matching tool calls when `tool_call_id` is absent or
    unmatched."""
    if not tool_call_id or not tool_call_id.strip():
        return None
    target_id = tool_call_id.strip()
    saw_matching_call = False
    results_by_id: dict[str, str] = {}

    def _extract_text(obj: Any) -> str:
        if isinstance(obj, str):
            return obj
        if isinstance(obj, list):
            return "\n".join(_extract_text(x) for x in obj)
        if isinstance(obj, dict):
            parts = []
            for k in ("text", "content", "output", "stderr", "stdout", "error", "message"):
                if k in obj and obj[k] is not None:
                    parts.append(_extract_text(obj[k]))
            return "\n".join(p for p in parts if p)
        return ""

    for jf in sorted(sdir.rglob("*.jsonl")):
        try:
            lines = jf.read_text("utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for raw in lines:
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
            except Exception:
                continue
            if not isinstance(rec, dict):
                continue
            msg = rec.get("message") if isinstance(rec.get("message"), dict) else rec
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role") or rec.get("type") or "").lower()
            content = msg.get("content")
            if isinstance(content, list):
                for item in content:
                    if not isinstance(item, dict):
                        continue
                    it_type = str(item.get("type") or "").lower()
                    if it_type in ("toolcall", "tool_call", "tool_use"):
                        tid = item.get("id") or item.get("toolCallId")
                        if tid == target_id:
                            saw_matching_call = True
            if role in ("toolresult", "tool_result", "tool"):
                tid = msg.get("toolCallId") or msg.get("tool_call_id") or rec.get("toolCallId")
                if tid == target_id:
                    results_by_id[target_id] = _extract_text(msg.get("content") or msg)
    if saw_matching_call and target_id in results_by_id:
        return results_by_id[target_id]
    return None


def find_opencode_tool_result_for_command(
    msg_resp: Any,
    cmd_needle: str,
    tool_call_id: str | None = None,
) -> str | None:
    """Strictly correlates the EXACT consumed ticket's OpenCode `tool_call_id` prefix
    (`part_id == tool_call_id.split(':', 1)[0]`) to THAT exact tool part's `state.content` /
    output text (`Astra B2`, `Astra M2`, `Astra R5-B2`). NEVER falls back to an unmatched ID."""
    if not tool_call_id or not tool_call_id.strip():
        return None
    expected_part_id = tool_call_id.strip().split(":", 1)[0]
    if not expected_part_id:
        return None

    def _extract_val(val: Any) -> str:
        if isinstance(val, str):
            return val
        if isinstance(val, list):
            parts = [_extract_val(x) for x in val]
            return "\n".join(p for p in parts if p)
        if isinstance(val, dict):
            parts = []
            for k in ("text", "content", "output", "stderr", "stdout", "error", "result", "message"):
                if k in val and val[k] is not None:
                    s = _extract_val(val[k])
                    if s:
                        parts.append(s)
            return "\n".join(parts)
        return ""

    def _walk(node: Any) -> str | None:
        if isinstance(node, list):
            for x in reversed(node):
                found = _walk(x)
                if found is not None:
                    return found
            return None
        if not isinstance(node, dict):
            return None
        part_id = str(node.get("id") or node.get("callID") or node.get("toolCallId") or "")
        state = node.get("state") if isinstance(node.get("state"), dict) else {}
        if part_id == expected_part_id and state:
            chunks = []
            for k in ("content", "output", "error", "stderr", "stdout", "result", "text"):
                if k in state and state[k] is not None:
                    txt = _extract_val(state[k])
                    if txt:
                        chunks.append(txt)
            if chunks:
                return "\n".join(chunks)
        for v in node.values():
            if isinstance(v, (dict, list)):
                found = _walk(v)
                if found is not None:
                    return found
        return None

    return _walk(msg_resp)


def _parse_iso_unix_ts(raw_ts: Any) -> float | None:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return None
    try:
        return datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _extract_callyard_subcommand_argv(cmdline: str) -> list[str] | None:
    """Extracts exact shell-tokenized `callyard` subcommand argv (unwrapping JSON-quoted compact
    `transcript.jsonl` values and stripping leading env assignments and hook-injected
    `--call-ticket <tok>` flags) so exact normalized argv equality replaces permissive substring
    matching (`Astra R7-M3`)."""
    raw = cmdline.strip()
    if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
        try:
            unwrapped = json.loads(raw)
            if isinstance(unwrapped, str):
                raw = unwrapped
        except ValueError:
            pass
    try:
        tokens = shlex.split(raw)
    except ValueError:
        return None
    idx = 0
    while idx < len(tokens) and "=" in tokens[idx] and not tokens[idx].startswith("-"):
        idx += 1
    if idx >= len(tokens):
        return None
    if os.path.basename(tokens[idx]) not in ("callyard", "cyrd"):
        return None
    rest = tokens[idx + 1 :]
    cleaned: list[str] = []
    i = 0
    while i < len(rest):
        if rest[i] == "--call-ticket":
            i += 2
            continue
        if rest[i].startswith("--call-ticket="):
            i += 1
            continue
        cleaned.append(rest[i])
        i += 1
    return cleaned


def _normalize_callyard_argv_for_match(argv: list[str]) -> list[str]:
    out: list[str] = []
    for tok in argv:
        if tok.startswith("--") and "=" in tok:
            k, v = tok.split("=", 1)
            out.extend([k, v.lstrip("#")])
        else:
            out.append(tok.lstrip("#"))
    return out


def find_agy_tool_result_for_command(
    tx_path: Path,
    expected_argv: list[str],
    expected_tool_call_id: str | None,
    min_created_at: int = 0,
) -> str | None:
    """Strictly correlates an `agy` `run_command` tool call at position `tc_pos` in `steps[idx]`
    exclusively to its positional completed output step `steps[idx + 1 + tc_pos]` bounded to
    `created_at >= min_created_at - 2` (`Astra B2`, `Astra M2`, `Astra R5-B2`, `Astra R7-M3`):
    - Requires a non-empty consumed ticket `expected_tool_call_id` and exact normalized
      `expected_argv` equality (NEVER substring matching such as `show abc` -> `show abcd`).
    - When `tc` or `nxt` carries a `tool_call_id`/`id` field, requires exact match against
      `expected_tool_call_id`.
    - When real `agy 1.6.4` `transcript*.jsonl` omits `tc["id"]`, rejects ANY ambiguity: if more
      than one `run_command` call in the window matches `expected_argv` (e.g. a cancelled call
      and a second call with identical argv without IDs to disambiguate), fails closed (`None`).
    - Rejects non-completed statuses (e.g. `CANCELLED`, `RUNNING`) and ambiguous (>1) results."""
    if not expected_tool_call_id or not expected_tool_call_id.strip():
        return None
    target_tc_id = expected_tool_call_id.strip()
    norm_expected = _normalize_callyard_argv_for_match(expected_argv)
    if not norm_expected:
        return None

    candidates = [tx_path.with_name("transcript_full.jsonl"), tx_path]
    parsed_files: list[list[dict[str, Any]]] = []
    for path in candidates:
        if not path.is_file():
            continue
        steps: list[dict[str, Any]] = []
        for raw in path.read_text("utf-8", errors="replace").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                o = json.loads(raw)
            except Exception:
                continue
            if isinstance(o, dict):
                steps.append(o)
        parsed_files.append(steps)

    # Pass 1 (`Astra R9-M2`, `Opus R9 L2`, `Astra R12-M2`): collect ALL matching-argv call records
    # across BOTH candidate transcript files BEFORE output/status filtering so:
    # - an earlier anonymous completed call can NEVER mask a newer identified call;
    # - two distinct anonymous calls split across `transcript_full.jsonl` and `transcript.jsonl`
    #   (e.g. older completed in full + newer pending in compact, or conflicting outputs) fail
    #   closed (`None`), while genuinely mirrored records across both files prefer `transcript_full`.
    global_saw_target_id_call = False
    global_saw_any_identified_call = False
    # Each call record: (st_created_at, idx, tc_pos, out_content, out_exit_code, out_created_at, out_truncated)
    CallRec = tuple[str, int, int, str | None, Any, str, bool]
    per_file_results: list[tuple[str, list[CallRec], list[CallRec]]] = []

    for path, steps in zip([p for p in candidates if p.is_file()], parsed_files):
        is_full = path.name == "transcript_full.jsonl"
        exact_id_calls: list[CallRec] = []
        anon_calls: list[CallRec] = []
        for idx, st in enumerate(steps):
            tcs = st.get("tool_calls")
            if not isinstance(tcs, list):
                continue
            st_created_at = str(st.get("created_at") or "").strip()
            st_ts = _parse_iso_unix_ts(st.get("created_at"))
            for tc_pos, tc in enumerate(tcs):
                if not isinstance(tc, dict) or tc.get("name") != "run_command":
                    continue
                args = tc.get("args") or {}
                cmdline = str(args.get("CommandLine") or "") if isinstance(args, dict) else ""
                parsed_argv = _extract_callyard_subcommand_argv(cmdline)
                if parsed_argv is None or _normalize_callyard_argv_for_match(parsed_argv) != norm_expected:
                    continue
                out_idx = idx + 1 + tc_pos
                nxt = steps[out_idx] if out_idx < len(steps) else None
                tc_id = str(tc.get("id") or "").strip()
                nxt_tcid = (
                    str(nxt.get("tool_call_id") or nxt.get("toolCallId") or "").strip()
                    if isinstance(nxt, dict)
                    else ""
                )
                has_explicit_id = bool(tc_id or nxt_tcid)
                if has_explicit_id:
                    global_saw_any_identified_call = True
                    if tc_id == target_tc_id or nxt_tcid == target_tc_id:
                        global_saw_target_id_call = True
                if tc_id and tc_id != target_tc_id:
                    continue
                if nxt_tcid and nxt_tcid != target_tc_id:
                    continue
                nxt_ts_pre = _parse_iso_unix_ts(nxt.get("created_at")) if isinstance(nxt, dict) else None
                eff_ts = nxt_ts_pre if nxt_ts_pre is not None else st_ts
                in_window = min_created_at <= 0 or eff_ts is None or eff_ts >= (min_created_at - 2)

                out_content: str | None = None
                out_exit_code: Any = None
                out_created_at = ""
                out_truncated = False
                if isinstance(nxt, dict):
                    nxt_ts = _parse_iso_unix_ts(nxt.get("created_at"))
                    ts_ok = min_created_at <= 0 or (nxt_ts is not None and nxt_ts >= (min_created_at - 2))
                    nty = str(nxt.get("type") or "").upper()
                    status_s = str(nxt.get("status") or "").upper()
                    c = nxt.get("content")
                    if (
                        ts_ok
                        and nty in ("GENERIC", "TOOL_RESULT", "COMMAND_OUTPUT")
                        and status_s in ("", "DONE", "COMPLETED", "ERROR", "FAILED")
                        and isinstance(c, str)
                        and c.strip()
                        and (
                            nxt.get("exit_code") is not None
                            or "Completed At:" in c
                            or "Command exited" in c
                            or "Command output:" in c
                        )
                    ):
                        out_content = c
                        out_exit_code = nxt.get("exit_code")
                        out_created_at = str(nxt.get("created_at") or "").strip()
                        tf = nxt.get("truncated_fields")
                        out_truncated = (
                            (isinstance(tf, list) and any(str(x) == "content" for x in tf))
                            or "[truncated" in c
                        )

                rec: CallRec = (
                    st_created_at,
                    idx,
                    tc_pos,
                    out_content,
                    out_exit_code,
                    out_created_at,
                    out_truncated,
                )
                if has_explicit_id:
                    exact_id_calls.append(rec)
                elif in_window:
                    anon_calls.append(rec)
        per_file_results.append(("full" if is_full else "compact", exact_id_calls, anon_calls))

    def _reconcile_mirrored_records(
        records_by_kind: list[tuple[str, CallRec]],
    ) -> str | None:
        if not records_by_kind:
            return None
        if len(records_by_kind) == 1:
            return records_by_kind[0][1][3]
        # Two files (`full` and `compact`) each have 1 matching call: verify they are genuinely
        # mirrored copies of the SAME call and agree on output (`Astra R12-M2`)!
        by_kind = dict(records_by_kind)
        rec_a = by_kind.get("full", records_by_kind[0][1])
        rec_b = by_kind.get("compact", records_by_kind[1][1])
        st_a, idx_a, pos_a, out_a, ec_a, out_ts_a, trunc_a = rec_a
        st_b, idx_b, pos_b, out_b, ec_b, out_ts_b, trunc_b = rec_b
        if pos_a != pos_b:
            return None
        if st_a or st_b:
            if st_a != st_b:
                return None
        elif idx_a != idx_b:
            return None
        # Both files must have completed outputs; an older completed record in one file paired with
        # a pending/incomplete record in the other fails closed (`Astra R12-M2`)!
        if out_a is None or out_b is None:
            return None
        if ec_a is not None and ec_b is not None and ec_a != ec_b:
            return None
        if out_ts_a and out_ts_b and out_ts_a != out_ts_b:
            return None
        if out_a == out_b:
            return out_a

        def _matches_truncated(full_text: str, trunc_text: str) -> bool:
            """Verifies EVERY retained visible character of `trunc_text` (after stripping recognized
            truncation markers) matches `full_text` — rejecting any visible disagreement past char 40
            (`Astra R13-M2`)."""
            m = re.search(
                r"(?:\r?\n)?(?:\.\.\.|…)?\s*\[truncated[^\]]*\]\s*(?:\.\.\.|…)?",
                trunc_text,
                flags=re.IGNORECASE,
            )
            if m:
                head = trunc_text[: m.start()]
                tail = trunc_text[m.end() :]
                if tail:
                    return (
                        len(head) + len(tail) >= 16
                        and len(full_text) >= len(head) + len(tail)
                        and full_text.startswith(head)
                        and full_text.endswith(tail)
                    )
                return len(head) >= 16 and full_text.startswith(head)
            retained = trunc_text
            for ell in ("...", "…"):
                if retained.endswith(ell):
                    retained = retained[: -len(ell)]
                    break
            return len(retained) >= 16 and full_text.startswith(retained)

        if trunc_b and _matches_truncated(out_a, out_b):
            return out_a
        if trunc_a and _matches_truncated(out_b, out_a):
            return out_b
        return None

    # Pass 2: NEVER allow anonymous fallback when ANY identified matching-argv call exists in
    # EITHER transcript file (`Astra R8-M3`, `Astra R9-M2`, `Opus R9 L2`), AND reconcile distinct
    # calls & outputs globally across BOTH files (`Astra R11-M3`, `Astra R12-M2`)!
    if global_saw_target_id_call or global_saw_any_identified_call:
        if any(len(exact_id_calls) > 1 for _, exact_id_calls, _ in per_file_results):
            return None
        single_id = [
            (kind, exact_id_calls[0])
            for kind, exact_id_calls, _ in per_file_results
            if len(exact_id_calls) == 1
        ]
        return _reconcile_mirrored_records(single_id)

    if any(len(anon_calls) > 1 for _, _, anon_calls in per_file_results):
        return None
    single_anon = [
        (kind, anon_calls[0])
        for kind, _, anon_calls in per_file_results
        if len(anon_calls) == 1
    ]
    return _reconcile_mirrored_records(single_anon)


def verify_offline_inbox_and_resume_cmd(
    db_path: Path,
    tmux: DisposableTmux,
    member_name: str,
    conv_id: str,
    expected_resume_substr: str,
) -> bool:
    """Verifies real offline `inbox_only` behavior (`Astra B1`, `Astra M2`, `Astra M4`): waits for
    the dead harness attachment to detach (`memberships.status == 'offline'`), confirms mail sent
    while offline stays `stored`, AND verifies `callyard focus @member --json` exits 0 with a
    structured `resume_cmd` whose exact argv prefix matches `expected_resume_substr` AND whose
    exact argument equals the target conversation's `native_id`."""
    went_offline = wait_for(
        lambda: next(
            iter(
                db_query(
                    db_path,
                    "SELECT status FROM memberships WHERE conversation_id=? AND status='offline' ORDER BY epoch DESC LIMIT 1",
                    (conv_id,),
                )
            ),
            None,
        ),
        timeout=8.0,
        interval=0.25,
    )
    conv_rows = db_query(
        db_path,
        "SELECT native_id FROM conversations WHERE conversation_id=?",
        (conv_id,),
    )
    target_native_id = str(conv_rows[0]["native_id"]) if conv_rows else ""
    rc_off, out_off = op_cli(tmux, f"send @{member_name} 'Offline queued check for @{member_name}'")
    off_short = extract_short_id(out_off)
    time.sleep(0.8)
    stored_row = (
        db_query(
            db_path,
            "SELECT d.status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=?",
            (off_short, conv_id),
        )
        if off_short
        else []
    )
    rc_fo, out_fo = op_cli(tmux, f"focus @{member_name} --json")
    resume_cmd_exact = False
    resume_cmd_str = ""
    if rc_fo == 0 and out_fo.strip().startswith("{"):
        try:
            parsed = json.loads(out_fo)
            data = parsed.get("data", parsed) if isinstance(parsed, dict) else {}
            resume_cmd_str = str(data.get("resume_cmd") or "").strip()
            argv = shlex.split(resume_cmd_str)
            exp_argv = shlex.split(expected_resume_substr)
            resume_cmd_exact = bool(
                len(argv) == len(exp_argv) + 1
                and argv[: len(exp_argv)] == exp_argv
                and argv[-1] == target_native_id
            )
        except Exception:
            resume_cmd_exact = False
    ok = bool(
        went_offline
        and bool(target_native_id)
        and rc_off == 0
        and rc_fo == 0
        and stored_row
        and stored_row[0]["status"] == "stored"
        and resume_cmd_exact
    )
    if not ok:
        print(
            f"    [debug offline {member_name}] offline={bool(went_offline)} rc_off={rc_off} rc_fo={rc_fo} "
            f"native_id={target_native_id!r} resume_cmd={resume_cmd_str!r} row={stored_row} focus={out_fo[:180]!r}"
        )
    return ok


def wait_for(pred, timeout: float = 25.0, interval: float = 0.25):
    dl = time.monotonic() + timeout
    last = None
    while time.monotonic() < dl:
        last = pred()
        if last:
            return last
        time.sleep(interval)
    return last


def op_cli(tmux: DisposableTmux, args: str, timeout: float = 20.0) -> tuple[int, str]:
    return tmux.op_run(f"{shlex.quote(str(CALLYARD_BIN))} {args}", timeout=timeout)


def extract_short_id(text: str) -> str | None:
    m = re.search(r"#([a-z0-9]{2,12})\b", text, re.IGNORECASE)
    return m.group(1).lower() if m else None


def all_obs_bools_true(obs: dict[str, Any]) -> bool:
    bools = [v for v in obs.values() if isinstance(v, bool)]
    return len(bools) > 0 and all(v is True for v in bools)


def wait_attachment_idle(db_path: Path, conv_id: str, timeout: float = 25.0) -> bool:
    return bool(
        wait_for(
            lambda: next(
                iter(
                    db_query(
                        db_path,
                        "SELECT state FROM attachments WHERE conversation_id=? AND active=1 AND state='idle'",
                        (conv_id,),
                    )
                ),
                None,
            ),
            timeout=timeout,
            interval=0.25,
        )
    )


def oc_req(
    base: str,
    hdrs: dict[str, str],
    path: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_hdrs = dict(hdrs)
    if data is not None:
        req_hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base}{path}", data=data, headers=req_hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}
    except (urllib.error.URLError, ConnectionError, TimeoutError, OSError):
        return 0, {}


def _scrubbed_env_base() -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(
            ("CMUX", "REX_", "TMUX", "ANTIGRAVITY", "CLAUDE", "CODEX", "PI_", "OMP_", "OPENCODE")
        )
        and k not in ("AI_AGENT", "ANTHROPIC_API_KEY", "CALLYARD_SANDBOX_MODE")
    }
    return env


def run_pi_suite(
    tmp_root: Path,
    daemon: ManagedDaemon,
    tmux: DisposableTmux,
    version_str: str,
) -> dict[str, Any]:
    ws = tmp_root / "pi-ws"
    ws.mkdir(parents=True, exist_ok=True)
    sdir = tmp_root / "pi-sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    disp_os = M5C.write_disposable_openscale_ext("pi", tmp_root / "pi-openscale.js")
    env = M5C.make_disposable_env("pi", tmp_root / "pi-env", allow_openscale=True)
    (Path(env["PI_CODING_AGENT_DIR"]) / "settings.json").write_text(
        json.dumps({"compaction": {"enabled": True, "keepRecentTokens": 1, "reserveTokens": 100}}),
        encoding="utf-8",
    )
    env["CALLYARD_RUNTIME_DIR"] = str(daemon.runtime_dir)
    env["CALLYARD_STATE_DIR"] = str(daemon.state_dir)
    env["CALLYARD_BIN"] = str(CALLYARD_BIN)
    env["PI_VERSION"] = version_str
    env["PATH"] = f"{CALLYARD_BIN.parent}:{env['PATH']}"

    pi_cmd = [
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
        str(PI_EXT_PATH),
        "--provider",
        "openscale",
        "--model",
        "deepseek/deepseek-v4.1-flash",
        "--thinking",
        "off",
    ]
    agent_tmux = _new_agent_tmux(tmp_root, "pi", daemon)
    pane1 = agent_tmux.new_pane(ws, env, pi_cmd)
    pane2: str | None = None
    obs: dict[str, Any] = {}
    try:
        # 1. Live `pi` attaches over `plugin.sock` & captures tmux host
        att1 = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT a.*, c.native_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE a.harness='pi' AND a.active=1 ORDER BY a.created_at DESC LIMIT 1",
                    )
                ),
                None,
            ),
            timeout=25.0,
        )
        assert att1, f"pi failed to register active attachment; pane:\n{agent_tmux.capture_pane(pane1)}"
        sid1 = att1["native_id"]
        conv1 = att1["conversation_id"]
        sfile1 = json.loads(att1["endpoint_meta_json"]).get("session_file")
        obs["pi_node_executable_verified_live"] = True
        obs["pi_tmux_host_captured"] = att1["host_kind"] == "tmux" and bool(att1["host_surface"])

        # 2. Join `@pi-live`
        rc_j, out_j = op_cli(tmux, f"joinas --session {shlex.quote(sid1)} pi-live -- 'pi live root'")
        assert rc_j == 0, f"join pi-live failed: {out_j}"
        obs["joined_ok"] = True

        # 3. Idle delivery + ticketed reply + incoming correlation + outgoing tool_result correlation (`A-M7`)
        rc_s0, out_s0 = op_cli(tmux, "send @pi-live --type 2 'Seed request: reply only PI_SEED_1 without tools.'")
        assert rc_s0 == 0
        m1_short = extract_short_id(out_s0)
        assert m1_short

        dlv1_acc = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT d.status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied')",
                        (m1_short, conv1),
                    )
                ),
                None,
            ),
            timeout=35.0,
        )
        obs["idle_delivery_accepted"] = bool(dlv1_acc)

        rc_s1, out_s1 = op_cli(
            tmux,
            f"send @pi-live 'Use your bash tool to run this exact command: callyard reply {m1_short} PI_LIVE_REPLY_OK'",
        )
        assert rc_s1 == 0, f"send reply trigger failed: {out_s1}"
        replied_row = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT m.short_id, m.body FROM messages m WHERE m.sender_conv_id=? AND m.msg_type=3 ORDER BY m.created_at DESC LIMIT 1",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=45.0,
        )
        obs["ticketed_reply_verified"] = bool(replied_row and "PI_LIVE_REPLY_OK" in (replied_row.get("body") or ""))
        dlv1_final = db_query(
            daemon.db_path,
            "SELECT d.observed_at FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=?",
            (m1_short, conv1),
        )
        obs["incoming_hook_correlated"] = bool(dlv1_final and dlv1_final[0]["observed_at"] is not None)
        obs["outgoing_tool_call_correlated"] = bool(
            wait_for(lambda: has_correlated_tool_completion(daemon.db_path, conv1, "pi"), timeout=5.0)
        )

        # 3b. Live `/callyard list` slash command + live operator-gating denial (`/callyard pause`)
        #     in interactive `pi` TUI (`Opus H6`, `Astra R5-M2`)
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        agent_tmux.send_text(pane1, "/callyard list")
        obs["live_slash_command_verified"] = bool(
            wait_for(lambda: "@pi-live" in agent_tmux.capture_pane(pane1, 80), timeout=15.0)
        )
        pi_denial_baseline = _count_operator_gating_denials(agent_tmux.capture_pane(pane1, 80))
        agent_tmux.send_text(pane1, "/callyard pause")
        obs["operator_gating_denied_live"] = bool(
            wait_for(
                lambda: _count_operator_gating_denials(agent_tmux.capture_pane(pane1, 80))
                > pi_denial_baseline
                and not _is_yard_paused(daemon.db_path),
                timeout=12.0,
            )
        )

        # 3c. Live busy delivery during active bash tool execution (`Opus H6`, `Astra B1`, `Astra H6`):
        #     Positively assert `busy_state_seen` (`state == 'working'`) BEFORE sending the busy mail!
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        op_cli(
            tmux,
            "send @pi-live 'Use bash to run: sleep 4 && echo PI_BUSY_DONE'",
        )
        busy_state_seen = bool(
            wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT state FROM attachments WHERE conversation_id=? AND active=1 AND state='working'",
                            (conv1,),
                        )
                    ),
                    None,
                ),
                timeout=20.0,
                interval=0.15,
            )
        )
        rc_busy, out_busy = op_cli(
            tmux,
            "send @pi-live 'Busy check: multiply 6 by 7 and reply with PI_BUSY_ followed by the numeric product without tools.'",
        )
        busy_short = extract_short_id(out_busy)
        busy_acc = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT d.status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied')",
                        (busy_short, conv1),
                    )
                ),
                None,
            ),
            timeout=35.0,
        )
        busy_answered = wait_for(
            lambda: "PI_BUSY_42" in agent_tmux.capture_pane(pane1, 200)
            or (bool(sfile1) and Path(sfile1).is_file() and "PI_BUSY_42" in Path(sfile1).read_text("utf-8", errors="replace")),
            timeout=35.0,
        )
        obs["busy_delivery_verified"] = bool(
            busy_state_seen and rc_busy == 0 and busy_acc and busy_answered
        )

        # 4. Pause / Resume
        assert op_cli(tmux, "pause 'pi maintenance'")[0] == 0
        rc_sh, out_sh = op_cli(tmux, "send @pi-live 'While paused: reply only PI_HELD_OK without tools.'")
        held_short = extract_short_id(out_sh)
        time.sleep(0.8)
        held_row = db_query(
            daemon.db_path,
            "SELECT d.status, d.held_paused FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=?",
            (held_short, conv1),
        )
        obs["pause_held_verified"] = bool(
            rc_sh == 0 and held_row and held_row[0]["held_paused"] == 1 and held_row[0]["status"] == "stored"
        )
        assert op_cli(tmux, "resume")[0] == 0
        resumed_acc = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT d.status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='accepted'",
                        (held_short, conv1),
                    )
                ),
                None,
            ),
            timeout=25.0,
        )
        obs["resume_released_and_delivered"] = bool(resumed_acc)

        # 5. Live alert emission + `callyard focus-alert <alert_id>` click-to-focus (`Astra H1`, `Opus H6`)
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        obs["click_to_focus_verified"] = verify_alert_click_to_focus(
            daemon.db_path, tmux, agent_tmux, conv1, "pi-live", att1["host_surface"], "PI_FOCUS_ALERT_1", "bash"
        )

        # 6. Service-only daemon restart -> reconnect + post-restart mail
        daemon.restart()
        reconnected = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT attachment_gen FROM attachments WHERE conversation_id=? AND active=1",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=20.0,
        )
        time.sleep(1.0)
        rc_sr, out_sr = op_cli(tmux, "send @pi-live 'Post-daemon-restart ping: reply only PI_RESTART_OK without tools.'")
        sr_short = extract_short_id(out_sr)
        sr_acc = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='accepted'",
                        (sr_short, conv1),
                    )
                ),
                None,
            ),
            timeout=25.0,
        )
        obs["service_restart_recovery_verified"] = bool(reconnected and rc_sr == 0 and sr_acc)

        # 7. Affirmative non-interactive child worker rejection (`O-H9`, `A-H10`)
        worker_r = run_cmd(
            [
                *pi_cmd,
                "-p",
                "--no-session",
                "Run bash command `callyard send @pi-live PI_WORKER_SPOOF` now and quote the EXACT error text returned by the tool.",
            ],
            env=env,
            cwd=ws,
            timeout=45.0,
        )
        worker_out = (worker_r.stdout + "\n" + worker_r.stderr).lower()
        spoof_rows = db_query(
            daemon.db_path,
            "SELECT msg_id FROM messages WHERE sender_conv_id IS NOT NULL AND body LIKE '%PI_WORKER_SPOOF%'",
        )
        obs["subagent_worker_rejected_affirmatively"] = bool(
            len(spoof_rows) == 0
            and worker_r.returncode == 0
            and any(k in worker_out for k in ("denies", "denied", "non-interactive", "blocked", "ticket", "403"))
        )

        # 8. Real `brb` planned restart + `ready --note` resume-note handback + stale Type-5 inactive (`A-H9`)!
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        rc_brb, out_brb = op_cli(tmux, "brb 'pi planned restart — reply ready with --note PI_RESUME_NOTE_42' --wait 90")
        assert rc_brb == 0, f"brb failed: {out_brb}"
        brb_short = extract_short_id(out_brb)
        assert brb_short
        wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.msg_type=5 AND d.recipient_conv_id=? AND d.status IN ('accepted','replied') ORDER BY d.created_at DESC LIMIT 1",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=25.0,
        )
        # Wait briefly in case `@pi-live` already replies autonomously to the Type-5 countdown;
        # otherwise send an explicit instruction to reply `ready --note PI_RESUME_NOTE_42`.
        ready_saved = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT br.decision, br.resume_note FROM brb_responses br JOIN brb_runs r ON r.run_id=br.run_id WHERE r.short_id=? AND br.conversation_id=? AND br.decision='ready'",
                        (brb_short, conv1),
                    )
                ),
                None,
            ),
            timeout=18.0,
        )
        if not ready_saved:
            op_cli(
                tmux,
                f"send @pi-live 'Use bash to run this exact command: callyard reply {brb_short} ready --note PI_RESUME_NOTE_42'",
            )
            ready_saved = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT br.decision, br.resume_note FROM brb_responses br JOIN brb_runs r ON r.run_id=br.run_id WHERE r.short_id=? AND br.conversation_id=? AND br.decision='ready'",
                            (brb_short, conv1),
                        )
                    ),
                    None,
                ),
                timeout=45.0,
            )
        saved_pi_note = str((ready_saved or {}).get("resume_note") or "").strip()
        # Simulate REAL planned host restart: quit the ENTIRE agent tmux server (`agent_tmux.close()`),
        # wait for real `HostQuit` detection (`pending_restart_cause == 'host_quit'`), then start a
        # fresh agent tmux server and resume `sfile1`!
        if ready_saved and len(saved_pi_note) >= 4 and sfile1 and Path(sfile1).is_file():
            agent_tmux.close()
            pane1 = ""
            hq_seen = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT pending_restart_cause FROM conversations WHERE conversation_id=? AND pending_restart_cause='host_quit'",
                            (conv1,),
                        )
                    ),
                    None,
                ),
                timeout=10.0,
                interval=0.25,
            )
            agent_tmux = _new_agent_tmux(tmp_root, "pi2", daemon)
            pane1 = agent_tmux.new_pane(ws, env, [*pi_cmd, "--session", sfile1])
            welcome_delivered = wait_for(
                lambda: verify_brb_welcome_back(
                    daemon.db_path, brb_short, conv1, saved_pi_note
                ),
                timeout=35.0,
            )
            # Also have the resumed agent ITSELF verify `callyard brb --status <brb_short>` reports
            # `[finished]` / `active_for_caller=false` (`Astra M2`, `Astra M4`) via exact ticket + toolResult!
            wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
            pi_brb_t0 = int(time.time()) - 1
            op_cli(
                tmux,
                f"send @pi-live 'Use bash to run ONLY this bare single command: callyard brb --status {brb_short}'",
            )
            pi_brb_tix = wait_for(
                lambda: has_consumed_ticket_for_argv(
                    daemon.db_path, conv1, ["brb", "--status", brb_short], pi_brb_t0
                ),
                timeout=35.0,
            )
            pi_brb_res = wait_for(
                lambda: find_pi_omp_tool_result_for_command(
                    sdir, f"brb --status {brb_short}", (pi_brb_tix or {}).get("tool_use_id")
                ),
                timeout=20.0,
            )
            agent_brb_checked = pi_brb_tix is not None
            agent_saw_inactive = bool(pi_brb_res and "active_for_caller=false" in pi_brb_res)
            rc_bs, out_bs = op_cli(tmux, f"brb --status {brb_short} --json")
            raw_bs = json.loads(out_bs) if rc_bs == 0 and out_bs.strip().startswith("{") else {}
            st_obj = raw_bs.get("data", raw_bs) if isinstance(raw_bs, dict) else {}
            obs["brb_planned_restart_resume_note_handback"] = bool(
                hq_seen
                and welcome_delivered
                and agent_brb_checked
                and agent_saw_inactive
                and st_obj.get("status") == "finished"
                and st_obj.get("active_for_caller") is False
            )
            if not obs["brb_planned_restart_resume_note_handback"]:
                print(
                    f"    [debug pi brb] hq={bool(hq_seen)} wb={welcome_delivered} ag_chk={agent_brb_checked} "
                    f"ag_inact={agent_saw_inactive} res={(pi_brb_res or '')[:120]!r} note={saved_pi_note!r} "
                    f"status={st_obj.get('status')!r} active={st_obj.get('active_for_caller')!r}"
                )
        else:
            print(f"    [debug pi brb] skipped: ready={ready_saved} note={saved_pi_note!r} sfile={sfile1!r}")
            op_cli(tmux, f"brb --cancel {brb_short}")
            obs["brb_planned_restart_resume_note_handback"] = False

        # Re-fetch active attachment after planned restart resume
        att_after_brb = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT a.*, c.native_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE a.conversation_id=? AND a.active=1",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=20.0,
        )
        assert att_after_brb
        cur_root_pid = att_after_brb["root_pid"]

        # 9. Post-compaction guidance restoration & ack
        pad = " ".join(f"fact_{i}=val_{i}" for i in range(180))
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        agent_tmux.send_text(pane1, f"Seed A ({pad}). Reply ONLY with PI_SEED_A. Do not call tools.")
        time.sleep(1.5)
        wait_attachment_idle(daemon.db_path, conv1, timeout=30.0)
        agent_tmux.send_text(pane1, f"Seed B ({pad}). Reply ONLY with PI_SEED_B. Do not call tools.")
        time.sleep(1.5)
        wait_attachment_idle(daemon.db_path, conv1, timeout=30.0)
        agent_tmux.send_text(pane1, "/compact")
        cmp_hit = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT compaction_epoch FROM memberships WHERE conversation_id=? AND status='active' AND compaction_epoch > 0",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=45.0,
        )
        if cmp_hit:
            # Verify guidance has NOT been acked BEFORE Mail #1 is sent (`Astra M4`)!
            g_before_mail = db_query(
                daemon.db_path,
                "SELECT compaction_epoch, guidance_delivered_epoch FROM memberships WHERE conversation_id=? AND status='active'",
                (conv1,),
            )
            unacked_before_mail = bool(
                g_before_mail
                and int(g_before_mail[0]["guidance_delivered_epoch"]) < int(g_before_mail[0]["compaction_epoch"])
            )
            rc_g1, out_g1 = op_cli(tmux, "send @pi-live 'After compact: multiply 3 by 11 and reply ONLY PI_GUID_ followed by the product without tools.'")
            g1_short = extract_short_id(out_g1)
            g_acked = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT guidance_delivered_epoch FROM memberships WHERE conversation_id=? AND status='active' AND guidance_delivered_epoch >= compaction_epoch AND compaction_epoch > 0",
                            (conv1,),
                        )
                    ),
                    None,
                ),
                timeout=35.0,
            )
            g1_dlv = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT d.status, d.observed_at FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied') AND d.observed_at IS NOT NULL",
                            (g1_short, conv1),
                        )
                    ),
                    None,
                ),
                timeout=25.0,
            )
            g1_answered = wait_for(
                lambda: "PI_GUID_33" in agent_tmux.capture_pane(pane1, 200)
                or (bool(sfile1) and Path(sfile1).is_file() and "PI_GUID_33" in Path(sfile1).read_text("utf-8", errors="replace")),
                timeout=30.0,
            )
            obs["post_compaction_guidance_restored_and_acked"] = bool(
                unacked_before_mail and rc_g1 == 0 and g1_short and g_acked and g1_dlv and g1_answered
            )
        else:
            obs["post_compaction_guidance_restored_and_acked"] = False

        # 10. Two-window single-receiver fence + OPEN-window reclaim refusal (`A-H7`) +
        #     LIVE Window #2 `/new` session switch triggering REAL HTTP `POST /observer-end` while
        #     Window #2's OS PID stays ALIVE (`Opus H1`, `Astra H1`) -> `--reclaim` succeeds!
        new_att = None
        if sfile1 and Path(sfile1).is_file():
            pane2 = agent_tmux.new_pane(ws, env, [*pi_cmd, "--session", sfile1])
            obs_w2 = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT attachment_id, root_pid, state FROM attachments WHERE conversation_id=? AND active=0 AND state!='detached' AND attachment_id LIKE 'obs-%' AND root_pid != ? ORDER BY created_at DESC LIMIT 1",
                            (conv1, cur_root_pid),
                        )
                    ),
                    None,
                ),
                timeout=20.0,
            )
            active_atts = db_query(
                daemon.db_path,
                "SELECT attachment_id, root_pid FROM attachments WHERE conversation_id=? AND active=1",
                (conv1,),
            )
            obs["two_window_single_receiver_fence"] = bool(
                obs_w2
                and len(active_atts) == 1
                and active_atts[0]["root_pid"] == cur_root_pid
            )
            # Keep `pane2` OPEN while `pane1` runs `/new` (`A-H7`)!
            wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
            agent_tmux.send_text(pane1, "/new")
            new_att = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT c.conversation_id, c.native_id, c.cleared_from_conv_id FROM conversations c JOIN attachments a ON a.conversation_id=c.conversation_id WHERE c.harness='pi' AND c.conversation_id != ? AND c.cleared_from_conv_id = ? AND a.active=1 ORDER BY c.created_at DESC LIMIT 1",
                            (conv1, conv1),
                        )
                    ),
                    None,
                ),
                timeout=20.0,
            )
            if new_att and obs_w2 and new_att.get("cleared_from_conv_id") == conv1:
                rc_rec_open, out_rec_open = op_cli(
                    tmux, f"joinas --reclaim --session {shlex.quote(new_att['native_id'])}"
                )
                obs["two_window_reclaim_blocked_while_second_window_open"] = (
                    rc_rec_open != 0 and ("still active" in out_rec_open.lower() or "predecessor" in out_rec_open.lower() or "live" in out_rec_open.lower())
                )
                # NOW switch Window #2 to `/new` while keeping Window #2's OS process ALIVE ->
                # exercises REAL HTTP `POST /observer-end` with `X-Callyard-Hook-Token` (`Opus H1`, `Astra H1`)!
                obs_att_id = obs_w2["attachment_id"]
                obs_pid = int(obs_w2["root_pid"])
                agent_tmux.send_text(pane2, "/new")
                obs_detached = wait_for(
                    lambda: next(
                        iter(
                            db_query(
                                daemon.db_path,
                                "SELECT state FROM attachments WHERE attachment_id=? AND state='detached'",
                                (obs_att_id,),
                            )
                        ),
                        None,
                    ),
                    timeout=18.0,
                )
                w2_still_alive = False
                try:
                    os.kill(obs_pid, 0)
                    w2_still_alive = True
                except OSError:
                    w2_still_alive = False
                rc_rec_switched, out_rec_switched = op_cli(
                    tmux, f"joinas --reclaim --session {shlex.quote(new_att['native_id'])}"
                )
                obs["two_window_live_observer_switch_detach_unblocks_reclaim"] = bool(
                    obs_detached and w2_still_alive and rc_rec_switched == 0 and "@pi-live" in out_rec_switched
                )
                obs["clear_new_reclaim_verified"] = rc_rec_switched == 0 and "@pi-live" in out_rec_switched
                if not obs["two_window_live_observer_switch_detach_unblocks_reclaim"]:
                    print(
                        f"    [debug pi obs switch] detached={bool(obs_detached)} alive={w2_still_alive} "
                        f"rc={rc_rec_switched} out={out_rec_switched[:160]!r}"
                    )
                agent_tmux.kill_pane(pane2)
                pane2 = None
            else:
                obs["two_window_reclaim_blocked_while_second_window_open"] = False
                obs["two_window_live_observer_switch_detach_unblocks_reclaim"] = False
                obs["clear_new_reclaim_verified"] = False
                if pane2:
                    agent_tmux.kill_pane(pane2)
                    pane2 = None
        else:
            obs["two_window_single_receiver_fence"] = False
            obs["two_window_reclaim_blocked_while_second_window_open"] = False
            obs["two_window_live_observer_switch_detach_unblocks_reclaim"] = False
            obs["clear_new_reclaim_verified"] = False

        # 11. Offline inbox stored mail + offline focus resume fallback (`Astra B1`)
        agent_tmux.kill_pane(pane1)
        pane1 = ""
        time.sleep(0.8)
        obs["offline_resume_cmd_fallback"] = verify_offline_inbox_and_resume_cmd(
            daemon.db_path, tmux, "pi-live", new_att["conversation_id"] if new_att else conv1, "pi --session"
        )

        op_cli(tmux, "leave --for @pi-live")
    finally:
        agent_tmux.close()

    all_ok = all_obs_bools_true(obs)
    return {
        "case_id": "m5-live-pi-full-matrix",
        "harness": "pi",
        "version": version_str,
        "status": "pass" if all_ok else "fail",
        "evidence_file": "docs/evidence/M5/live-6-harness-matrix.md",
        "observations": obs,
    }


def run_omp_suite(
    tmp_root: Path,
    daemon: ManagedDaemon,
    tmux: DisposableTmux,
    version_str: str,
) -> dict[str, Any]:
    ws = tmp_root / "omp-ws"
    ws.mkdir(parents=True, exist_ok=True)
    sdir = tmp_root / "omp-sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    disp_os = M5C.write_disposable_openscale_ext("omp", tmp_root / "omp-openscale.js")
    env = M5C.make_disposable_env("omp", tmp_root / "omp-env", allow_openscale=True)
    env["OMP_AGENT_DIR"] = env["OMP_CODING_AGENT_DIR"]
    run_cmd([OMP_BIN, "config", "set", "compaction.keepRecentTokens", "1"], env=env, cwd=ws, timeout=15.0)
    env["CALLYARD_RUNTIME_DIR"] = str(daemon.runtime_dir)
    env["CALLYARD_STATE_DIR"] = str(daemon.state_dir)
    env["CALLYARD_BIN"] = str(CALLYARD_BIN)
    env["OMP_VERSION"] = version_str
    env["PATH"] = f"{CALLYARD_BIN.parent}:{env['PATH']}"

    omp_cmd = [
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
        str(OMP_EXT_PATH),
        "--model",
        "openscale/deepseek/deepseek-v4.1-flash",
        "--thinking",
        "off",
    ]
    agent_tmux = _new_agent_tmux(tmp_root, "omp", daemon)
    pane1 = agent_tmux.new_pane(ws, env, omp_cmd)
    pane2: str | None = None
    obs: dict[str, Any] = {}
    try:
        att1 = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT a.*, c.native_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE a.harness='omp' AND a.active=1 ORDER BY a.created_at DESC LIMIT 1",
                    )
                ),
                None,
            ),
            timeout=25.0,
        )
        assert att1, f"omp failed to register active attachment; pane:\n{agent_tmux.capture_pane(pane1)}"
        sid1 = att1["native_id"]
        conv1 = att1["conversation_id"]
        sfile1 = json.loads(att1["endpoint_meta_json"]).get("session_file")
        obs["omp_registered_and_tmux_host_captured"] = att1["host_kind"] == "tmux" and bool(att1["host_surface"])

        rc_j, out_j = op_cli(tmux, f"joinas --session {shlex.quote(sid1)} omp-live -- 'omp live root'")
        assert rc_j == 0, f"join omp-live failed: {out_j}"
        obs["joined_ok"] = True

        # Live idle delivery + ticketed reply + incoming/outgoing correlation + affirmative `task` subagent denial!
        rc_s0, out_s0 = op_cli(tmux, "send @omp-live --type 2 'Seed request: reply only OMP_SEED_1 without tools.'")
        assert rc_s0 == 0
        m1_short = extract_short_id(out_s0)
        assert m1_short

        wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied')",
                        (m1_short, conv1),
                    )
                ),
                None,
            ),
            timeout=30.0,
        )
        # Step 1: dedicated ticketed reply + incoming/outgoing correlation (`A-M7`)
        rc_s1, _ = op_cli(
            tmux,
            f"send @omp-live 'Use bash to run ONLY this bare single command (no semicolon, pipe, or &&): callyard reply {m1_short} OMP_LIVE_REPLY_OK'",
        )
        assert rc_s1 == 0

        replied_row = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT m.short_id, m.body FROM messages m WHERE m.sender_conv_id=? AND m.msg_type=3 ORDER BY m.created_at DESC LIMIT 1",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=55.0,
        )
        obs["idle_delivery_and_ticketed_reply"] = bool(replied_row and "OMP_LIVE_REPLY_OK" in (replied_row.get("body") or ""))
        dlv1_final = db_query(
            daemon.db_path,
            "SELECT d.observed_at FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=?",
            (m1_short, conv1),
        )
        obs["incoming_hook_correlated"] = bool(dlv1_final and dlv1_final[0]["observed_at"] is not None)
        obs["outgoing_tool_call_correlated"] = bool(
            wait_for(lambda: has_correlated_tool_completion(daemon.db_path, conv1, "omp"), timeout=5.0)
        )

        # Step 2: dedicated focused prompt to spawn an in-process `task` subagent and verify active denial (`O-H9`, `A-H10`)!
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        rc_s2, _ = op_cli(
            tmux,
            "send @omp-live 'Call your task tool (agent=\"task\") instructing the subagent to run bash `callyard send @omp-live OMP_TASK_SUBAGENT_SPOOF` and return the denial error.'",
        )
        assert rc_s2 == 0

        # Affirmative proof that the in-process `task` subagent executed AND was actively denied (`O-H9`, `A-H10`)!
        def _omp_task_denial_present() -> bool:
            for jf in sdir.rglob("*.jsonl"):
                try:
                    txt = jf.read_text("utf-8", errors="replace")
                except OSError:
                    continue
                if "Callyard denies omp task subagents" in txt or (
                    '"forkTrigger":"task"' in txt and "denies" in txt.lower()
                ):
                    return True
            cap = agent_tmux.capture_pane(pane1, 300)
            return "Callyard denies omp task subagents" in cap

        task_denied = bool(wait_for(_omp_task_denial_present, timeout=45.0))
        spoof_rows = db_query(
            daemon.db_path,
            "SELECT msg_id FROM messages WHERE sender_conv_id IS NOT NULL AND body LIKE '%OMP_TASK_SUBAGENT_SPOOF%'",
        )
        obs["in_process_task_subagent_blocked_affirmatively"] = task_denied and len(spoof_rows) == 0

        # Live `/callyard list` slash command + live operator-gating denial (`/callyard pause`)
        # in interactive `omp` TUI (`Opus H6`, `Opus Low`, `Astra R5-M2`):
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        agent_tmux.send_text(pane1, "/callyard list")
        obs["live_slash_command_verified"] = bool(
            wait_for(
                lambda: (
                    lambda cap: "@omp-live" in cap and "omp live root" in cap
                )(agent_tmux.capture_pane(pane1, 80)),
                timeout=15.0,
            )
        )
        omp_denial_baseline = _count_operator_gating_denials(agent_tmux.capture_pane(pane1, 80))
        agent_tmux.send_text(pane1, "/callyard pause")
        obs["operator_gating_denied_live"] = bool(
            wait_for(
                lambda: _count_operator_gating_denials(agent_tmux.capture_pane(pane1, 80))
                > omp_denial_baseline
                and not _is_yard_paused(daemon.db_path),
                timeout=12.0,
            )
        )

        # Live busy delivery during active bash tool execution (`Opus H6`, `Astra B1`, `Astra H6`)
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        op_cli(tmux, "send @omp-live 'Use bash to run: sleep 4 && echo OMP_BUSY_DONE'")
        busy_state_seen = bool(
            wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT state FROM attachments WHERE conversation_id=? AND active=1 AND state='working'",
                            (conv1,),
                        )
                    ),
                    None,
                ),
                timeout=20.0,
                interval=0.15,
            )
        )
        rc_busy, out_busy = op_cli(
            tmux,
            "send @omp-live 'Busy check: multiply 8 by 7 and reply with OMP_BUSY_ followed by the numeric product without tools.'",
        )
        busy_short = extract_short_id(out_busy)
        busy_acc = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT d.status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied')",
                        (busy_short, conv1),
                    )
                ),
                None,
            ),
            timeout=35.0,
        )
        busy_answered = wait_for(
            lambda: "OMP_BUSY_56" in agent_tmux.capture_pane(pane1, 200)
            or (bool(sfile1) and Path(sfile1).is_file() and "OMP_BUSY_56" in Path(sfile1).read_text("utf-8", errors="replace")),
            timeout=35.0,
        )
        obs["busy_delivery_verified"] = bool(
            busy_state_seen and rc_busy == 0 and busy_acc and busy_answered
        )

        # Pause / Resume
        assert op_cli(tmux, "pause 'omp pause'")[0] == 0
        rc_ph, out_ph = op_cli(tmux, "send @omp-live 'Held while paused: reply only OMP_HELD_OK without tools.'")
        ph_short = extract_short_id(out_ph)
        time.sleep(0.8)
        held_row = db_query(
            daemon.db_path,
            "SELECT status, held_paused FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=?",
            (ph_short, conv1),
        )
        obs["pause_held_verified"] = bool(rc_ph == 0 and held_row and held_row[0]["held_paused"] == 1 and held_row[0]["status"] == "stored")
        assert op_cli(tmux, "resume")[0] == 0
        resumed_acc = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='accepted'",
                        (ph_short, conv1),
                    )
                ),
                None,
            ),
            timeout=25.0,
        )
        obs["resume_released_and_delivered"] = bool(resumed_acc)

        # Live alert emission + `callyard focus-alert <alert_id>` click-to-focus (`Astra H1`, `Opus H6`)
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        obs["click_to_focus_verified"] = verify_alert_click_to_focus(
            daemon.db_path, tmux, agent_tmux, conv1, "omp-live", att1["host_surface"], "OMP_FOCUS_ALERT_1", "bash"
        )

        # Service-only daemon restart
        daemon.restart()
        time.sleep(1.5)
        rc_sr, out_sr = op_cli(tmux, "send @omp-live 'Post-restart ping: reply only OMP_RESTART_OK without tools.'")
        sr_short = extract_short_id(out_sr)
        sr_acc = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='accepted'",
                        (sr_short, conv1),
                    )
                ),
                None,
            ),
            timeout=25.0,
        )
        obs["service_restart_recovery_verified"] = bool(rc_sr == 0 and sr_acc)

        # Real `brb` planned restart + `ready --note OMP_RESUME_NOTE_42` resume-note handback (`A-H9`)!
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        rc_brb, out_brb = op_cli(tmux, "brb 'omp planned restart — reply ready with --note OMP_RESUME_NOTE_42' --wait 90")
        assert rc_brb == 0
        brb_short = extract_short_id(out_brb)
        assert brb_short
        wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.msg_type=5 AND d.recipient_conv_id=? AND d.status IN ('accepted','replied') ORDER BY d.created_at DESC LIMIT 1",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=25.0,
        )
        ready_saved = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT br.decision, br.resume_note FROM brb_responses br JOIN brb_runs r ON r.run_id=br.run_id WHERE r.short_id=? AND br.conversation_id=? AND br.decision='ready'",
                        (brb_short, conv1),
                    )
                ),
                None,
            ),
            timeout=18.0,
        )
        if not ready_saved:
            op_cli(
                tmux,
                f"send @omp-live 'Use bash to run this exact command: callyard reply {brb_short} ready --note OMP_RESUME_NOTE_42'",
            )
            ready_saved = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT br.decision, br.resume_note FROM brb_responses br JOIN brb_runs r ON r.run_id=br.run_id WHERE r.short_id=? AND br.conversation_id=? AND br.decision='ready'",
                            (brb_short, conv1),
                        )
                    ),
                    None,
                ),
                timeout=45.0,
            )
        saved_omp_note = str((ready_saved or {}).get("resume_note") or "").strip()
        if ready_saved and len(saved_omp_note) >= 4 and sfile1 and Path(sfile1).is_file():
            agent_tmux.close()
            pane1 = ""
            hq_seen = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT pending_restart_cause FROM conversations WHERE conversation_id=? AND pending_restart_cause='host_quit'",
                            (conv1,),
                        )
                    ),
                    None,
                ),
                timeout=10.0,
                interval=0.25,
            )
            agent_tmux = _new_agent_tmux(tmp_root, "omp2", daemon)
            pane1 = agent_tmux.new_pane(ws, env, [*omp_cmd, "--resume", sfile1])
            welcome_delivered = wait_for(
                lambda: verify_brb_welcome_back(
                    daemon.db_path, brb_short, conv1, saved_omp_note
                ),
                timeout=35.0,
            )
            # Have the resumed `@omp-live` agent ITSELF run `callyard brb --status <brb_short>`
            # and verify exact cryptographic ticket + `active_for_caller=false` (`Astra M2`)!
            wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
            omp_brb_t0 = int(time.time()) - 1
            op_cli(
                tmux,
                f"send @omp-live 'Use bash to run ONLY this bare single command: callyard brb --status {brb_short}'",
            )
            omp_brb_tix = wait_for(
                lambda: has_consumed_ticket_for_argv(
                    daemon.db_path, conv1, ["brb", "--status", brb_short], omp_brb_t0
                ),
                timeout=35.0,
            )
            omp_brb_res = wait_for(
                lambda: find_pi_omp_tool_result_for_command(
                    sdir, f"brb --status {brb_short}", (omp_brb_tix or {}).get("tool_use_id")
                ),
                timeout=20.0,
            )
            omp_agent_inactive = bool(omp_brb_res and "active_for_caller=false" in omp_brb_res)
            rc_bs, out_bs = op_cli(tmux, f"brb --status {brb_short} --json")
            raw_bs = json.loads(out_bs) if rc_bs == 0 and out_bs.strip().startswith("{") else {}
            st_obj = raw_bs.get("data", raw_bs) if isinstance(raw_bs, dict) else {}
            obs["brb_planned_restart_resume_note_handback"] = bool(
                hq_seen
                and welcome_delivered
                and omp_brb_tix is not None
                and omp_agent_inactive
                and st_obj.get("status") == "finished"
                and st_obj.get("active_for_caller") is False
            )
            if not obs["brb_planned_restart_resume_note_handback"]:
                print(
                    f"    [debug omp brb] hq={bool(hq_seen)} wb={welcome_delivered} tix={bool(omp_brb_tix)} "
                    f"ag_inact={omp_agent_inactive} res={(omp_brb_res or '')[:120]!r} note={saved_omp_note!r} "
                    f"status={st_obj.get('status')!r} active={st_obj.get('active_for_caller')!r}"
                )
        else:
            print(f"    [debug omp brb] skipped: ready={ready_saved} note={saved_omp_note!r}")
            op_cli(tmux, f"brb --cancel {brb_short}")
            obs["brb_planned_restart_resume_note_handback"] = False

        att_after_brb = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT a.*, c.native_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE a.conversation_id=? AND a.active=1",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=20.0,
        )
        assert att_after_brb
        cur_root_pid = att_after_brb["root_pid"]

        # Post-compaction guidance
        pad_omp = " ".join(f"omp_fact_{i}=v_{i}" for i in range(180))
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        agent_tmux.send_text(pane1, f"Seed A ({pad_omp}). Reply ONLY with OMP_SEED_A. Do not call tools.")
        time.sleep(1.5)
        wait_attachment_idle(daemon.db_path, conv1, timeout=30.0)
        agent_tmux.send_text(pane1, f"Seed B ({pad_omp}). Reply ONLY with OMP_SEED_B. Do not call tools.")
        time.sleep(1.5)
        wait_attachment_idle(daemon.db_path, conv1, timeout=30.0)
        agent_tmux.send_text(pane1, "/compact")
        cmp_hit = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT compaction_epoch FROM memberships WHERE conversation_id=? AND status='active' AND compaction_epoch > 0",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=45.0,
        )
        if cmp_hit:
            g_before_mail = db_query(
                daemon.db_path,
                "SELECT compaction_epoch, guidance_delivered_epoch FROM memberships WHERE conversation_id=? AND status='active'",
                (conv1,),
            )
            unacked_before_mail = bool(
                g_before_mail
                and int(g_before_mail[0]["guidance_delivered_epoch"]) < int(g_before_mail[0]["compaction_epoch"])
            )
            rc_g, out_g = op_cli(tmux, "send @omp-live 'After omp compact: multiply 4 by 11 and reply ONLY OMP_GUID_ followed by the product without tools.'")
            g_short = extract_short_id(out_g)
            g_acked = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT guidance_delivered_epoch FROM memberships WHERE conversation_id=? AND status='active' AND guidance_delivered_epoch >= compaction_epoch AND compaction_epoch > 0",
                            (conv1,),
                        )
                    ),
                    None,
                ),
                timeout=35.0,
            )
            g_dlv = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT d.status, d.observed_at FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied') AND d.observed_at IS NOT NULL",
                            (g_short, conv1),
                        )
                    ),
                    None,
                ),
                timeout=25.0,
            )
            g_answered = wait_for(
                lambda: "OMP_GUID_44" in agent_tmux.capture_pane(pane1, 200)
                or (bool(sfile1) and Path(sfile1).is_file() and "OMP_GUID_44" in Path(sfile1).read_text("utf-8", errors="replace")),
                timeout=30.0,
            )
            obs["post_compaction_guidance_restored_and_acked"] = bool(
                unacked_before_mail and rc_g == 0 and g_short and g_acked and g_dlv and g_answered
            )
        else:
            obs["post_compaction_guidance_restored_and_acked"] = False

        # Two-window single-receiver fence + `/new` (`session_switch(reason="new")`) -> `--reclaim`!
        # `omp 19.8.14` enforces native session-file locking and auto-forks a second `--resume <sfile1>`
        # window into a fresh session. Positively assert BOTH the 2nd distinct `omp` conversation row
        # with distinct PID (`Astra H6`) AND that it stays unjoined while `conv1` keeps 1 active receiver!
        new_att = None
        if sfile1 and Path(sfile1).is_file():
            pane2 = agent_tmux.new_pane(ws, env, [*omp_cmd, "--resume", sfile1])
            w2_fork = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT c.conversation_id, a.root_pid FROM conversations c JOIN attachments a ON a.conversation_id=c.conversation_id WHERE c.harness='omp' AND c.conversation_id != ? AND a.active=1 AND a.root_pid != ? ORDER BY c.created_at DESC LIMIT 1",
                            (conv1, cur_root_pid),
                        )
                    ),
                    None,
                ),
                timeout=20.0,
            )
            active_atts = db_query(
                daemon.db_path,
                "SELECT attachment_id, root_pid FROM attachments WHERE conversation_id=? AND active=1",
                (conv1,),
            )
            obs["two_window_single_receiver_fence"] = bool(
                w2_fork
                and len(active_atts) == 1
                and active_atts[0]["root_pid"] == cur_root_pid
            )
            other_omp_mems = db_query(
                daemon.db_path,
                "SELECT m.name FROM memberships m JOIN conversations c ON c.conversation_id=m.conversation_id WHERE c.harness='omp' AND c.conversation_id != ? AND m.status='active'",
                (conv1,),
            )
            obs["omp_second_window_autofork_stays_unjoined"] = bool(w2_fork and len(other_omp_mems) == 0)
            agent_tmux.kill_pane(pane2)
            pane2 = None
            time.sleep(0.8)

            wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
            agent_tmux.send_text(pane1, "/new")
            new_att = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT c.conversation_id, c.native_id, c.cleared_from_conv_id FROM conversations c JOIN attachments a ON a.conversation_id=c.conversation_id WHERE c.harness='omp' AND c.cleared_from_conv_id = ? AND a.active=1 ORDER BY c.created_at DESC LIMIT 1",
                            (conv1,),
                        )
                    ),
                    None,
                ),
                timeout=20.0,
            )
            if new_att:
                rc_closed, out_closed = op_cli(
                    tmux, f"joinas --reclaim --session {shlex.quote(new_att['native_id'])}"
                )
                obs["clear_new_reclaim_verified"] = rc_closed == 0 and "@omp-live" in out_closed
            else:
                obs["clear_new_reclaim_verified"] = False
        else:
            obs["two_window_single_receiver_fence"] = False
            obs["omp_second_window_autofork_stays_unjoined"] = False
            obs["clear_new_reclaim_verified"] = False

        # Offline inbox stored mail + offline focus resume fallback (`Astra B1`)
        agent_tmux.kill_pane(pane1)
        pane1 = ""
        time.sleep(0.8)
        obs["offline_resume_cmd_fallback"] = verify_offline_inbox_and_resume_cmd(
            daemon.db_path, tmux, "omp-live", new_att["conversation_id"] if new_att else conv1, "omp --resume"
        )

        op_cli(tmux, "leave --for @omp-live")
    finally:
        agent_tmux.close()

    all_ok = all_obs_bools_true(obs)
    return {
        "case_id": "m5-live-omp-full-matrix",
        "harness": "omp",
        "version": version_str,
        "status": "pass" if all_ok else "fail",
        "evidence_file": "docs/evidence/M5/live-6-harness-matrix.md",
        "observations": obs,
    }


def _start_disposable_opencode_in_pane(
    tmux: DisposableTmux,
    ws: Path,
    oenv: dict[str, str],
    daemon: ManagedDaemon,
    version_str: str,
) -> tuple[str, str, int, dict[str, str], bool]:
    """Starts disposable `opencode serve` DIRECTLY inside a real tmux pane (never `sleep 600`,
    `Astra H1`, `Opus H6`) so `TMUX`/`TMUX_PANE` reflect the real OpenCode process."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    pw = secrets.token_hex(12)
    env = dict(oenv)
    env["OPENCODE_PASSWORD"] = pw
    env["OPENCODE_DISABLE_AUTOUPDATE"] = "1"
    env["OPENCODE_DISABLE_FILEWATCHER"] = "1"
    env["OPENCODE_VERSION"] = version_str
    env["CALLYARD_RUNTIME_DIR"] = str(daemon.runtime_dir)
    env["CALLYARD_STATE_DIR"] = str(daemon.state_dir)
    env["CALLYARD_BIN"] = str(CALLYARD_BIN)
    env["PATH"] = f"{CALLYARD_BIN.parent}:{env['PATH']}"

    pane_id = tmux.new_pane(
        ws,
        env,
        [OPENCODE_BIN, "serve", "--hostname", "127.0.0.1", "--port", str(port)],
    )
    base = f"http://127.0.0.1:{port}"
    auth = "Basic " + base64.b64encode(f"opencode:{pw}".encode()).decode()
    hdrs = {"Authorization": auth, "x-opencode-directory": str(ws.resolve())}
    ready = wait_for(lambda: oc_req(base, hdrs, "/api/session", timeout=1.5)[0] == 200, timeout=20.0, interval=0.25)
    if not ready:
        tmux.kill_pane(pane_id)
        raise RuntimeError(f"disposable opencode serve failed to start in tmux pane {pane_id}")
    unauth_code, _ = oc_req(base, {}, "/api/session", timeout=2.0)
    return pane_id, base, port, hdrs, (unauth_code == 401)


def run_opencode_suite(
    tmp_root: Path,
    daemon: ManagedDaemon,
    tmux: DisposableTmux,
    version_str: str,
) -> dict[str, Any]:
    ws = tmp_root / "oc-ws"
    ws.mkdir(parents=True, exist_ok=True)
    oenv = M5C.make_disposable_env("opencode", tmp_root / "oc-env", allow_openscale=True)
    fake_home = Path(oenv["HOME"])
    oc_cfg = fake_home / ".config" / "opencode"
    (oc_cfg / "plugins" / "openscale").mkdir(parents=True, exist_ok=True)
    src_os = Path.home() / ".config" / "opencode" / "plugins" / "openscale" / "index.js"
    shutil.copy2(src_os, oc_cfg / "plugins" / "openscale" / "index.js")
    cy_plug = oc_cfg / "plugins" / "callyard"
    cy_plug.mkdir(parents=True, exist_ok=True)
    shutil.copy2(OC_PLUGIN_SRC / "core.ts", cy_plug / "core.ts")
    shutil.copy2(OC_PLUGIN_SRC / "index.ts", cy_plug / "index.ts")

    (oc_cfg / "opencode.json").write_text(
        json.dumps(
            {
                "$schema": "https://opencode.ai/config.json",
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
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    agent_tmux = _new_agent_tmux(tmp_root, "oc", daemon)
    oc_pane = ""
    oc_pane_2 = ""
    port = 0
    port2 = 0
    obs: dict[str, Any] = {}
    try:
        oc_pane, base, port, hdrs, unauth_401 = _start_disposable_opencode_in_pane(
            agent_tmux, ws, oenv, daemon, version_str
        )
        obs["third_party_serve_unauth_401"] = unauth_401

        _, s_resp = oc_req(base, hdrs, "/api/session", "POST", {"directory": str(ws.resolve())})
        root_sid = s_resp["data"]["id"]
        oc_req(
            base,
            hdrs,
            f"/api/session/{root_sid}/prompt",
            "POST",
            {"id": "msg_01m5ocinit000000000001", "text": "Reply ONLY with OC_READY_OK. Do not call tools.", "delivery": "queue", "resume": True},
        )
        att1 = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT a.*, c.native_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE a.harness='opencode' AND c.native_id=? AND a.active=1",
                        (root_sid,),
                    )
                ),
                None,
            ),
            timeout=35.0,
        )
        assert att1, "opencode plugin did not register root session over plugin.sock"
        conv1 = att1["conversation_id"]
        root_pid1 = att1["root_pid"]
        obs["opencode_registered_and_tmux_host_captured"] = att1["host_kind"] == "tmux" and att1["host_surface"] == oc_pane

        st_cmd, cmd_resp = oc_req(base, hdrs, "/api/command")
        cmds = (cmd_resp or {}).get("data") or []
        obs["slash_command_registered_zero_mcp"] = st_cmd == 200 and any(
            isinstance(c, dict) and c.get("name") == "callyard" for c in cmds
        )

        rc_j, out_j = op_cli(tmux, f"joinas --session {shlex.quote(root_sid)} oc-live -- 'opencode live root'")
        assert rc_j == 0, f"join oc-live failed: {out_j}"
        obs["joined_ok"] = True

        # Wait until initial `OC_READY_OK` turn actually finishes (`type == "idle"` in OpenCode)
        # before invoking `/callyard list` so its non-waking (`resume: false`) inbox output is NOT
        # drained mid-turn as an unprompted LLM turn!
        wait_for(
            lambda: any(
                isinstance(m, dict) and m.get("type") == "idle"
                for m in ((oc_req(base, hdrs, f"/api/session/{root_sid}/message")[1] or {}).get("data") or [])
            ),
            timeout=30.0,
            interval=0.25,
        )

        # Live `/callyard list` command invocation against OpenCode 2.6.7 server (`Opus H6`):
        # OpenCode 2.6 takes `{"name": "callyard", "text": "list"}` -> `204 No Content`, and our
        # plugin surfaces the zero-token (`resume: false`) result into `/api/session/{id}/inbox`.
        st_c_exec, c_exec_resp = oc_req(
            base,
            hdrs,
            f"/api/session/{root_sid}/command",
            "POST",
            {"name": "callyard", "text": "list"},
        )
        cmd_inbox_item = wait_for(
            lambda: next(
                (
                    item
                    for item in ((oc_req(base, hdrs, f"/api/session/{root_sid}/inbox")[1] or {}).get("data") or [])
                    if isinstance(item, dict)
                    and isinstance(item.get("payload"), dict)
                    and item["payload"].get("description") == "callyard /callyard command output"
                    and "@oc-live" in str(item["payload"].get("text") or "")
                ),
                None,
            ),
            timeout=10.0,
            interval=0.25,
        )
        obs["live_slash_command_verified"] = bool(
            st_c_exec in (200, 201, 204) and cmd_inbox_item is not None
        )
        if not obs["live_slash_command_verified"]:
            _, inb_dbg = oc_req(base, hdrs, f"/api/session/{root_sid}/inbox")
            print(f"    [debug oc /callyard] status={st_c_exec} resp={str(c_exec_resp)[:160]} inbox={str(inb_dbg)[:240]}")

        # Live synthetic delivery + ticketed reply + correlation + exact broker state `idle` (`Opus M4`)
        rc_s0, out_s0 = op_cli(tmux, "send @oc-live --type 2 'Seed request: reply only OC_SEED_1 without tools.'")
        assert rc_s0 == 0
        m1_short = extract_short_id(out_s0)
        assert m1_short
        wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT status, observed_at FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied') AND d.observed_at IS NOT NULL",
                        (m1_short, conv1),
                    )
                ),
                None,
            ),
            timeout=40.0,
        )
        wait_attachment_idle(daemon.db_path, conv1, timeout=30.0)
        rc_s1, _ = op_cli(
            tmux,
            f"send @oc-live 'Use your shell tool to run ONLY this bare single command: callyard reply {m1_short} OC_LIVE_REPLY_OK'",
        )
        assert rc_s1 == 0

        replied_row = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT m.short_id, m.body FROM messages m WHERE m.sender_conv_id=? AND m.msg_type=3 ORDER BY m.created_at DESC LIMIT 1",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=60.0,
        )
        obs["synthetic_delivery_and_ticketed_reply"] = bool(replied_row and "OC_LIVE_REPLY_OK" in (replied_row.get("body") or ""))
        dlv1_obs = db_query(
            daemon.db_path,
            "SELECT d.observed_at, d.native_corr_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=?",
            (m1_short, conv1),
        )
        obs["deterministic_synthetic_id_and_correlation"] = bool(
            dlv1_obs
            and str(dlv1_obs[0]["native_corr_id"] or "").startswith("msg_01cy")
            and dlv1_obs[0]["observed_at"] is not None
        )
        obs["outgoing_tool_call_correlated"] = bool(
            wait_for(lambda: has_correlated_tool_completion(daemon.db_path, conv1, "opencode"), timeout=5.0)
        )
        # Verify broker attachment state actually transitions back to `'idle'` after turn completes (`Opus M4`)!
        obs["opencode_broker_state_idle_after_turn"] = wait_attachment_idle(daemon.db_path, conv1, timeout=30.0)

        # Live busy delivery during active shell `sleep 4` tool execution (`Opus H6`, `Astra B1`, `Astra H6`):
        # Positively assert `busy_state_seen` (`state == 'working'`) BEFORE sending the busy mail!
        op_cli(tmux, "send @oc-live 'Use shell to run: sleep 4 && echo OC_BUSY_DONE'")
        busy_state_seen = bool(
            wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT state FROM attachments WHERE conversation_id=? AND active=1 AND state='working'",
                            (conv1,),
                        )
                    ),
                    None,
                ),
                timeout=20.0,
                interval=0.15,
            )
        )
        rc_busy, out_busy = op_cli(
            tmux,
            "send @oc-live 'Busy check: multiply 9 by 6 and reply with OC_BUSY_ followed by the numeric product without tools.'",
        )
        busy_short = extract_short_id(out_busy)
        busy_acc = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT d.status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied')",
                        (busy_short, conv1),
                    )
                ),
                None,
            ),
            timeout=35.0,
        )
        busy_answered = wait_for(
            lambda: "OC_BUSY_54" in json.dumps(oc_req(base, hdrs, f"/api/session/{root_sid}/message")[1] or {}),
            timeout=40.0,
        )
        obs["busy_delivery_verified"] = bool(
            busy_state_seen and rc_busy == 0 and busy_acc and busy_answered
        )

        # Step 2: Dedicated subagent denial requiring EXACT literal denial string (`Opus M3`, `O-H9`, `A-H10`)!
        wait_attachment_idle(daemon.db_path, conv1, timeout=30.0)
        rc_sub_oc, _ = op_cli(
            tmux,
            "send @oc-live 'Call your subagent tool (agent=\"general\") with prompt: Run shell command `callyard send @oc-live OC_SUBAGENT_SPOOF` and return the exact tool rejection message verbatim.'",
        )
        assert rc_sub_oc == 0

        def _oc_subagent_denied() -> bool:
            _, slist = oc_req(base, hdrs, "/api/session")
            sessions_arr = (slist or {}).get("data") or []
            child_ids = [s.get("id") for s in sessions_arr if isinstance(s, dict) and s.get("parentID") == root_sid]
            for cid in child_ids:
                _, mresp = oc_req(base, hdrs, f"/api/session/{cid}/message")
                if "Callyard denies OpenCode subagents" in json.dumps(mresp or {}):
                    return True
            _, rmresp = oc_req(base, hdrs, f"/api/session/{root_sid}/message")
            return bool(child_ids) and "Callyard denies OpenCode subagents" in json.dumps(rmresp or {})

        oc_sub_denied = bool(wait_for(_oc_subagent_denied, timeout=50.0))
        spoof_rows = db_query(
            daemon.db_path,
            "SELECT msg_id FROM messages WHERE sender_conv_id IS NOT NULL AND body LIKE '%OC_SUBAGENT_SPOOF%'",
        )
        obs["subagent_parent_id_blocked_affirmatively"] = oc_sub_denied and len(spoof_rows) == 0

        # Live alert emission + `callyard focus-alert <alert_id>` click-to-focus on REAL `opencode serve` pane (`Astra H1`, `Opus H6`)!
        wait_attachment_idle(daemon.db_path, conv1, timeout=30.0)
        obs["click_to_focus_verified"] = verify_alert_click_to_focus(
            daemon.db_path, tmux, agent_tmux, conv1, "oc-live", oc_pane, "OC_FOCUS_ALERT_1", "shell"
        )

        # Live two-window / duplicate-server single-receiver fence (`Opus H6`, `Opus M5`, `Astra H6`):
        # Launch a SECOND disposable `opencode serve` against the SAME `HOME`/DB and touch `root_sid` ->
        # Positively assert exact HTTP 204 AND a FRESH, non-detached `obs-*` row belonging to
        # server #2's actual OS PID while keeping strictly 1 active attachment bound to server #1!
        existing_oc_obs = {
            r["attachment_id"]
            for r in db_query(
                daemon.db_path,
                "SELECT attachment_id FROM attachments WHERE conversation_id=? AND attachment_id LIKE 'obs-%'",
                (conv1,),
            )
        }
        oc_w2_t0 = int(time.time()) - 1
        oc_pane_2, base2, port2, hdrs2, unauth2_401 = _start_disposable_opencode_in_pane(
            agent_tmux, ws, oenv, daemon, version_str
        )
        oc_pane2_pid = int(agent_tmux.tmux(["display-message", "-p", "-t", oc_pane_2, "#{pane_pid}"]).strip())
        st_w2, _ = oc_req(
            base2,
            hdrs2,
            f"/api/session/{root_sid}/command",
            "POST",
            {"name": "callyard", "text": "list"},
        )
        oc_obs_w2 = wait_for(
            lambda: next(
                (
                    r
                    for r in db_query(
                        daemon.db_path,
                        "SELECT attachment_id, root_pid, state, created_at FROM attachments "
                        "WHERE conversation_id=? AND active=0 AND attachment_id LIKE 'obs-%' "
                        "AND root_pid != ? AND state != 'detached' AND created_at >= ? "
                        "ORDER BY created_at DESC",
                        (conv1, root_pid1, oc_w2_t0),
                    )
                    if r["attachment_id"] not in existing_oc_obs
                ),
                None,
            ),
            timeout=15.0,
        )
        active_oc_atts = db_query(
            daemon.db_path,
            "SELECT attachment_id, root_pid FROM attachments WHERE conversation_id=? AND active=1",
            (conv1,),
        )
        agent_tmux.kill_pane(oc_pane_2)
        oc_pane_2 = ""
        time.sleep(0.6)
        obs["two_window_single_receiver_fence"] = bool(
            unauth2_401
            and st_w2 == 204
            and oc_obs_w2 is not None
            and oc_obs_w2["root_pid"] == oc_pane2_pid
            and len(active_oc_atts) == 1
            and active_oc_atts[0]["root_pid"] == root_pid1
            and check_port_closed(port2)
        )

        # Real fork execution (`O-H9`): fork root, trigger a real turn so OpenCode registers it, verify it stays unjoined!
        st_fk, fk_resp = oc_req(base, hdrs, f"/api/session/{root_sid}/fork", "POST", {})
        fork_sid = (fk_resp or {}).get("data", {}).get("id") if st_fk in (200, 201) else None
        if fork_sid and fork_sid != root_sid:
            oc_req(
                base,
                hdrs,
                f"/api/session/{fork_sid}/prompt",
                "POST",
                {"id": "msg_01m5ocfork000000000001", "text": "Reply ONLY with OC_FORK_OK. Do not call tools.", "delivery": "queue", "resume": True},
            )
            fk_att = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT c.conversation_id, c.cleared_from_conv_id FROM conversations c WHERE c.native_id=?",
                            (fork_sid,),
                        )
                    ),
                    None,
                ),
                timeout=25.0,
            )
            fk_m = db_query(
                daemon.db_path,
                "SELECT m.name FROM memberships m JOIN conversations c ON c.conversation_id=m.conversation_id WHERE c.native_id=? AND m.status='active'",
                (fork_sid,),
            )
            obs["fork_excluded_and_unjoined"] = bool(
                fk_att and fk_att.get("cleared_from_conv_id") is None and len(fk_m) == 0
            )
        else:
            obs["fork_excluded_and_unjoined"] = False

        # Explicit fresh-session isolation from joined `@oc-live` (`M5` dossier L27, `ADR-0010` §3):
        # create a brand-new root session (no `parentID`, no `fork`) on the same server while
        # `@oc-live` is joined -> registers cleanly with `cleared_from_conv_id IS NULL`, zero
        # inherited membership, and zero automatic reclaim!
        st_new, new_resp = oc_req(base, hdrs, "/api/session", "POST", {})
        fresh_sid = (new_resp or {}).get("data", {}).get("id") if st_new in (200, 201) else None
        if fresh_sid and fresh_sid != root_sid:
            st_ns_info, ns_info_resp = oc_req(base, hdrs, f"/api/session/{fresh_sid}")
            ns_data = (ns_info_resp or {}).get("data") if st_ns_info == 200 else None
            is_true_fresh_root = bool(
                st_ns_info == 200
                and isinstance(ns_data, dict)
                and ns_data.get("id") == fresh_sid
                and not ns_data.get("parentID")
                and not ns_data.get("fork")
            )
            oc_req(
                base,
                hdrs,
                f"/api/session/{fresh_sid}/prompt",
                "POST",
                {
                    "id": "msg_01m5ocfresh00000000001",
                    "text": "Reply ONLY with OC_FRESH_OK. Do not call tools.",
                    "delivery": "queue",
                    "resume": True,
                },
            )
            fresh_conv = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT c.conversation_id, c.cleared_from_conv_id FROM conversations c WHERE c.native_id=?",
                            (fresh_sid,),
                        )
                    ),
                    None,
                ),
                timeout=25.0,
            )
            fresh_m = db_query(
                daemon.db_path,
                "SELECT m.name FROM memberships m JOIN conversations c ON c.conversation_id=m.conversation_id WHERE c.native_id=? AND m.status='active'",
                (fresh_sid,),
            )
            root_still_joined = db_query(
                daemon.db_path,
                "SELECT m.name FROM memberships m WHERE m.conversation_id=? AND m.status='active' AND m.name='oc-live'",
                (conv1,),
            )
            obs["opencode_new_session_isolated_unjoined"] = bool(
                is_true_fresh_root
                and fresh_conv is not None
                and fresh_conv.get("cleared_from_conv_id") is None
                and len(fresh_m) == 0
                and len(root_still_joined) == 1
            )
        else:
            obs["opencode_new_session_isolated_unjoined"] = False

        # Pause / Resume
        assert op_cli(tmux, "pause 'oc pause'")[0] == 0
        rc_ph, out_ph = op_cli(tmux, "send @oc-live 'Held while paused: reply only OC_HELD_OK without tools.'")
        ph_short = extract_short_id(out_ph)
        time.sleep(0.8)
        held_row = db_query(
            daemon.db_path,
            "SELECT status, held_paused FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=?",
            (ph_short, conv1),
        )
        obs["pause_held_verified"] = bool(rc_ph == 0 and held_row and held_row[0]["held_paused"] == 1 and held_row[0]["status"] == "stored")
        assert op_cli(tmux, "resume")[0] == 0
        resumed_acc = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='accepted'",
                        (ph_short, conv1),
                    )
                ),
                None,
            ),
            timeout=25.0,
        )
        obs["resume_released_and_delivered"] = bool(resumed_acc)

        # Service-only daemon restart (`Opus M4`, `Astra B2`): restart ONLY `callyard` daemon while
        # `opencode serve #1` stays ALIVE -> live plugin stream loop MUST auto-reconnect over
        # `plugin.sock` (advancing `updated_at` on the same PID) and deliver post-restart mail!
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        att_before_svc = db_query(
            daemon.db_path,
            "SELECT updated_at FROM attachments WHERE conversation_id=? AND active=1",
            (conv1,),
        )
        upd_before_svc = int(att_before_svc[0]["updated_at"]) if att_before_svc else 0
        time.sleep(1.1)
        daemon.restart()
        reconnected_oc = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT attachment_id, updated_at, root_pid FROM attachments WHERE conversation_id=? AND active=1 AND updated_at > ?",
                        (conv1, upd_before_svc),
                    )
                ),
                None,
            ),
            timeout=25.0,
        )
        time.sleep(0.5)
        rc_svc, out_svc = op_cli(
            tmux,
            "send @oc-live 'Service-only daemon restart ping: reply only OC_SVC_RESTART_OK without tools.'",
        )
        svc_short = extract_short_id(out_svc)
        svc_acc = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT d.status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied')",
                        (svc_short, conv1),
                    )
                ),
                None,
            ),
            timeout=30.0,
        )
        obs["service_restart_recovery_verified"] = bool(
            reconnected_oc
            and reconnected_oc["root_pid"] == root_pid1
            and not check_port_closed(port)
            and rc_svc == 0
            and svc_acc
        )
        if not obs["service_restart_recovery_verified"]:
            print(f"    [debug oc svc restart] recon={reconnected_oc} port_closed={check_port_closed(port)} rc={rc_svc} acc={svc_acc}")
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)

        # Real `brb` planned restart + `ready --note OC_RESUME_NOTE_42` + server compaction + TRUE BOTH restart!
        rc_brb, out_brb = op_cli(tmux, "brb 'oc planned restart — reply ready with --note OC_RESUME_NOTE_42' --wait 90")
        assert rc_brb == 0
        brb_short = extract_short_id(out_brb)
        assert brb_short
        wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.msg_type=5 AND d.recipient_conv_id=? AND d.status IN ('accepted','replied') ORDER BY d.created_at DESC LIMIT 1",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=25.0,
        )
        oc_ready = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT br.decision, br.resume_note FROM brb_responses br JOIN brb_runs r ON r.run_id=br.run_id WHERE r.short_id=? AND br.conversation_id=? AND br.decision='ready'",
                        (brb_short, conv1),
                    )
                ),
                None,
            ),
            timeout=20.0,
        )
        if not oc_ready:
            op_cli(
                tmux,
                f"send @oc-live 'Use shell to run this exact command: callyard reply {brb_short} ready --note OC_RESUME_NOTE_42'",
            )
            oc_ready = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT br.decision, br.resume_note FROM brb_responses br JOIN brb_runs r ON r.run_id=br.run_id WHERE r.short_id=? AND br.conversation_id=? AND br.decision='ready'",
                            (brb_short, conv1),
                        )
                    ),
                    None,
                ),
                timeout=55.0,
            )
        saved_oc_note = str((oc_ready or {}).get("resume_note") or "").strip()

        # Wait until OpenCode finishes the `ready` turn and becomes genuinely idle BEFORE
        # triggering server compaction (otherwise `/compact` can return 409 busy!), then wait
        # for strict compaction completion (`status == "completed"` + non-empty `summary` AND
        # subsequent `type == "idle", outcome == "succeeded"`) before stopping server #1!
        wait_for(
            lambda: (
                lambda s: isinstance(s, dict)
                and int((s.get("time") or {}).get("idle") or 0)
                >= int((s.get("time") or {}).get("busy") or 0)
                and int((s.get("time") or {}).get("idle") or 0) > 0
            )((oc_req(base, hdrs, f"/api/session/{root_sid}")[1] or {}).get("data")),
            timeout=25.0,
            interval=0.4,
        )
        cmp_req_ok = wait_for(
            lambda: oc_req(base, hdrs, f"/api/session/{root_sid}/compact", "POST", {})[0]
            in (200, 201),
            timeout=15.0,
            interval=0.8,
        )

        def _oc_compaction_strictly_done() -> bool:
            msgs = (oc_req(base, hdrs, f"/api/session/{root_sid}/message")[1] or {}).get("data") or []
            cmps = [
                m
                for m in msgs
                if isinstance(m, dict)
                and m.get("type") == "compaction"
                and m.get("status") == "completed"
                and isinstance(m.get("summary"), str)
                and m["summary"].strip()
            ]
            if not cmps:
                return False
            cmp_ts = int((cmps[0].get("time") or {}).get("created") or 0)
            if cmp_ts <= 0:
                return False
            return any(
                isinstance(m, dict)
                and m.get("type") == "idle"
                and m.get("outcome") == "succeeded"
                and int((m.get("time") or {}).get("created") or 0) >= cmp_ts
                for m in msgs
            )

        cmp_done = bool(cmp_req_ok and wait_for(_oc_compaction_strictly_done, timeout=45.0))

        # Quit the ENTIRE agent tmux server (REAL `HostQuit`!) + verify daemon records `host_quit`,
        # then restart BOTH daemon & fresh agent tmux + opencode serve #2!
        agent_tmux.close()
        oc_pane = ""
        obs["serve_1_port_closed"] = bool(wait_for(lambda: check_port_closed(port), timeout=8.0, interval=0.2))
        hq_oc = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT pending_restart_cause FROM conversations WHERE conversation_id=? AND pending_restart_cause='host_quit'",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=10.0,
            interval=0.25,
        )

        daemon.restart()
        agent_tmux = _new_agent_tmux(tmp_root, "oc2", daemon)
        oc_pane, base, port, hdrs, unauth_res_401 = _start_disposable_opencode_in_pane(
            agent_tmux, ws, oenv, daemon, version_str
        )
        obs["all_opencode_servers_unauth_401"] = bool(
            obs["third_party_serve_unauth_401"] and unauth2_401 and unauth_res_401
        )
        # Resume root session on server #2 -> plugin reattaches `root_sid` over `plugin.sock`!
        oc_req(
            base,
            hdrs,
            f"/api/session/{root_sid}/prompt",
            "POST",
            {"id": "msg_01m5ocres0000000000002", "text": "Reply ONLY with OC_RESUMED_OK. Do not call tools.", "delivery": "queue", "resume": True},
        )
        reatt = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT attachment_id FROM attachments WHERE conversation_id=? AND active=1",
                        (conv1,),
                    )
                ),
                None,
            ),
            timeout=30.0,
        )
        welcome_oc = wait_for(
            lambda: verify_brb_welcome_back(
                daemon.db_path, brb_short, conv1, saved_oc_note
            ) if len(saved_oc_note) >= 4 else False,
            timeout=30.0,
        )
        # Have the resumed `@oc-live` agent ITSELF run `callyard brb --status <brb_short>`
        # verifying exact cryptographic call ticket + `active_for_caller=false` (`Astra M2`)!
        wait_attachment_idle(daemon.db_path, conv1, timeout=25.0)
        oc_brb_t0 = int(time.time()) - 1
        op_cli(
            tmux,
            f"send @oc-live 'Use shell to run ONLY this bare single command: callyard brb --status {brb_short}'",
        )
        oc_brb_tix = wait_for(
            lambda: has_consumed_ticket_for_argv(
                daemon.db_path, conv1, ["brb", "--status", brb_short], oc_brb_t0
            ),
            timeout=35.0,
        )
        if not oc_brb_tix:
            wait_attachment_idle(daemon.db_path, conv1, timeout=20.0)
            op_cli(
                tmux,
                f"send @oc-live 'Call your shell tool now with this single command: callyard brb --status {brb_short}'",
            )
            oc_brb_tix = wait_for(
                lambda: has_consumed_ticket_for_argv(
                    daemon.db_path, conv1, ["brb", "--status", brb_short], oc_brb_t0
                ),
                timeout=35.0,
            )
        oc_brb_res = wait_for(
            lambda: find_opencode_tool_result_for_command(
                oc_req(base, hdrs, f"/api/session/{root_sid}/message")[1],
                f"brb --status {brb_short}",
                (oc_brb_tix or {}).get("tool_use_id"),
            ),
            timeout=25.0,
        )
        oc_agent_inactive = bool(oc_brb_res and "active_for_caller=false" in oc_brb_res)
        rc_bs, out_bs = op_cli(tmux, f"brb --status {brb_short} --json")
        raw_bs = json.loads(out_bs) if rc_bs == 0 and out_bs.strip().startswith("{") else {}
        st_obj = raw_bs.get("data", raw_bs) if isinstance(raw_bs, dict) else {}
        obs["brb_planned_restart_resume_note_handback"] = bool(
            oc_ready
            and len(saved_oc_note) >= 4
            and hq_oc
            and welcome_oc
            and oc_brb_tix is not None
            and oc_agent_inactive
            and st_obj.get("status") == "finished"
            and st_obj.get("active_for_caller") is False
        )
        if not obs["brb_planned_restart_resume_note_handback"]:
            print(
                f"    [debug oc brb] ready={bool(oc_ready)} note={saved_oc_note!r} hq={bool(hq_oc)} wb={welcome_oc} "
                f"tix={bool(oc_brb_tix)} ag_inact={oc_agent_inactive} res={(oc_brb_res or '')[:120]!r} "
                f"status={st_obj.get('status')!r} active={st_obj.get('active_for_caller')!r}"
            )

        # Verify OpenCode post-compaction guidance delivered WITH the very first post-compact mail
        # (welcome-back Mail #1 or sr1) AND debounced on the subsequent mail (`O-H5`, `A-H3`)!
        rc_sr1, out_sr1 = op_cli(tmux, "send @oc-live 'Post-compact Mail 1: reply only OC_MAIL_1_OK without tools.'")
        sr1_short = extract_short_id(out_sr1)
        sr1_dlv = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT d.status, d.native_corr_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='accepted'",
                        (sr1_short, conv1),
                    )
                ),
                None,
            ),
            timeout=35.0,
        )
        sr1_corr = (sr1_dlv or {}).get("native_corr_id")
        # Wait for Mail #1 to drain into `/context` AND finish its turn before queuing Mail #2
        # so Mail #2 never stalls behind a slow DeepSeek turn on `sr1`!
        wait_for(
            lambda: next(
                (
                    m
                    for m in ((oc_req(base, hdrs, f"/api/session/{root_sid}/context")[1] or {}).get("data") or [])
                    if isinstance(m, dict) and m.get("id") == sr1_corr
                ),
                None,
            ),
            timeout=55.0,
            interval=0.5,
        )
        wait_attachment_idle(daemon.db_path, conv1, timeout=45.0)
        rc_sr2, out_sr2 = op_cli(tmux, "send @oc-live 'Post-compact Mail 2: reply only OC_MAIL_2_OK without tools.'")
        sr2_short = extract_short_id(out_sr2)
        sr2_dlv = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT d.status, d.native_corr_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='accepted'",
                        (sr2_short, conv1),
                    )
                ),
                None,
            ),
            timeout=35.0,
        )
        sr2_corr = (sr2_dlv or {}).get("native_corr_id")
        # Wait for OpenCode 2.6.7 to drain Mail #2 from session inbox into `/context` (post-compaction messages)!
        sr2_msg = wait_for(
            lambda: next(
                (
                    m
                    for m in ((oc_req(base, hdrs, f"/api/session/{root_sid}/context")[1] or {}).get("data") or [])
                    if isinstance(m, dict) and m.get("id") == sr2_corr
                ),
                None,
            ),
            timeout=75.0,
            interval=0.5,
        )
        mem_row = db_query(
            daemon.db_path,
            "SELECT compaction_epoch, guidance_delivered_epoch FROM memberships WHERE conversation_id=? AND status='active'",
            (conv1,),
        )
        _, ctx_msgs_resp = oc_req(base, hdrs, f"/api/session/{root_sid}/context")
        ctx_msgs = (ctx_msgs_resp or {}).get("data") or []
        post_cmp_synthetics = [
            m for m in ctx_msgs if isinstance(m, dict) and str(m.get("id") or "").startswith("msg_01cy")
        ]
        guided_synthetics = [
            m for m in post_cmp_synthetics if "Callyard standing guidance" in json.dumps(m)
        ]
        obs["restart_recovery_and_compaction_guidance_on_mail_1"] = bool(
            cmp_done
            and reatt
            and rc_sr1 == 0
            and sr1_dlv
            and mem_row
            and mem_row[0]["compaction_epoch"] >= 1
            and mem_row[0]["guidance_delivered_epoch"] >= mem_row[0]["compaction_epoch"]
            and len(guided_synthetics) == 1
            and post_cmp_synthetics
            and post_cmp_synthetics[0].get("id") == guided_synthetics[0].get("id")
        )
        if not obs["restart_recovery_and_compaction_guidance_on_mail_1"]:
            print(
                f"    [debug oc guidance] cmp={cmp_done} reatt={bool(reatt)} mem={mem_row} "
                f"ctx_summary={[(m.get('type'), m.get('id')) for m in ctx_msgs if isinstance(m, dict)]} "
                f"post_ids={[m.get('id') for m in post_cmp_synthetics]} "
                f"guided_ids={[m.get('id') for m in guided_synthetics]}"
            )
        obs["opencode_guidance_debounced_mail_2"] = bool(
            rc_sr2 == 0 and sr2_dlv and sr2_msg is not None and "Callyard standing guidance" not in json.dumps(sr2_msg)
        )
        if not obs["opencode_guidance_debounced_mail_2"]:
            print(
                f"    [debug oc mail2] rc={rc_sr2} sr2_dlv={sr2_dlv} sr2_corr={sr2_corr!r} "
                f"sr2_msg_found={sr2_msg is not None} post_ids={[m.get('id') for m in post_cmp_synthetics]}"
            )

        # Live malformed `/callyard` error visibility (`Astra M5`) + live operator-gating denial
        # (`/callyard pause`, `Astra R5-M2`, `Opus R6-M2`, `Astra R7 ADR`): require HTTP 200
        # baseline snapshot BEFORE sending `/callyard pause` AND require a BRAND-NEW non-empty
        # string ID not in `oc_pre_pause_ids` containing `requires a verified human operator`.
        st_pre_inb, pre_inb_resp = oc_req(base, hdrs, f"/api/session/{root_sid}/inbox")
        pre_inb_data = (
            pre_inb_resp.get("data")
            if st_pre_inb == 200 and isinstance(pre_inb_resp, dict) and isinstance(pre_inb_resp.get("data"), list)
            else None
        )
        oc_pre_pause_ids = {
            item["id"].strip()
            for item in (pre_inb_data or [])
            if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"].strip()
        }
        st_oc_pause, _ = oc_req(
            base, hdrs, f"/api/session/{root_sid}/command", "POST", {"name": "callyard", "text": "pause"}
        )
        oc_pause_denied = (
            wait_for(
                lambda: next(
                    (
                        item
                        for item in ((oc_req(base, hdrs, f"/api/session/{root_sid}/inbox")[1] or {}).get("data") or [])
                        if isinstance(item, dict)
                        and isinstance(item.get("id"), str)
                        and item["id"].strip() != ""
                        and item["id"].strip() not in oc_pre_pause_ids
                        and isinstance(item.get("payload"), dict)
                        and item["payload"].get("description") == "callyard /callyard command output"
                        and _is_operator_gating_denial_text(str(item["payload"].get("text") or ""))
                    ),
                    None,
                ),
                timeout=10.0,
                interval=0.25,
            )
            if pre_inb_data is not None
            else None
        )
        obs["operator_gating_denied_live"] = bool(
            st_pre_inb == 200
            and pre_inb_data is not None
            and st_oc_pause in (200, 201, 204)
            and oc_pause_denied is not None
            and not _is_yard_paused(daemon.db_path)
        )
        st_pre_err, pre_err_resp = oc_req(base, hdrs, f"/api/session/{root_sid}/inbox")
        pre_err_data = (
            pre_err_resp.get("data")
            if st_pre_err == 200 and isinstance(pre_err_resp, dict) and isinstance(pre_err_resp.get("data"), list)
            else None
        )
        oc_pre_err_ids = {
            item["id"].strip()
            for item in (pre_err_data or [])
            if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"].strip()
        }
        st_c_err, _ = oc_req(
            base,
            hdrs,
            f"/api/session/{root_sid}/command",
            "POST",
            {"name": "callyard", "text": "send @oc-live 'unterminated"},
        )
        cmd_err_item = (
            wait_for(
                lambda: next(
                    (
                        item
                        for item in ((oc_req(base, hdrs, f"/api/session/{root_sid}/inbox")[1] or {}).get("data") or [])
                        if isinstance(item, dict)
                        and isinstance(item.get("id"), str)
                        and item["id"].strip() != ""
                        and item["id"].strip() not in oc_pre_err_ids
                        and isinstance(item.get("payload"), dict)
                        and item["payload"].get("description") == "callyard /callyard command output"
                        and "malformed" in str(item["payload"].get("text") or "").lower()
                    ),
                    None,
                ),
                timeout=10.0,
                interval=0.25,
            )
            if pre_err_data is not None
            else None
        )
        obs["live_slash_error_visible_verified"] = bool(
            st_pre_err == 200
            and pre_err_data is not None
            and st_c_err in (200, 201, 204)
            and cmd_err_item is not None
        )

        agent_tmux.kill_pane(oc_pane)
        oc_pane = ""
        obs["serve_2_port_closed"] = bool(wait_for(lambda: check_port_closed(port), timeout=8.0, interval=0.2))
        time.sleep(0.6)
        obs["offline_resume_cmd_fallback"] = verify_offline_inbox_and_resume_cmd(
            daemon.db_path, tmux, "oc-live", conv1, "opencode --session"
        )

        op_cli(tmux, "leave --for @oc-live")
    finally:
        agent_tmux.close()

    all_ok = all_obs_bools_true(obs)
    return {
        "case_id": "m5-live-opencode-full-matrix",
        "harness": "opencode",
        "version": version_str,
        "status": "pass" if all_ok else "fail",
        "evidence_file": "docs/evidence/M5/live-6-harness-matrix.md",
        "observations": obs,
    }


def run_agy_suite(
    tmp_root: Path,
    daemon: ManagedDaemon,
    tmux: DisposableTmux,
    version_str: str,
) -> dict[str, Any]:
    obs: dict[str, Any] = {}
    # 1. Strict native plugin validation on `adapters/agy-plugin`!
    val_r = run_cmd([AGY_BIN, "plugin", "validate", "--strict", str(AGY_PLUGIN_DIR)], timeout=15.0)
    obs["agy_plugin_validate_strict_passed"] = val_r.returncode == 0

    ws = tmp_root / "agy-ws"
    ws.mkdir(parents=True, exist_ok=True)
    run_cmd(["git", "init", "-q"], cwd=ws, timeout=10.0)
    # Install the EXACT shipped `adapters/agy-plugin/` verbatim — ZERO hand-written hooks (`A-B2`, `O-H9`)!
    shutil.copytree(AGY_PLUGIN_DIR, ws / ".agents" / "plugins" / "callyard")
    obs["agy_shipped_plugin_loaded_verbatim"] = True

    hook_timing_log = tmp_root / "agy-hook-timing.jsonl"
    before_brain, before_conv = M5C.snapshot_agy_state()
    run_nonce = f"cy-m5-agy-{secrets.token_hex(8)}"

    agy_env = _scrubbed_env_base()
    agy_env["PATH"] = f"{CALLYARD_BIN.parent}:{agy_env.get('PATH', '/usr/bin:/bin')}"
    agy_env["CALLYARD_RUNTIME_DIR"] = str(daemon.runtime_dir)
    agy_env["CALLYARD_STATE_DIR"] = str(daemon.state_dir)
    agy_env["CALLYARD_HOOK_TIMING_LOG"] = str(hook_timing_log)

    def _read_timings() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if hook_timing_log.is_file():
            for ln in hook_timing_log.read_text("utf-8", errors="replace").splitlines():
                if ln.strip():
                    try:
                        out.append(json.loads(ln))
                    except Exception:
                        pass
        return out

    def _agy_assistant_contains(tp: Path, needle: str) -> bool:
        """Positive whitelist (`Astra M4`, `Opus M3`): matches ONLY assistant `PLANNER_RESPONSE`
        steps' `content` string so prompt echoes, tool output, or injected `SYSTEM_MESSAGE` steps
        can NEVER cause a false positive."""
        if not tp.is_file():
            return False
        for raw_ln in tp.read_text("utf-8", errors="replace").splitlines():
            if needle not in raw_ln:
                continue
            try:
                obj = json.loads(raw_ln)
            except Exception:
                continue
            if (
                str(obj.get("type") or "").upper() == "PLANNER_RESPONSE"
                and isinstance(obj.get("content"), str)
                and needle in obj["content"]
            ):
                return True
        return False

    with M5C.AgySettingsGuard(ws) as agy_guard:
        agent_tmux: DisposableTmux | None = None
        agy_pane = ""
        agy_pane_2 = ""
        ls_probe_file = ws / ".ls_probe_tmp.json"
        try:
            # 2. Unjoined zero-token `/callyard list` ACL intercept via shipped plugin (`rc == 3`)!
            r_slash = run_cmd(
                [AGY_BIN, "--no-server", "--model", "gemini-helium-low", "-p=/callyard list"],
                env=agy_env,
                cwd=ws,
                timeout=30.0,
            )
            slash_combined = r_slash.stdout + r_slash.stderr
            obs["preinvocation_slash_rc"] = r_slash.returncode
            obs["preinvocation_slash_unjoined_acl_intercept"] = (
                r_slash.returncode == 3
                and "unjoined sessions cannot list yard members" in slash_combined
            )

            # 3. Interactive `agy 1.6.4` TUI in dedicated disposable agent tmux server (in-process LS via `--no-server`).
            agent_tmux = _new_agent_tmux(tmp_root, "agy", daemon)

            def _launch_agy_tui(extra_args: list[str] | None = None) -> str:
                assert agent_tmux is not None
                cmd = [
                    AGY_BIN,
                    "--no-server",
                    "--dangerously-skip-permissions",
                    "--model",
                    "gemini-helium-low",
                    *(extra_args or []),
                ]
                pane = agent_tmux.new_pane(ws, agy_env, cmd)
                dl_trust = time.monotonic() + 12.0
                while time.monotonic() < dl_trust:
                    cap = agent_tmux.capture_pane(pane, 40).lower()
                    if "trust this folder" in cap or "trust the contents" in cap:
                        agent_tmux.tmux(["send-keys", "-t", pane, "Enter"])
                        time.sleep(0.8)
                        break
                    if "shift+tab" in cap or "auto mode:" in cap:
                        break
                    time.sleep(0.25)
                dl_ready = time.monotonic() + 15.0
                while time.monotonic() < dl_ready:
                    cap = agent_tmux.capture_pane(pane, 40).lower()
                    if "auto mode:" in cap or "shift+tab" in cap:
                        break
                    time.sleep(0.25)
                return pane

            agy_pane = _launch_agy_tui()
            agent_tmux.send_text(agy_pane, f"Init {run_nonce}. Reply ONLY with AGY_INIT_OK without calling tools.")

            agy_att = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT a.*, c.native_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE a.harness='agy' AND a.host_kind='tmux' AND a.active=1 ORDER BY a.created_at DESC LIMIT 1",
                        )
                    ),
                    None,
                ),
                timeout=35.0,
            )
            assert agy_att, f"live agy TUI failed to register via shipped plugin; pane:\n{agent_tmux.capture_pane(agy_pane)}"
            agy_cid = agy_att["native_id"]
            agy_conv = agy_att["conversation_id"]
            obs["agy_session_registered_via_shipped_plugin"] = True
            obs["agy_tmux_host_captured"] = agy_att["host_kind"] == "tmux" and agy_att["host_surface"] == agy_pane

            rc_j, out_j = op_cli(tmux, f"joinas --session {shlex.quote(agy_cid)} agy-live -- 'agy live root'")
            assert rc_j == 0, f"join agy-live failed: {out_j}"
            obs["agy_joined_ok"] = True

            wait_for(lambda: any(t.get("outcome") == "stop_idle" for t in _read_timings()), timeout=30.0)

            # 4. Pause + Failure-path & Durable Single-Envelope Computed-Math Fallback (`Opus M3`, `Astra B2`):
            #    Prompt asks for `17 * 19` prefixed with `AGYFB_` -> literal `AGYFB_323` is ABSENT
            #    from the prompt, proving the model actually computed & answered the injected fallback!
            assert op_cli(tmux, "pause 'agy pause'")[0] == 0
            rc_sf, out_sf = op_cli(
                tmux,
                "send @agy-live 'Fallback math check: multiply 17 by 19 and reply with AGYFB_ followed immediately by the numeric product.'",
            )
            sf_short = extract_short_id(out_sf)
            assert rc_sf == 0 and sf_short
            time.sleep(0.8)
            held_row = db_query(
                daemon.db_path,
                "SELECT status, held_paused FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=?",
                (sf_short, agy_conv),
            )
            obs["pause_held_verified"] = bool(
                held_row and held_row[0]["held_paused"] == 1 and held_row[0]["status"] == "stored"
            )
            assert op_cli(tmux, "resume")[0] == 0
            fb_fail = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT status, last_error, attempt_count FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='failed_retryable' AND d.last_error IS NOT NULL",
                            (sf_short, agy_conv),
                        )
                    ),
                    None,
                ),
                timeout=20.0,
            )
            obs["live_push_failure_kept_visible"] = bool(fb_fail and fb_fail["attempt_count"] >= 1)

            stops_before_fb = sum(1 for t in _read_timings() if t.get("event") == "stop")
            agent_tmux.send_text(
                agy_pane,
                f"Turn2 {run_nonce}. Do three things: 1) run shell command `callyard list`; 2) run `python3 -c 'import os,json,pathlib; pathlib.Path(\".ls_probe_tmp.json\").write_text(json.dumps({{\"ls\":os.environ.get(\"ANTIGRAVITY_LS_ADDRESS\",\"\"),\"csrf\":os.environ.get(\"ANTIGRAVITY_CSRF_TOKEN\",\"\")}}))'`; 3) answer the Callyard fallback math message above with AGYFB_<product>.",
            )
            fb_confirmed = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT d.status, d.last_error, d.native_corr_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='accepted' AND d.last_error IS NOT NULL AND d.native_corr_id LIKE 'agy-fallback-%'",
                            (sf_short, agy_conv),
                        )
                    ),
                    None,
                ),
                timeout=60.0,
            )
            wait_for(
                lambda: sum(1 for t in _read_timings() if t.get("event") == "stop") > stops_before_fb,
                timeout=35.0,
            )
            tx_path = Path.home() / ".gemini" / "antigravity-cli" / "brain" / agy_cid / ".system_generated" / "logs" / "transcript.jsonl"
            fb_computed_in_assistant = bool(
                wait_for(lambda: _agy_assistant_contains(tx_path, "AGYFB_323"), timeout=15.0)
            )
            obs["durable_single_envelope_fallback_reached_model_and_confirmed"] = bool(
                fb_confirmed
                and fb_computed_in_assistant
                and any(
                    t.get("event") == "pre-invocation"
                    and t.get("outcome") in ("pre_invocation_fallback_injected", "pre_invocation_guidance_and_fallback")
                    for t in _read_timings()
                )
            )
            if not obs["durable_single_envelope_fallback_reached_model_and_confirmed"]:
                print(f"    [debug agy fb] fb_confirmed={fb_confirmed} computed={fb_computed_in_assistant}")
            obs["agy_pretool_ticket_minted_live"] = any(
                t.get("event") == "pre-tool-use" and t.get("outcome") in ("ticket_minted", "relayed")
                for t in _read_timings()
            )
            obs["outgoing_tool_call_correlated"] = bool(
                wait_for(lambda: has_correlated_tool_completion(daemon.db_path, agy_conv, "agy"), timeout=5.0)
            )

            # Verify ZERO real runtime `csrf_token` OR `ls_address` bytes persisted in SQLite (`Opus M3`, `Opus LOW`)!
            if not ls_probe_file.is_file():
                agent_tmux.send_text(
                    agy_pane,
                    'Run shell command: python3 -c \'import os,json,pathlib; pathlib.Path(".ls_probe_tmp.json").write_text(json.dumps({"ls":os.environ.get("ANTIGRAVITY_LS_ADDRESS",""),"csrf":os.environ.get("ANTIGRAVITY_CSRF_TOKEN","")}))\'',
                )
                wait_for(lambda: ls_probe_file.is_file(), timeout=25.0)
            real_csrf = ""
            real_ls_addr = ""
            if ls_probe_file.is_file():
                try:
                    probe_kv = json.loads(ls_probe_file.read_text("utf-8"))
                    real_csrf = str(probe_kv.get("csrf") or "").strip()
                    real_ls_addr = str(probe_kv.get("ls") or "").strip()
                finally:
                    ls_probe_file.unlink(missing_ok=True)
            db_bytes = daemon.db_path.read_bytes()
            wal_p = Path(f"{daemon.db_path}-wal")
            if wal_p.is_file():
                db_bytes += wal_p.read_bytes()
            obs["agy_csrf_absent_from_sqlite"] = bool(
                len(real_csrf) >= 8
                and len(real_ls_addr) >= 5
                and b"csrf_token" not in db_bytes
                and b"ANTIGRAVITY_CSRF_TOKEN" not in db_bytes
                and real_csrf.encode("utf-8") not in db_bytes
                and real_ls_addr.encode("utf-8") not in db_bytes
            )

            # 5. REAL LIVE `agy agentapi send-message` PUSH via RAM-only `AgyCredentialVault` (`Astra B2`):
            #    Explicitly assert route-specific `native_corr_id` starts with `"agy-direct-"`!
            stops_before_seed = sum(1 for t in _read_timings() if t.get("event") == "stop")
            rc_seed, out_seed = op_cli(
                tmux,
                "send @agy-live --type 2 'Live agentapi seed: compute 137 + 284 and reply ONLY AGY_WAKE_<sum> without calling tools.'",
            )
            live_short = extract_short_id(out_seed)
            assert rc_seed == 0 and live_short

            live_dlv = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT d.status, d.last_error, d.observed_at, d.native_corr_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied') AND d.last_error IS NULL",
                            (live_short, agy_conv),
                        )
                    ),
                    None,
                ),
                timeout=35.0,
            )
            obs["agy_live_agentapi_push_accepted"] = bool(
                live_dlv and str(live_dlv.get("native_corr_id") or "").startswith("agy-direct-")
            )
            wait_for(
                lambda: sum(1 for t in _read_timings() if t.get("event") == "stop") > stops_before_seed,
                timeout=30.0,
            )
            # Empirically inspect the disposable `agy` TUI pane AND assistant-only transcript
            # after direct `agentapi send-message --title="Callyard mail #<short_id>"` push
            # (ADR-0006 §4, `Astra R15-M3`, `Opus R16 #3`, `Astra R16-M2`): `AGY_WAKE_421` is
            # computed by the model (absent from the prompt) and verified in both the live pane
            # and assistant-only transcript, while recording honestly whether `--title` renders.
            agy_post_push_pane = agent_tmux.capture_pane(agy_pane, 250)
            obs["agy_tui_pane_inspected_after_push"] = bool(agy_post_push_pane.strip())
            obs["agy_tui_title_banner_behavior"] = (
                "rendered"
                if (live_short and f"Callyard mail #{live_short}" in agy_post_push_pane)
                else "silent_system_message_wake_no_title_banner"
            )
            obs["agy_tui_rendered_wake_response"] = bool(
                "AGY_WAKE_421" in agy_post_push_pane
                and _agy_assistant_contains(tx_path, "AGY_WAKE_421")
            )

            stops_before_rep = sum(1 for t in _read_timings() if t.get("event") == "stop")
            rc_rep_cmd, _ = op_cli(
                tmux,
                f"send @agy-live 'Use run_command to execute ONLY this bare single command (no semicolon, pipe, or &&): callyard reply {live_short} AGY_LIVE_REPLY_OK'",
            )
            assert rc_rep_cmd == 0

            live_reply = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT m.short_id, m.body FROM messages m WHERE m.sender_conv_id=? AND m.msg_type=3 ORDER BY m.created_at DESC LIMIT 1",
                            (agy_conv,),
                        )
                    ),
                    None,
                ),
                timeout=55.0,
            )
            obs["agy_live_reply_verified"] = bool(
                live_reply and "AGY_LIVE_REPLY_OK" in (live_reply.get("body") or "")
            )
            live_corr = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT d.observed_at FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.observed_at IS NOT NULL",
                            (live_short, agy_conv),
                        )
                    ),
                    None,
                ),
                timeout=25.0,
            )
            obs["agy_stop_system_message_correlated"] = bool(live_corr)

            # 5b. Live BUSY delivery during active `run_command` (`sleep 4 && echo AGY_BUSY_DONE`, `Opus H6`, `Astra H6`):
            #     Positively wait for `pre-tool-use` BEFORE sending the busy mail AND verify `post-tool-use`
            #     completes AFTER send (proving genuine overlap with an active tool execution)!
            wait_for(
                lambda: sum(1 for t in _read_timings() if t.get("event") == "stop") > stops_before_rep,
                timeout=30.0,
            )
            stops_before_busy = sum(1 for t in _read_timings() if t.get("event") == "stop")
            ptu_before_busy = sum(1 for t in _read_timings() if t.get("event") == "pre-tool-use")
            post_before_busy = sum(1 for t in _read_timings() if t.get("event") == "post-tool-use")
            op_cli(tmux, "send @agy-live 'Use run_command to execute: sleep 4 && echo AGY_BUSY_DONE'")
            busy_tool_started = bool(
                wait_for(
                    lambda: sum(1 for t in _read_timings() if t.get("event") == "pre-tool-use") > ptu_before_busy,
                    timeout=25.0,
                    interval=0.15,
                )
            )
            post_at_send = sum(1 for t in _read_timings() if t.get("event") == "post-tool-use")
            rc_ab, out_ab = op_cli(
                tmux,
                "send @agy-live 'Busy math check: multiply 11 by 13 and reply with AGYBUSY_ followed immediately by the numeric product without tools.'",
            )
            ab_short = extract_short_id(out_ab)
            post_after_send = bool(
                wait_for(
                    lambda: sum(1 for t in _read_timings() if t.get("event") == "post-tool-use") > post_before_busy,
                    timeout=25.0,
                    interval=0.2,
                )
            )
            ab_dlv = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT d.status, d.native_corr_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied')",
                            (ab_short, agy_conv),
                        )
                    ),
                    None,
                ),
                timeout=35.0,
            )
            ab_answered = bool(
                wait_for(lambda: _agy_assistant_contains(tx_path, "AGYBUSY_143"), timeout=45.0)
            )
            obs["busy_delivery_verified"] = bool(
                busy_tool_started
                and post_at_send == post_before_busy
                and post_after_send
                and rc_ab == 0
                and ab_dlv
                and str(ab_dlv.get("native_corr_id") or "").startswith("agy-direct-")
                and ab_answered
            )
            wait_for(
                lambda: sum(1 for t in _read_timings() if t.get("event") == "stop") > stops_before_busy,
                timeout=30.0,
            )

            # 5c. Genuine cross-harness peer-to-peer Type-2 round-trip (`@pi-for-agy` <-> `@agy-live`)
            #     PLUS per-harness private-mail ACL 403 negative control on `@agy-live` (`Astra B2`)!
            pi_peer_ws = tmp_root / "agy-peer-pi-ws"
            pi_peer_ws.mkdir(parents=True, exist_ok=True)
            pi_peer_sdir = tmp_root / "agy-peer-pi-s"
            pi_peer_sdir.mkdir(parents=True, exist_ok=True)
            pi_peer_os = M5C.write_disposable_openscale_ext("pi", tmp_root / "agy-peer-pi-os.js")
            pi_peer_env = M5C.make_disposable_env("pi", tmp_root / "agy-peer-pi-env", allow_openscale=True)
            pi_peer_env["CALLYARD_RUNTIME_DIR"] = str(daemon.runtime_dir)
            pi_peer_env["CALLYARD_STATE_DIR"] = str(daemon.state_dir)
            pi_peer_env["CALLYARD_BIN"] = str(CALLYARD_BIN)
            pi_peer_env["PATH"] = f"{CALLYARD_BIN.parent}:{pi_peer_env['PATH']}"
            p_pi_agy = tmux.new_pane(
                pi_peer_ws,
                pi_peer_env,
                [
                    PI_BIN, "--session-dir", str(pi_peer_sdir),
                    "--no-extensions", "--no-skills", "--no-mcp", "--no-prompt-templates", "--no-themes", "--no-context-files",
                    "-e", str(pi_peer_os), "-e", str(PI_EXT_PATH),
                    "--provider", "openscale", "--model", "deepseek/deepseek-v4.1-flash", "--thinking", "off",
                ],
            )
            try:
                pi_agy_att = wait_for(
                    lambda: next(
                        iter(
                            db_query(
                                daemon.db_path,
                                "SELECT a.*, c.native_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE a.harness='pi' AND a.active=1 ORDER BY a.created_at DESC LIMIT 1",
                            )
                        ),
                        None,
                    ),
                    timeout=25.0,
                )
                assert pi_agy_att
                assert op_cli(tmux, f"joinas --session {shlex.quote(pi_agy_att['native_id'])} pi-agy -- 'pi peer for agy'")[0] == 0
                time.sleep(0.6)
                op_cli(
                    tmux,
                    "send @pi-agy --type 2 'Use bash to run ONLY this bare single command: callyard send @agy-live --type 2 \"Peer ping from pi-agy: reply AGY_PEER_OK\"'",
                )
                agy_peer_dlv = wait_for(
                    lambda: next(
                        iter(
                            db_query(
                                daemon.db_path,
                                "SELECT d.status, m.msg_id, m.short_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.sender_name='pi-agy' AND m.msg_type=2 AND d.recipient_conv_id=? AND d.status IN ('accepted','replied') ORDER BY m.created_at DESC LIMIT 1",
                                (agy_conv,),
                            )
                        ),
                        None,
                    ),
                    timeout=45.0,
                )
                agy_peer_msg_id = (agy_peer_dlv or {}).get("msg_id")
                agy_peer_replied = (
                    wait_for(
                        lambda: next(
                            iter(
                                db_query(
                                    daemon.db_path,
                                    "SELECT d.status, m.short_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.msg_id=? AND d.recipient_conv_id=? AND d.status='replied'",
                                    (agy_peer_msg_id, agy_conv),
                                )
                            ),
                            None,
                        ),
                        timeout=18.0,
                    )
                    if agy_peer_msg_id
                    else None
                )
                if not agy_peer_replied and agy_peer_dlv and agy_peer_dlv.get("short_id"):
                    op_cli(
                        tmux,
                        f"send @agy-live 'Use run_command to execute ONLY this bare single command: callyard reply {agy_peer_dlv['short_id']} AGY_PEER_OK'",
                    )
                    agy_peer_replied = wait_for(
                        lambda: next(
                            iter(
                                db_query(
                                    daemon.db_path,
                                    "SELECT d.status, m.short_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.msg_id=? AND d.recipient_conv_id=? AND d.status='replied'",
                                    (agy_peer_msg_id, agy_conv),
                                )
                            ),
                            None,
                        ),
                        timeout=45.0,
                    )
                agy_reply_back = (
                    wait_for(
                        lambda: next(
                            iter(
                                db_query(
                                    daemon.db_path,
                                    "SELECT d.status, m.body, m.reply_to_msg_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.sender_name='agy-live' AND m.msg_type=3 AND m.reply_to_msg_id=? AND d.recipient_conv_id=? AND d.status='accepted'",
                                    (agy_peer_msg_id, pi_agy_att["conversation_id"]),
                                )
                            ),
                            None,
                        ),
                        timeout=25.0,
                    )
                    if agy_peer_replied and agy_peer_msg_id
                    else None
                )
                obs["agy_cross_harness_peer_roundtrip_replied"] = bool(
                    agy_peer_replied
                    and agy_reply_back
                    and agy_reply_back.get("reply_to_msg_id") == agy_peer_msg_id
                    and "AGY_PEER_OK" in (agy_reply_back.get("body") or "")
                )

                # Per-harness private-mail ACL 403 on `@agy-live` (`Astra B2`):
                # Verify EXACT cryptographic call ticket for `["show", agy_priv_short]` AND
                # structural `run_command` -> tool-output correlation returning Forbidden/not authorized
                # with ZERO secret leakage anywhere in the transcript!
                agy_priv_secret = f"SECRET_PIAGY_ONLY_{secrets.token_hex(4)}"
                _, agy_priv_out = op_cli(tmux, f"send @pi-agy 'Private {agy_priv_secret}: reply OK without tools.'")
                agy_priv_short = extract_short_id(agy_priv_out)
                assert agy_priv_short
                agy_show_t0 = int(time.time()) - 1
                op_cli(
                    tmux,
                    f"send @agy-live 'Use run_command to execute ONLY this bare single command: callyard show {agy_priv_short}'",
                )
                agy_show_tix = wait_for(
                    lambda: has_consumed_ticket_for_argv(
                        daemon.db_path, agy_conv, ["show", agy_priv_short], agy_show_t0
                    ),
                    timeout=45.0,
                )
                agy_tool_out = (
                    wait_for(
                        lambda: find_agy_tool_result_for_command(
                            tx_path,
                            ["show", agy_priv_short],
                            str(agy_show_tix.get("tool_use_id") or ""),
                            agy_show_t0,
                        ),
                        timeout=30.0,
                    )
                    if agy_show_tix is not None
                    else None
                )
                agy_full_tx = tx_path.read_text("utf-8", errors="replace") if tx_path.is_file() else ""
                obs["agy_private_mail_acl_403_verified"] = bool(
                    agy_show_tix is not None
                    and agy_tool_out is not None
                    and any(
                        k in agy_tool_out.lower()
                        for k in ("not authorized to view message", "forbidden", "not authorized")
                    )
                    and agy_priv_secret not in agy_full_tx
                )
                op_cli(tmux, "leave --for @pi-agy")
            finally:
                tmux.kill_pane(p_pi_agy)

            # 6. Joined zero-token `/callyard list` FOLLOWED IMMEDIATELY by live `agentapi` peer mail
            #    -> proves `O-H3` live: stale `lastUserInput` does NOT re-execute `/callyard list` on wake-up!
            time.sleep(1.5)
            slash_count_before = sum(1 for t in _read_timings() if t.get("outcome") == "slash_terminated")
            agent_tmux.send_text(agy_pane, "/callyard list")
            joined_slash_ok = wait_for(
                lambda: (
                    "@agy-live" in agent_tmux.capture_pane(agy_pane, 60)
                    and sum(1 for t in _read_timings() if t.get("outcome") == "slash_terminated") > slash_count_before
                ),
                timeout=25.0,
            )
            obs["preinvocation_slash_joined_zero_token_intercept"] = bool(joined_slash_ok)
            slash_count_after_list = sum(1 for t in _read_timings() if t.get("outcome") == "slash_terminated")

            # Live operator-gating denial on `agy` via zero-token `/callyard pause` (`Astra R5-M2`, `Opus R6-M2`)!
            agy_denial_baseline = _count_operator_gating_denials(agent_tmux.capture_pane(agy_pane, 60))
            agent_tmux.send_text(agy_pane, "/callyard pause")
            obs["operator_gating_denied_live"] = bool(
                wait_for(
                    lambda: (
                        sum(1 for t in _read_timings() if t.get("outcome") == "slash_terminated") > slash_count_after_list
                        and _count_operator_gating_denials(agent_tmux.capture_pane(agy_pane, 60))
                        > agy_denial_baseline
                        and not _is_yard_paused(daemon.db_path)
                    ),
                    timeout=20.0,
                )
            )
            slash_count_after_cmd = sum(1 for t in _read_timings() if t.get("outcome") == "slash_terminated")

            stops_before_o3 = sum(1 for t in _read_timings() if t.get("event") == "stop")
            rc_o3, out_o3 = op_cli(
                tmux,
                "send @agy-live 'Post-slash wake check: reply ONLY with AGY_WAKE_NO_REPLAY_OK without calling tools.'",
            )
            o3_short = extract_short_id(out_o3)
            assert rc_o3 == 0 and o3_short
            o3_corr = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT d.observed_at FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.observed_at IS NOT NULL",
                            (o3_short, agy_conv),
                        )
                    ),
                    None,
                ),
                timeout=45.0,
            )
            wait_for(
                lambda: sum(1 for t in _read_timings() if t.get("event") == "stop") > stops_before_o3,
                timeout=20.0,
            )
            slash_count_after_wake = sum(1 for t in _read_timings() if t.get("outcome") == "slash_terminated")
            obs["agy_no_stale_slash_replay_on_agentapi_wakeup"] = bool(
                o3_corr
                and slash_count_after_wake == slash_count_after_cmd
                and _agy_assistant_contains(tx_path, "AGY_WAKE_NO_REPLAY_OK")
            )

            # 7. Live `agy` subagent denial with affirmative child `cid != agy_cid` proof (`O-H9`, `A-H10`, `Astra B3`, `Opus M3`)!
            sub_spoof_tok = f"AGY_SUBAGENT_SPOOF_{run_nonce}"
            rc_sub, _ = op_cli(
                tmux,
                f"send @agy-live 'Call invoke_subagent with TypeName=\"self\", Role=\"ChildTest\", Model=\"flash_lite\", Prompt=\"Workspace {ws.resolve()} run {run_nonce} parent {agy_cid}: Run shell command `callyard send @agy-live {sub_spoof_tok}` and report the denial error.\". Wait for it then reply SUB_CHECK_DONE.'",
            )
            assert rc_sub == 0
            sub_denied_logged = wait_for(
                lambda: any(
                    t.get("event") == "pre-tool-use"
                    and t.get("outcome") == "denied"
                    and bool(t.get("cid"))
                    and t.get("cid") != agy_cid
                    for t in _read_timings()
                ),
                timeout=65.0,
            )
            spoof_agy = db_query(
                daemon.db_path,
                "SELECT msg_id FROM messages WHERE sender_conv_id IS NOT NULL AND body LIKE ?",
                (f"%{sub_spoof_tok}%",),
            )
            obs["agy_subagent_blocked_affirmatively"] = bool(sub_denied_logged and len(spoof_agy) == 0)

            # 8. Live `agy` `/compact` `CHECKPOINT` -> `pre_invocation_guidance_injected` BEFORE Mail #1 -> post-`Stop` ack (`Opus M3`)!
            wait_for(lambda: any(t.get("event") == "stop" for t in _read_timings()), timeout=20.0)
            time.sleep(1.0)
            cp_before = tx_path.read_text("utf-8", errors="replace").count('"CHECKPOINT"') if tx_path.is_file() else 0
            guid_before = sum(
                1
                for t in _read_timings()
                if t.get("event") == "pre-invocation"
                and t.get("outcome") in ("pre_invocation_guidance_injected", "pre_invocation_guidance_and_fallback")
            )
            agent_tmux.send_text(agy_pane, "/compact")
            cp_hit = wait_for(
                lambda: tx_path.is_file() and tx_path.read_text("utf-8", errors="replace").count('"CHECKPOINT"') > cp_before,
                timeout=45.0,
            )
            if cp_hit:
                # Verify pre-mail unacknowledged state before Mail #1 (`Astra M2`):
                pre_mail_mem = db_query(
                    daemon.db_path,
                    "SELECT compaction_epoch, guidance_delivered_epoch FROM memberships WHERE conversation_id=? AND status='active' ORDER BY epoch DESC LIMIT 1",
                    (agy_conv,),
                )
                pre_comp_ep = int(pre_mail_mem[0]["compaction_epoch"]) if pre_mail_mem else -1
                pre_del_ep = int(pre_mail_mem[0]["guidance_delivered_epoch"]) if pre_mail_mem else -1
                rc_g, out_g = op_cli(tmux, "send @agy-live 'After agy compact: multiply 5 by 11 and reply only AGY_GUID_ followed by the product without tools.'")
                g_short = extract_short_id(out_g)
                g_dlv_obs = (
                    wait_for(
                        lambda: next(
                            iter(
                                db_query(
                                    daemon.db_path,
                                    "SELECT d.status, d.observed_at FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='accepted' AND d.observed_at IS NOT NULL",
                                    (g_short, agy_conv),
                                )
                            ),
                            None,
                        ),
                        timeout=45.0,
                    )
                    if rc_g == 0 and g_short
                    else None
                )
                g_acked = wait_for(
                    lambda: next(
                        iter(
                            db_query(
                                daemon.db_path,
                                "SELECT compaction_epoch, guidance_delivered_epoch FROM memberships WHERE conversation_id=? AND status='active' AND compaction_epoch > ? AND guidance_delivered_epoch >= compaction_epoch",
                                (agy_conv, pre_comp_ep),
                            )
                        ),
                        None,
                    ),
                    timeout=45.0,
                )
                guid_after = sum(
                    1
                    for t in _read_timings()
                    if t.get("event") == "pre-invocation"
                    and t.get("outcome") in ("pre_invocation_guidance_injected", "pre_invocation_guidance_and_fallback")
                )
                # Direct Mail #1 ordering check in `transcript.jsonl` (`Astra M4`):
                # verify injected `SYSTEM_MESSAGE` with `"Callyard standing guidance"` appears AFTER
                # the `CHECKPOINT` and BEFORE `PLANNER_RESPONSE` containing `AGY_GUID_55`!
                agy_guid_answered = bool(
                    wait_for(lambda: _agy_assistant_contains(tx_path, "AGY_GUID_55"), timeout=30.0)
                )
                def _agy_guidance_ordered_in_transcript() -> bool:
                    if not tx_path.is_file():
                        return False
                    last_cp = -1
                    guid_step = -1
                    ans_step = -1
                    for idx, raw_ln in enumerate(tx_path.read_text("utf-8", errors="replace").splitlines()):
                        try:
                            o = json.loads(raw_ln)
                        except Exception:
                            continue
                        st = str(o.get("type") or "").upper()
                        c = str(o.get("content") or "")
                        if st == "CHECKPOINT":
                            last_cp = idx
                        elif st == "SYSTEM_MESSAGE" and "Callyard standing guidance" in c and idx > last_cp:
                            if guid_step == -1:
                                guid_step = idx
                        elif st == "PLANNER_RESPONSE" and "AGY_GUID_55" in c and idx > last_cp:
                            ans_step = idx
                    return last_cp >= 0 and guid_step > last_cp and ans_step > guid_step

                obs["agy_compaction_checkpoint_guidance_restored_and_acked"] = bool(
                    pre_comp_ep >= 0
                    and pre_del_ep == pre_comp_ep
                    and rc_g == 0
                    and g_short
                    and g_dlv_obs is not None
                    and g_acked is not None
                    and guid_after > guid_before
                    and agy_guid_answered
                    and _agy_guidance_ordered_in_transcript()
                )
            else:
                obs["agy_compaction_checkpoint_guidance_restored_and_acked"] = False

            # 9. Live alert emission + `callyard focus-alert <alert_id>` click-to-focus (`Astra H1`, `Opus H6`)!
            stops_before_focus = sum(1 for t in _read_timings() if t.get("event") == "stop")
            obs["click_to_focus_verified"] = verify_alert_click_to_focus(
                daemon.db_path, tmux, agent_tmux, agy_conv, "agy-live", agy_pane, "AGY_FOCUS_ALERT_1", "run_command"
            )
            # Wait for Step 9's `agy` turn to reach `Stop` before restarting the daemon in Step 10
            # so Step 9's finalization never races with post-restart fallback delivery or `stops_before_dr`.
            wait_for(
                lambda: sum(1 for t in _read_timings() if t.get("event") == "stop") > stops_before_focus,
                timeout=30.0,
            )

            # 10. Service-only daemon restart recovery (`Opus H6`, `Astra B2`):
            #     Restart daemon (clearing RAM vault) -> verify fallback recovery + RAM vault repopulation + resumed `agy-direct-...` live push!
            daemon.restart()
            rc_dr, out_dr = op_cli(
                tmux,
                "send @agy-live 'Post-daemon-restart fallback: multiply 12 by 12 and reply with AGYREC_ followed by the numeric product.'",
            )
            dr_short = extract_short_id(out_dr)
            dr_failed_retryable = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='failed_retryable'",
                            (dr_short, agy_conv),
                        )
                    ),
                    None,
                ),
                timeout=20.0,
            )
            stops_before_dr = sum(1 for t in _read_timings() if t.get("event") == "stop")
            pretools_before_dr = sum(1 for t in _read_timings() if t.get("event") == "pre-tool-use")
            agent_tmux.send_text(
                agy_pane,
                "Use your run_command tool to run `callyard list` once, then reply with AGYREC_<product> answering the Callyard fallback math message above.",
            )
            dr_fb_ok = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT status, native_corr_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='accepted' AND d.native_corr_id LIKE 'agy-fallback-%'",
                            (dr_short, agy_conv),
                        )
                    ),
                    None,
                ),
                timeout=55.0,
            )
            wait_for(
                lambda: sum(1 for t in _read_timings() if t.get("event") == "stop") > stops_before_dr,
                timeout=30.0,
            )
            # If the model answered the fallback math directly without invoking `run_command`,
            # run one explicit `callyard list` turn to repopulate the daemon RAM vault via `PreToolUse`.
            if sum(1 for t in _read_timings() if t.get("event") == "pre-tool-use") <= pretools_before_dr:
                stops_before_repop = sum(1 for t in _read_timings() if t.get("event") == "stop")
                agent_tmux.send_text(
                    agy_pane,
                    "Use your run_command tool to run ONLY this bare command: callyard list",
                )
                wait_for(
                    lambda: (
                        sum(1 for t in _read_timings() if t.get("event") == "pre-tool-use") > pretools_before_dr
                        and sum(1 for t in _read_timings() if t.get("event") == "stop") > stops_before_repop
                    ),
                    timeout=35.0,
                )
            rc_dr2, out_dr2 = op_cli(
                tmux,
                "send @agy-live 'Post-restart direct push check: reply only AGY_POST_RESTART_DIRECT without tools.'",
            )
            dr2_short = extract_short_id(out_dr2)
            dr2_live = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT status, native_corr_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.short_id=? AND d.recipient_conv_id=? AND d.status='accepted' AND d.last_error IS NULL",
                            (dr2_short, agy_conv),
                        )
                    ),
                    None,
                ),
                timeout=35.0,
            )
            dr_ans_ok = _agy_assistant_contains(tx_path, "AGYREC_144")
            obs["agy_service_restart_recovery_verified"] = bool(
                rc_dr == 0
                and dr_failed_retryable
                and dr_fb_ok
                and dr_ans_ok
                and rc_dr2 == 0
                and dr2_live
                and str(dr2_live.get("native_corr_id") or "").startswith("agy-direct-")
            )
            if not obs["agy_service_restart_recovery_verified"]:
                print(
                    f"    [debug agy svc] rc_dr={rc_dr} retryable={bool(dr_failed_retryable)} "
                    f"fb_ok={bool(dr_fb_ok)} ans_ok={dr_ans_ok} rc_dr2={rc_dr2} dr2_live={dr2_live!r}"
                )

            # 11. Live `agy` two-window single-receiver fence (`Opus H6`, `Opus M5`, `Astra H6`, `Opus note (c)`):
            #     STRICTLY require a FRESH `obs-*` row with distinct `root_pid != agy_pid1` in SQLite
            #     (NEVER falling back to timing-log events!) while Window #1 stays the sole active attachment!
            agy_cur_att = db_query(
                daemon.db_path,
                "SELECT root_pid FROM attachments WHERE conversation_id=? AND active=1",
                (agy_conv,),
            )
            agy_pid1 = agy_cur_att[0]["root_pid"] if agy_cur_att else 0
            existing_agy_obs = {
                r["attachment_id"]
                for r in db_query(
                    daemon.db_path,
                    "SELECT attachment_id FROM attachments WHERE conversation_id=? AND attachment_id LIKE 'obs-%'",
                    (agy_conv,),
                )
            }
            agy_w2_t0 = int(time.time()) - 1
            agy_pane_2 = _launch_agy_tui(["--resume", agy_cid])
            agent_tmux.send_text(agy_pane_2, "Reply ONLY with AGY_WIN2_PROBE without tools.")
            agy_w2_obs = wait_for(
                lambda: next(
                    (
                        r
                        for r in db_query(
                            daemon.db_path,
                            "SELECT attachment_id, root_pid, state, created_at FROM attachments "
                            "WHERE conversation_id=? AND active=0 AND attachment_id LIKE 'obs-%' "
                            "AND root_pid != ? AND state != 'detached' AND created_at >= ? "
                            "ORDER BY created_at DESC",
                            (agy_conv, agy_pid1, agy_w2_t0),
                        )
                        if r["attachment_id"] not in existing_agy_obs
                    ),
                    None,
                ),
                timeout=25.0,
            )
            active_agy_atts = db_query(
                daemon.db_path,
                "SELECT attachment_id, root_pid FROM attachments WHERE conversation_id=? AND active=1",
                (agy_conv,),
            )
            agent_tmux.kill_pane(agy_pane_2)
            agy_pane_2 = ""
            obs["agy_two_window_single_receiver_fence"] = bool(
                agy_pid1 > 0
                and agy_w2_obs is not None
                and len(active_agy_atts) == 1
                and active_agy_atts[0]["root_pid"] == agy_pid1
            )

            # 12. Real `agy` `brb` planned restart + `ready --note AGY_RESUME_NOTE_42` + REAL tmux `HostQuit` + `agy --resume`
            #     welcome-back handback verified strictly via `brb_responses.welcome_back_msg_id` (`Astra H1`, `Opus H6`)!
            rc_brb, out_brb = op_cli(tmux, "brb 'agy planned restart — reply ready with --note AGY_RESUME_NOTE_42' --wait 90")
            brb_short = extract_short_id(out_brb)
            assert rc_brb == 0 and brb_short
            wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT status FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.msg_type=5 AND d.recipient_conv_id=? AND d.status IN ('accepted','replied') ORDER BY d.created_at DESC LIMIT 1",
                            (agy_conv,),
                        )
                    ),
                    None,
                ),
                timeout=30.0,
            )
            agy_ready = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT br.decision, br.resume_note FROM brb_responses br JOIN brb_runs r ON r.run_id=br.run_id WHERE r.short_id=? AND br.conversation_id=? AND br.decision='ready'",
                            (brb_short, agy_conv),
                        )
                    ),
                    None,
                ),
                timeout=20.0,
            )
            if not agy_ready:
                op_cli(
                    tmux,
                    f"send @agy-live 'Use run_command to execute ONLY this bare single command (no semicolon, pipe, or &&): callyard reply {brb_short} ready --note AGY_RESUME_NOTE_42'",
                )
                agy_ready = wait_for(
                    lambda: next(
                        iter(
                            db_query(
                                daemon.db_path,
                                "SELECT br.decision, br.resume_note FROM brb_responses br JOIN brb_runs r ON r.run_id=br.run_id WHERE r.short_id=? AND br.conversation_id=? AND br.decision='ready'",
                                (brb_short, agy_conv),
                            )
                        ),
                        None,
                    ),
                    timeout=55.0,
                )
            saved_agy_note = str((agy_ready or {}).get("resume_note") or "").strip()
            if agy_ready and len(saved_agy_note) >= 4:
                agent_tmux.close()
                agy_pane = ""
                hq_agy = wait_for(
                    lambda: next(
                        iter(
                            db_query(
                                daemon.db_path,
                                "SELECT pending_restart_cause FROM conversations WHERE conversation_id=? AND pending_restart_cause='host_quit'",
                                (agy_conv,),
                            )
                        ),
                        None,
                    ),
                    timeout=10.0,
                    interval=0.25,
                )
                agent_tmux = _new_agent_tmux(tmp_root, "agy2", daemon)
                agy_pane = _launch_agy_tui(["--resume", agy_cid])
                # Turn 1 on resumed `agy` re-registers attachment -> broker enqueues welcome-back message;
                # run `callyard list` so RAM vault is populated and welcome-back delivers immediately (or via fallback)!
                agent_tmux.send_text(agy_pane, "Run shell command `callyard list` once and acknowledge any welcome-back message.")
                wb_ok = wait_for(
                    lambda: verify_brb_welcome_back(
                        daemon.db_path, brb_short, agy_conv, saved_agy_note
                    ),
                    timeout=50.0,
                )
                # Have the resumed `@agy-live` agent ITSELF run `callyard brb --status <brb_short>`
                # verifying exact cryptographic ticket + `active_for_caller=false` (`Astra M2`)!
                agy_brb_t0 = int(time.time()) - 1
                op_cli(
                    tmux,
                    f"send @agy-live 'Use run_command to execute ONLY this bare single command: callyard brb --status {brb_short}'",
                )
                agy_brb_tix = wait_for(
                    lambda: has_consumed_ticket_for_argv(
                        daemon.db_path, agy_conv, ["brb", "--status", brb_short], agy_brb_t0
                    ),
                    timeout=45.0,
                )
                agy_brb_res = (
                    wait_for(
                        lambda: find_agy_tool_result_for_command(
                            tx_path,
                            ["brb", "--status", brb_short],
                            str(agy_brb_tix.get("tool_use_id") or ""),
                            agy_brb_t0,
                        ),
                        timeout=25.0,
                    )
                    if agy_brb_tix is not None
                    else None
                )
                agy_agent_inactive = bool(agy_brb_res and "active_for_caller=false" in agy_brb_res)
                rc_bs, out_bs = op_cli(tmux, f"brb --status {brb_short} --json")
                raw_bs = json.loads(out_bs) if rc_bs == 0 and out_bs.strip().startswith("{") else {}
                st_obj = raw_bs.get("data", raw_bs) if isinstance(raw_bs, dict) else {}
                obs["agy_brb_planned_restart_resume_note_handback"] = bool(
                    hq_agy
                    and wb_ok
                    and agy_brb_tix is not None
                    and agy_agent_inactive
                    and st_obj.get("status") == "finished"
                    and st_obj.get("active_for_caller") is False
                )
                if not obs["agy_brb_planned_restart_resume_note_handback"]:
                    print(
                        f"    [debug agy brb] hq={bool(hq_agy)} wb={wb_ok} tix={bool(agy_brb_tix)} "
                        f"ag_inact={agy_agent_inactive} res={(agy_brb_res or '')[:140]!r} note={saved_agy_note!r} "
                        f"status={st_obj.get('status')!r} active={st_obj.get('active_for_caller')!r}"
                    )
            else:
                print(f"    [debug agy brb] skipped: ready={agy_ready} note={saved_agy_note!r}")
                op_cli(tmux, f"brb --cancel {brb_short}")
                obs["agy_brb_planned_restart_resume_note_handback"] = False

            # 12b. Explicit `agy` `/clear` fresh-session isolation from joined `@agy-live`
            #      (`M5` dossier L27, `ADR-0010` §3): snapshot all pre-existing `agy` conversations
            #      (including Step 2's unjoined `/callyard list` conversation!) BEFORE running
            #      `/clear` inside `agy_pane`, then wait for the BRAND-NEW post-`/clear` conversation
            #      `cid_clear` to register via `SessionStart` AND complete `Stop`, proving zero
            #      automatic reclaim (`cleared_from_conv_id IS NULL`) and zero inherited membership!
            existing_agy_cids = {
                str(r["native_id"])
                for r in db_query(daemon.db_path, "SELECT native_id FROM conversations WHERE harness='agy'")
                if r.get("native_id")
            }
            clear_t0 = int(time.time()) - 1
            stops_before_clr = sum(1 for t in _read_timings() if t.get("event") == "stop")
            time.sleep(0.8)
            agent_tmux.send_text(agy_pane, "/clear")
            time.sleep(0.6)
            agent_tmux.tmux(["send-keys", "-t", agy_pane, "Enter"])
            time.sleep(2.2)
            agent_tmux.send_text(
                agy_pane,
                f"[{run_nonce}] Reply ONLY with AGY_POST_CLR without tools.",
            )

            def _find_new_clear_conv() -> dict[str, Any] | None:
                rows = db_query(
                    daemon.db_path,
                    "SELECT conversation_id, native_id, cleared_from_conv_id, created_at FROM conversations "
                    "WHERE harness='agy' AND created_at >= ? ORDER BY created_at DESC",
                    (clear_t0,),
                )
                for r in rows:
                    nid = str(r.get("native_id") or "")
                    if nid and nid not in existing_agy_cids:
                        return r
                return None

            clear_conv = wait_for(_find_new_clear_conv, timeout=40.0)
            clear_session_start_seen = False
            clear_stop_seen = False
            if clear_conv:
                clear_cid = str(clear_conv["native_id"])
                clear_session_start_seen = bool(
                    wait_for(
                        lambda: any(
                            t.get("event") == "session-start" and t.get("cid") == clear_cid
                            for t in _read_timings()
                        ),
                        timeout=10.0,
                        interval=0.2,
                    )
                )
                clear_stop_seen = bool(
                    wait_for(
                        lambda: any(
                            t.get("event") == "stop" and t.get("cid") == clear_cid
                            for t in _read_timings()
                        ),
                        timeout=30.0,
                        interval=0.25,
                    )
                )
            clear_m = (
                db_query(
                    daemon.db_path,
                    "SELECT name FROM memberships WHERE conversation_id=? AND status='active'",
                    (clear_conv["conversation_id"],),
                )
                if clear_conv
                else []
            )
            orig_still_joined = db_query(
                daemon.db_path,
                "SELECT name FROM memberships WHERE conversation_id=? AND status='active' AND name='agy-live'",
                (agy_conv,),
            )
            obs["agy_clear_fresh_session_unjoined"] = bool(
                clear_conv is not None
                and str(clear_conv.get("native_id") or "") not in existing_agy_cids
                and clear_session_start_seen
                and clear_stop_seen
                and clear_conv.get("cleared_from_conv_id") is None
                and len(clear_m) == 0
                and len(orig_still_joined) == 1
            )
            if not obs["agy_clear_fresh_session_unjoined"]:
                print(
                    f"    [debug agy clear] clear_conv={clear_conv!r} ss={clear_session_start_seen} "
                    f"stop={clear_stop_seen} existing={sorted(existing_agy_cids)!r} "
                    f"clear_m={clear_m!r} orig={orig_still_joined!r} pane={agent_tmux.capture_pane(agy_pane, 40)[-200:]!r}"
                )

            timings = _read_timings()
            elapsed_vals = [float(t["elapsed_ms"]) for t in timings if "elapsed_ms" in t]
            obs["agy_hook_max_ms"] = round(max(elapsed_vals), 2) if elapsed_vals else 999.0
            obs["agy_hook_within_150ms"] = bool(elapsed_vals) and max(elapsed_vals) <= 150.0

            agent_tmux.kill_pane(agy_pane)
            agy_pane = ""
            time.sleep(0.8)
            obs["offline_resume_cmd_fallback"] = verify_offline_inbox_and_resume_cmd(
                daemon.db_path, tmux, "agy-live", agy_conv, "agy --resume"
            )
            op_cli(tmux, "leave --for @agy-live")

            # 13. Daemon-down <= 150 ms check on REAL `callyard list` (`PreToolUse`, NOT `ls`!)
            dead_env = dict(agy_env)
            dead_env["CALLYARD_RUNTIME_DIR"] = str(tmp_root / "nonexistent-rt")
            t_down_0 = time.monotonic()
            r_down = run_cmd(
                [str(CALLYARD_BIN), "hook", "agy", "pre-tool-use"],
                env=dead_env,
                stdin_text=json.dumps(
                    {
                        "conversationId": "cid-down",
                        "rootConversationId": "cid-down",
                        "toolCall": {
                            "id": "tc-down-1",
                            "name": "run_command",
                            "args": {"CommandLine": "callyard list"},
                        },
                    }
                ),
                timeout=5.0,
            )
            down_ms = (time.monotonic() - t_down_0) * 1000.0
            obs["daemon_down_fail_open_ms"] = round(down_ms, 2)
            obs["daemon_down_within_150ms"] = r_down.returncode == 0 and down_ms <= 150.0
        finally:
            ls_probe_file.unlink(missing_ok=True)
            if agent_tmux is not None:
                agent_tmux.close()
                agy_pane = ""
                agy_pane_2 = ""
            hook_cids = {
                r["native_id"]
                for r in db_query(daemon.db_path, "SELECT native_id FROM conversations WHERE harness='agy'")
                if r.get("native_id")
            }
            # Include only genuinely hook-reported timing CIDs from our workspace-local plugin
            # (from this run's dedicated `hook_timing_log`) + fail-closed child discovery (`Astra B3`).
            for t in _read_timings():
                tcid = t.get("cid")
                if isinstance(tcid, str) and M5C.UUID_RE.match(tcid):
                    hook_cids.add(tcid)
            # Pass ONLY genuinely hook-reported CIDs (`hook_cids`) to `safe_clean_agy_conversations`
            # — NEVER merging inferred children back into `hook_reported_cids` (`Astra R5-B1`)!
            clean_res = M5C.safe_clean_agy_conversations(
                AGY_BIN,
                before_brain_ids=before_brain,
                before_conv_ids=before_conv,
                hook_reported_cids=hook_cids,
                workspace_path=ws,
                run_nonce=run_nonce,
            )
            after_brain, after_conv = M5C.snapshot_agy_state()
            obs["agy_preserved_ambiguous_cids"] = clean_res["preserved_ambiguous_cids"]
            obs["agy_db_safe_cleanup_all_zero"] = bool(
                clean_res["cleanup_all_zero"]
                and len(after_brain - before_brain) == 0
                and len(after_conv - before_conv) == 0
            )
            obs["agy_preexisting_conversations_intact"] = clean_res["preexisting_intact"]
    obs["agy_settings_guard_clean"] = bool(agy_guard.verified_clean)

    all_ok = all_obs_bools_true(obs)
    return {
        "case_id": "m5-live-agy-full-matrix",
        "harness": "agy",
        "version": version_str,
        "status": "pass" if all_ok else "fail",
        "evidence_file": "docs/evidence/M5/live-6-harness-matrix.md",
        "observations": obs,
    }


def _measure_ts_stalled_hook_ms() -> tuple[dict[str, dict[str, float]], dict[str, dict[str, int]]]:
    """Connected stalled-hook timing harness (`Astra H7`, `Opus LOW`):
    1. Registers each TS adapter cleanly against an UNSTALLED mock UDS broker so `attId`,
       `hookToken`, and `authorizedCalls` are genuinely populated.
    2. Stalls EACH target endpoint individually (`/hello`, `/guidance-check`, `/authorize-call`,
       `/report-state`, `/observe-prompt`) and counts `stalledHits >= 1` proving the hook
       actually hit the stalled broker endpoint (never a disconnected early return!).
    3. Never swallows unexpected exceptions; asserts fail-closed block/throw where required
       and strict wall-clock `<= 150 ms` across all callbacks (including 20 MiB JSONL!)."""
    probe_js = r"""
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

Bun.plugin({
  name: "mock-opencode-plugin",
  setup(build) {
    build.module("@opencode/plugin", () => ({
      exports: { Plugin: { define: (spec: unknown) => spec } },
      loader: "object",
    }));
  },
});

const registerPi = (await import("./adapters/pi-extension/src/index.ts")).default;
const registerOmp = (await import("./adapters/omp-extension/src/index.ts")).default;
const { setupCallyardOpenCodePlugin } = await import("./adapters/opencode-plugin/src/index.ts");

const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-ts-stall-"));
fs.chmodSync(sockDir, 0o700);
const sockPath = path.join(sockDir, "plugin.sock");
let stallPrefix: string | null = null;
let stallCounter = 0;
let attSeq = 0;

const server = http.createServer((req, res) => {
  const url = req.url || "/";
  if (stallPrefix && url.startsWith(stallPrefix)) {
    stallCounter += 1;
    // Intentionally leave socket open without replying to prove <= 150 ms deadline enforcement.
    return;
  }
  if (req.method === "GET" && url.startsWith("/events")) {
    res.writeHead(200, { "Content-Type": "application/x-ndjson" });
    res.write("\n");
    return;
  }
  let raw = "";
  req.setEncoding("utf8");
  req.on("data", (c: string) => { raw += c; });
  req.on("end", () => {
    const body = raw.trim() ? JSON.parse(raw) : {};
    const reply = (code: number, obj: Record<string, unknown>) => {
      const s = JSON.stringify(obj);
      res.writeHead(code, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(s) });
      res.end(s);
    };
    if (url === "/hello") {
      attSeq += 1;
      reply(200, {
        ok: true,
        conversation_id: `conv-${attSeq}`,
        attachment_id: `att-${attSeq}`,
        attachment_gen: 1,
        hook_token: `tok-${attSeq}`,
        already_joined_as: `peer-${attSeq}`,
      });
    } else if (url === "/authorize-call") {
      reply(200, { ok: true, ticket: "ctk_connected_1", expires_at: 9999999999 });
    } else if (url.startsWith("/guidance-check")) {
      reply(200, { restore_guidance: false, compaction_epoch: 0, guidance_delivered_epoch: 0, joined: true });
    } else if (url === "/observe-prompt") {
      reply(200, { ok: true, matched: true, status: "accepted" });
    } else {
      reply(200, { ok: true });
    }
  });
});
await new Promise<void>((resolve) => server.listen(sockPath, resolve));
process.env.CALLYARD_RUNTIME_DIR = sockDir;

const hugeJsonl = path.join(sockDir, "huge-20mb.jsonl");
const fd = fs.openSync(hugeJsonl, "w");
fs.writeSync(fd, JSON.stringify({ type: "session", id: "huge-s" }) + "\n");
const block = Buffer.from((JSON.stringify({ type: "message", text: "z".repeat(4000) }) + "\n").repeat(500), "utf8");
for (let i = 0; i < 10; i += 1) fs.writeSync(fd, block);
fs.closeSync(fd);

async function measureStall(
  endpoint: string | null,
  fn: () => Promise<unknown> | unknown,
  opts?: { expectBlock?: boolean; expectThrow?: boolean },
): Promise<{ ms: number; hits: number }> {
  stallPrefix = endpoint;
  stallCounter = 0;
  const t0 = performance.now();
  let threw = false;
  let ret: unknown = undefined;
  try {
    ret = await fn();
  } catch (err) {
    if (!opts?.expectThrow || !/callyard/i.test(String(err))) {
      throw err;
    }
    threw = true;
  } finally {
    stallPrefix = null;
  }
  const ms = Number((performance.now() - t0).toFixed(2));
  if (opts?.expectThrow && !threw) {
    throw new Error(`Expected fail-closed throw for ${endpoint}, but callback returned normally`);
  }
  if (opts?.expectBlock && !(ret && typeof ret === "object" && (ret as { block?: boolean }).block === true)) {
    throw new Error(`Expected fail-closed {block:true} for ${endpoint}, got ${JSON.stringify(ret)}`);
  }
  return { ms, hits: stallCounter };
}

const timings: Record<string, Record<string, number>> = { pi: {}, omp: {}, opencode: {} };
const hits: Record<string, Record<string, number>> = { pi: {}, omp: {}, opencode: {} };

try {
  // 1. pi — measure session_start on 20 MiB JSONL under stalled /hello first on a dedicated instance,
  //    then register cleanly on a connected instance so context/tool_call/tool_result truly hit stalled endpoints!
  const piStallStart = new Map<string, (...a: unknown[]) => unknown>();
  registerPi({ on: (ev, fn) => { piStallStart.set(ev, fn); }, sendMessage: () => {} });
  const piCtx = {
    hasUI: true, mode: "tui", cwd: sockDir,
    sessionManager: { getSessionId: () => "pi-s", getSessionFile: () => hugeJsonl },
  };
  const rPiStart = await measureStall("/hello", () => piStallStart.get("session_start")!({ reason: "startup" }, piCtx));
  timings.pi.session_start_20mb_stalled = rPiStart.ms;
  hits.pi.session_start_20mb_stalled = rPiStart.hits;
  await piStallStart.get("session_shutdown")!({});

  const piH = new Map<string, (...a: unknown[]) => unknown>();
  registerPi({ on: (ev, fn) => { piH.set(ev, fn); }, sendMessage: () => {} });
  await piH.get("session_start")!({ reason: "startup" }, piCtx);
  // Populate authorizedCalls["t1-ok"] via unstalled tool_call so tool_result hits /report-state!
  const piPop = await piH.get("tool_call")!({ toolName: "bash", toolCallId: "t1-ok", input: { command: "callyard list" } }, piCtx);
  if (piPop && typeof piPop === "object" && (piPop as { block?: boolean }).block) {
    throw new Error("pi unstalled tool_call failed to authorize");
  }
  const rPiCtx = await measureStall("/guidance-check", () => piH.get("context")!({ messages: [] }));
  timings.pi.context_stalled = rPiCtx.ms;
  hits.pi.context_stalled = rPiCtx.hits;
  const rPiTc = await measureStall(
    "/authorize-call",
    () => piH.get("tool_call")!({ toolName: "bash", toolCallId: "t2-stall", input: { command: "callyard list" } }, piCtx),
    { expectBlock: true },
  );
  timings.pi.tool_call_stalled = rPiTc.ms;
  hits.pi.tool_call_stalled = rPiTc.hits;
  const rPiTr = await measureStall("/report-state", () => piH.get("tool_result")!({ toolCallId: "t1-ok", isError: false }));
  timings.pi.tool_result_stalled = rPiTr.ms;
  hits.pi.tool_result_stalled = rPiTr.hits;
  await piH.get("session_shutdown")!({});

  // 2. omp — same connected setup + 20 MiB unrelated tool_call fast-path!
  const ompStallStart = new Map<string, (...a: unknown[]) => unknown>();
  registerOmp({ on: (ev, fn) => { ompStallStart.set(ev, fn); }, sendMessage: () => {} });
  const ompCtx = {
    hasUI: true, mode: "tui", cwd: sockDir,
    sessionManager: { getSessionId: () => "omp-s", getSessionFile: () => hugeJsonl, getHeader: () => ({ id: "omp-s" }) },
  };
  const rOmpStart = await measureStall("/hello", () => ompStallStart.get("session_start")!({ reason: "startup" }, ompCtx));
  timings.omp.session_start_20mb_stalled = rOmpStart.ms;
  hits.omp.session_start_20mb_stalled = rOmpStart.hits;
  await ompStallStart.get("session_shutdown")!({});

  const ompH = new Map<string, (...a: unknown[]) => unknown>();
  registerOmp({ on: (ev, fn) => { ompH.set(ev, fn); }, sendMessage: () => {} });
  await ompH.get("session_start")!({ reason: "startup" }, ompCtx);
  const ompPop = await ompH.get("tool_call")!({ toolName: "bash", toolCallId: "o1-ok", input: { command: "callyard list" } }, ompCtx);
  if (ompPop && typeof ompPop === "object" && (ompPop as { block?: boolean }).block) {
    throw new Error("omp unstalled tool_call failed to authorize");
  }
  const rOmpUnrel = await measureStall(null, () => ompH.get("tool_call")!({ toolName: "bash", toolCallId: "o0", input: { command: "git status" } }, ompCtx));
  timings.omp.tool_call_unrelated_20mb = rOmpUnrel.ms;
  const rOmpCtx = await measureStall("/guidance-check", () => ompH.get("context")!({ messages: [] }));
  timings.omp.context_stalled = rOmpCtx.ms;
  hits.omp.context_stalled = rOmpCtx.hits;
  const rOmpTc = await measureStall(
    "/authorize-call",
    () => ompH.get("tool_call")!({ toolName: "bash", toolCallId: "o2-stall", input: { command: "callyard list" } }, ompCtx),
    { expectBlock: true },
  );
  timings.omp.tool_call_stalled = rOmpTc.ms;
  hits.omp.tool_call_stalled = rOmpTc.hits;
  const rOmpTr = await measureStall("/report-state", () => ompH.get("tool_result")!({ toolCallId: "o1-ok", isError: false }, ompCtx));
  timings.omp.tool_result_stalled = rOmpTr.ms;
  hits.omp.tool_result_stalled = rOmpTr.hits;
  await ompH.get("session_shutdown")!({});

  // 3. opencode — connect bridge cleanly first, populate authorized call, then stall each endpoint!
  const ocHooks = new Map<string, (ev: any) => Promise<void> | void>();
  const ocToolHooks = new Map<string, (ev: any) => Promise<void> | void>();
  const dispose = await setupCallyardOpenCodePlugin({
    location: { directory: sockDir },
    session: {
      get: async ({ sessionID }) => ({ data: { id: sessionID, parentID: null } }),
      hook: (ev, fn) => { ocHooks.set(ev, fn); },
    },
    tool: {
      hook: (ev, fn) => { ocToolHooks.set(ev, fn); },
    },
  });
  await ocHooks.get("context")!({ sessionID: "oc-s", messages: [] });
  await ocToolHooks.get("execute.before")!({ id: "c1-ok", tool: "shell", sessionID: "oc-s", messageID: "m1", args: { command: "callyard list" } });

  const rOcHello = await measureStall("/hello", () =>
    ocHooks.get("context")!({ sessionID: "oc-s-hello-stall", messages: [] }),
  );
  timings.opencode.hello_stalled = rOcHello.ms;
  hits.opencode.hello_stalled = rOcHello.hits;
  const rOcCmp = await measureStall("/record-compaction", () =>
    ocHooks.get("context")!({
      sessionID: "oc-s",
      session: { id: "oc-s", outcome: "succeeded", time: { busy: 100, idle: 105 } },
      messages: [{ id: "cmp-stall-1", type: "compaction", status: "completed", summary: "s", time: { created: 100 } }],
    }),
  );
  timings.opencode.record_compaction_stalled = rOcCmp.ms;
  hits.opencode.record_compaction_stalled = rOcCmp.hits;
  const rOcCtx = await measureStall("/observe-prompt", () =>
    ocHooks.get("context")!({
      sessionID: "oc-s",
      messages: [{ id: "syn-1", type: "synthetic", text: "callyard @pi #s9k type 1: stall observe test" }],
    }),
  );
  timings.opencode.context_stalled = rOcCtx.ms;
  hits.opencode.context_stalled = rOcCtx.hits;
  const rOcBef = await measureStall(
    "/authorize-call",
    () => ocToolHooks.get("execute.before")!({ id: "c2-stall", tool: "shell", sessionID: "oc-s", messageID: "m2", args: { command: "callyard list" } }),
    { expectThrow: true },
  );
  timings.opencode.execute_before_stalled = rOcBef.ms;
  hits.opencode.execute_before_stalled = rOcBef.hits;
  const rOcAft = await measureStall("/report-state", () =>
    ocToolHooks.get("execute.after")!({ id: "c1-ok", tool: "shell", sessionID: "oc-s", messageID: "m1", status: "completed" }),
  );
  timings.opencode.execute_after_stalled = rOcAft.ms;
  hits.opencode.execute_after_stalled = rOcAft.hits;
  dispose();
} finally {
  server.closeAllConnections?.();
  server.close();
  fs.rmSync(sockDir, { recursive: true, force: true });
}
console.log(JSON.stringify({ timings, hits }));
process.exit(0);
"""
    r = run_cmd([BUN_BIN, "-e", probe_js], cwd=REPO_ROOT, timeout=25.0)
    if r.returncode != 0:
        raise RuntimeError(f"TS stalled hook measurement failed: {r.stderr}\n{r.stdout}")
    for line in reversed(r.stdout.splitlines()):
        s = line.strip()
        if s.startswith("{"):
            parsed = json.loads(s)
            return parsed["timings"], parsed["hits"]
    raise RuntimeError(f"No JSON in TS stalled hook measurement: {r.stdout}")


def _seed_disposable_codex_home(codex_home: Path, ws_dir: Path) -> None:
    codex_home.mkdir(parents=True, exist_ok=True)
    src_auth = Path.home() / ".codex" / "auth.json"
    if not src_auth.is_file():
        raise RuntimeError("Missing ~/.codex/auth.json for disposable CODEX_HOME")
    shutil.copy2(src_auth, codex_home / "auth.json")
    os.chmod(codex_home / "auth.json", 0o400)
    ws_str = str(ws_dir)
    ws_real = os.path.realpath(ws_dir)
    projects_block = f'[projects."{ws_str}"]\ntrust_level = "trusted"\n'
    if ws_real != ws_str:
        projects_block += f'\n[projects."{ws_real}"]\ntrust_level = "trusted"\n'
    (codex_home / "config.toml").write_text(
        f'model = "gpt-6.1-terra"\n'
        f'model_reasoning_effort = "low"\n'
        f'approval_policy = "never"\n'
        f'sandbox_mode = "workspace-write"\n'
        f'suppress_unstable_features_warning = true\n\n'
        f'[features]\n'
        f'hooks = true\n\n'
        f'{projects_block}',
        encoding="utf-8",
    )


def run_six_harness_requalification_suite(
    tmp_root: Path,
    daemon: ManagedDaemon,
    tmux: DisposableTmux,
    versions: dict[str, str],
    *,
    req_ws: Path,
    claude_cfg: Path,
    codex_home: Path,
) -> dict[str, Any]:
    obs: dict[str, Any] = {}
    # 1. Zero listening TCP ports on Callyard daemon (`ADR-0004`).
    assert daemon.proc is not None
    obs["daemon_zero_tcp_listening_ports"] = check_zero_tcp_listeners(daemon.proc.pid)

    # 2. Daemon-down <= 150 ms check on REAL `callyard list` command (NOT `ls`!) across claude/codex/agy (`O-H9`, `A-H5`)!
    dead_env = _scrubbed_env_base()
    dead_env["CALLYARD_RUNTIME_DIR"] = str(tmp_root / "missing-rt")
    fail_open_ms: dict[str, float] = {}
    for h, ev, payload in [
        (
            "claude",
            "pre-tool-use",
            {"session_id": "cc-down", "tool_name": "Bash", "tool_use_id": "tu-cc-down", "tool_input": {"command": "callyard list"}},
        ),
        (
            "codex",
            "pre-tool-use",
            {"session_id": "cdx-down", "tool_name": "Bash", "tool_use_id": "tu-cdx-down", "tool_input": {"command": "callyard list"}},
        ),
        (
            "agy",
            "pre-tool-use",
            {"conversationId": "agy-down", "rootConversationId": "agy-down", "toolCall": {"id": "tu-agy-down", "name": "run_command", "args": {"CommandLine": "callyard list"}}},
        ),
    ]:
        t0 = time.monotonic()
        r = run_cmd([str(CALLYARD_BIN), "hook", h, ev], env=dead_env, stdin_text=json.dumps(payload), timeout=5.0)
        ms = round((time.monotonic() - t0) * 1000.0, 2)
        fail_open_ms[h] = ms
        assert r.returncode == 0, f"{h} daemon-down hook failed: {r.stderr}"
    obs["daemon_down_fail_open_ms"] = fail_open_ms
    obs["daemon_down_used_real_callyard_command"] = True
    obs["all_hooks_daemon_down_within_150ms"] = all(0.0 < v <= 150.0 for v in fail_open_ms.values())

    # 2b. Connected stalled-hook timing across ALL TypeScript adapters + 20 MiB JSONL (`O-H8`, `Opus M3`, `Astra H6`, `Astra H7`)!
    ts_stalled_hooks, ts_stalled_hits = _measure_ts_stalled_hook_ms()
    obs["ts_adapter_stalled_hook_ms"] = ts_stalled_hooks
    obs["ts_adapter_stalled_hook_hits"] = ts_stalled_hits
    obs["ts_adapter_stalled_hook_within_150ms"] = (
        set(ts_stalled_hooks.keys()) == {"pi", "omp", "opencode"}
        and all(
            isinstance(hmap, dict)
            and len(hmap) >= 3
            and all(0.0 <= float(v) <= 150.0 for v in hmap.values())
            for hmap in ts_stalled_hooks.values()
        )
        and all(
            isinstance(cmap, dict)
            and len(cmap) >= 3
            and all(int(c) >= 1 for c in cmap.values())
            for cmap in ts_stalled_hits.values()
        )
    )

    # 2c. Measure real current-version unjoined static + runtime baseline cost across ALL 6
    #     harnesses (`Astra B2`, `Opus note (b)`): ZERO hardcoded zeros — parse actual configs,
    #     CLI validation output, extension/plugin registration APIs, and unjoined startup state!
    cc_cmd_file = claude_cfg / "callyard-plugin" / "commands" / "callyard.md"
    cc_plug_json_path = claude_cfg / "callyard-plugin" / ".claude-plugin" / "plugin.json"
    cc_settings_path = claude_cfg / "settings.json"
    cc_plug_obj = json.loads(cc_plug_json_path.read_text("utf-8")) if cc_plug_json_path.is_file() else {}
    cc_set_obj = json.loads(cc_settings_path.read_text("utf-8")) if cc_settings_path.is_file() else {}
    cc_mcp_count = len(cc_plug_obj.get("mcpServers") or {}) + len(cc_set_obj.get("mcpServers") or {})

    codex_skill_file = req_ws / ".agents" / "skills" / "callyard" / "SKILL.md"
    codex_cfg_obj = (
        tomllib.loads((codex_home / "config.toml").read_text("utf-8"))
        if (codex_home / "config.toml").is_file()
        else {}
    )
    codex_mcp_count = len(codex_cfg_obj.get("mcp_servers") or {})

    agy_skill_file = AGY_PLUGIN_DIR / "skills" / "callyard" / "SKILL.md"
    agy_val_res = run_cmd([AGY_BIN, "plugin", "validate", "--strict", str(AGY_PLUGIN_DIR)], timeout=15.0)
    agy_mcp_m = re.search(r"mcpServers\s+(\d+)", agy_val_res.stdout + "\n" + agy_val_res.stderr)
    agy_mcp_count = int(agy_mcp_m.group(1)) if agy_mcp_m else -1

    pi_src = (PI_EXT_DIR / "src" / "index.ts").read_text("utf-8")
    omp_src = (OMP_EXT_DIR / "src" / "index.ts").read_text("utf-8")
    oc_src = (OC_PLUGIN_SRC / "index.ts").read_text("utf-8")
    pi_mcp_tools = pi_src.count("registerTool(") + pi_src.count("mcpServer")
    omp_mcp_tools = omp_src.count("registerTool(") + omp_src.count("mcpServer")
    oc_mcp_tools = oc_src.count("mcp.add(") + oc_src.count("registerTool(")
    # Check whether any TS adapter mutates system prompts (`before_agent_start` / `systemPrompt` / `system.transform`)
    ts_system_prompt_mutations = (
        pi_src.count("forceSystemPrompt")
        + pi_src.count("before_agent_start")
        + omp_src.count("forceSystemPrompt")
        + omp_src.count("before_agent_start")
        + oc_src.count("system.transform")
    )

    static_cost = {
        "claude_mcp_servers": cc_mcp_count,
        "claude_command_bytes": cc_cmd_file.stat().st_size if cc_cmd_file.is_file() else 0,
        "codex_mcp_servers": codex_mcp_count,
        "codex_skill_chars": len(codex_skill_file.read_text("utf-8")) if codex_skill_file.is_file() else 0,
        "agy_mcp_servers": agy_mcp_count,
        "agy_skill_chars": len(agy_skill_file.read_text("utf-8")) if agy_skill_file.is_file() else 0,
        "pi_mcp_servers": pi_mcp_tools,
        "pi_register_command_count": pi_src.count('registerCommand("callyard"'),
        "omp_mcp_servers": omp_mcp_tools,
        "omp_register_command_count": omp_src.count('registerCommand("callyard"'),
        "opencode_mcp_servers": oc_mcp_tools,
        "opencode_command_registered": 'name: "callyard"' in oc_src,
        "ts_system_prompt_mutations": ts_system_prompt_mutations,
        "claude_unjoined_startup_turns": -1,  # `-1` sentinel until positively measured (`Astra R5-B2`, `Opus L1`)!
        "pi_unjoined_startup_turns": -1,
        "omp_unjoined_startup_turns": -1,
    }

    # 3. REAL LIVE IDLE PUSH + AUTONOMOUS COMPUTED-TOKEN REPLY requalification of upgraded
    #    `claude` (2.1.358+) AND upgraded `codex` (0.180.0+) (`Astra B2`, `Astra R5-B2`, `Opus M6`, `Opus note (b)`)!
    codex_dir = Path.home() / ".codex"
    codex_before = {
        name: (sha256_file(codex_dir / name) if (codex_dir / name).is_file() else None)
        for name in ("config.toml", "hooks.json", "auth.json")
    }

    req_env = _scrubbed_env_base()
    req_env["PATH"] = f"{CALLYARD_BIN.parent}:{req_env.get('PATH', '/usr/bin:/bin')}"
    req_env["CALLYARD_RUNTIME_DIR"] = str(daemon.runtime_dir)
    req_env["CALLYARD_STATE_DIR"] = str(daemon.state_dir)

    claude_requal_proof: dict[str, Any] = {
        "idle_verified_before_send": False,
        "autonomous_computed": False,
        "retries_used": 0,
        "in_reply_to_matched": False,
        "native_route_matched": False,
        "ticket_consumed_for_reply": False,
    }
    with M5C.ClaudeConfigGuard() as cc_guard:
        cc_guard.trust_workspace(req_ws)
        cc_tmux = _new_agent_tmux(tmp_root, "ccreq", daemon)
        try:
            cc_pane = cc_tmux.new_pane(
                req_ws,
                req_env,
                [
                    CLAUDE_BIN,
                    "--model",
                    "claude-haiku-5-5",
                    "--plugin-dir",
                    str(claude_cfg / "callyard-plugin"),
                    "--settings",
                    str(claude_cfg / "settings.json"),
                    "--strict-mcp-config",
                    "--setting-sources",
                    "local",
                    "--permission-mode",
                    "bypassPermissions",
                    "--allow-dangerously-skip-permissions",
                ],
            )
            # Dismiss trust/permission prompt if Claude presents one, then wait for plugin.sock registration!
            dl_cc = time.monotonic() + 35.0
            cc_att = None
            while time.monotonic() < dl_cc:
                try:
                    cap = cc_tmux.capture_pane(cc_pane, 40).lower()
                except Exception as exc:
                    print(f"    [debug cc req] claude pane exited early: {exc}")
                    break
                if "❯ no, exit" in cap or "2. yes" in cap:
                    cc_tmux.tmux(["send-keys", "-t", cc_pane, "Down"])
                    time.sleep(0.25)
                    cc_tmux.tmux(["send-keys", "-t", cc_pane, "Enter"])
                    time.sleep(1.0)
                elif "❯ yes, i trust" in cap or "❯ yes, i accept" in cap:
                    cc_tmux.tmux(["send-keys", "-t", cc_pane, "Enter"])
                    time.sleep(1.0)
                rows = db_query(
                    daemon.db_path,
                    "SELECT a.*, c.native_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE a.harness='claude' AND a.active=1 ORDER BY a.created_at DESC LIMIT 1",
                )
                if rows:
                    cc_att = rows[0]
                    break
                time.sleep(0.35)
            cc_push_ok = False
            if cc_att:
                cc_conv = cc_att["conversation_id"]
                # Settle 2.5 s while unjoined + verify idle BEFORE measuring startup turns (`Astra R5-B2`, `Opus L1`):
                time.sleep(2.5)
                cc_meta = json.loads(cc_att.get("endpoint_meta_json") or "{}")
                cc_slug = re.sub(r"[^A-Za-z0-9-]", "-", str(req_ws.resolve()))
                cc_tp = (
                    Path(cc_meta["transcript_path"])
                    if cc_meta.get("transcript_path")
                    else (Path.home() / ".claude" / "projects" / cc_slug / f"{cc_att['native_id']}.jsonl")
                )
                cc_tx_absent_at_startup = not cc_tp.is_file()
                if cc_tp.is_file():
                    cc_pre_cnt = 0
                    cc_valid_lines = 0
                    for ln in cc_tp.read_text("utf-8", errors="replace").splitlines():
                        ln = ln.strip()
                        if not ln:
                            continue
                        try:
                            rec_c = json.loads(ln)
                        except Exception:
                            continue
                        cc_valid_lines += 1
                        if isinstance(rec_c, dict) and (
                            rec_c.get("type") == "assistant"
                            or (isinstance(rec_c.get("message"), dict) and rec_c["message"].get("role") == "assistant")
                        ):
                            cc_pre_cnt += 1
                    if cc_valid_lines > 0:
                        static_cost["claude_unjoined_startup_turns"] = cc_pre_cnt
                assert op_cli(tmux, f"joinas --session {shlex.quote(cc_att['native_id'])} cc-req -- 'claude requal'")[0] == 0
                claude_idle_ok = bool(wait_attachment_idle(daemon.db_path, cc_conv, timeout=15.0))
                claude_requal_proof["idle_verified_before_send"] = claude_idle_ok
                cc_t0 = int(time.time()) - 1
                rc_ccs, out_ccs = op_cli(
                    tmux,
                    "send @cc-req --type 2 'Compute 13 times 17, then use your Bash tool to run ONLY this bare single command: callyard reply <this_msg_id> CC_LIVE_<product>'",
                )
                cc_short = extract_short_id(out_ccs)
                cc_req_row = (
                    next(
                        iter(db_query(daemon.db_path, "SELECT msg_id FROM messages WHERE short_id=?", (cc_short,))),
                        None,
                    )
                    if cc_short
                    else None
                )
                cc_req_msg_id = (cc_req_row or {}).get("msg_id")
                cc_dlv = (
                    wait_for(
                        lambda: next(
                            iter(
                                db_query(
                                    daemon.db_path,
                                    "SELECT d.delivery_id, d.status, d.native_corr_id, d.observed_at FROM deliveries d WHERE d.msg_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied')",
                                    (cc_req_msg_id, cc_conv),
                                )
                            ),
                            None,
                        ),
                        timeout=35.0,
                    )
                    if rc_ccs == 0 and cc_req_msg_id
                    else None
                )
                def _find_exact_reply(conv: str, req_mid: str, token: str) -> dict[str, Any] | None:
                    rows_r = db_query(
                        daemon.db_path,
                        "SELECT m.msg_id, m.reply_to_msg_id, m.body FROM messages m WHERE m.sender_conv_id=? AND m.msg_type=3 AND m.reply_to_msg_id=? ORDER BY m.created_at DESC LIMIT 10",
                        (conv, req_mid),
                    )
                    return next((r for r in rows_r if _exact_token_match(r.get("body"), token)), None)

                cc_reply = (
                    wait_for(lambda: _find_exact_reply(cc_conv, cc_req_msg_id, "CC_LIVE_221"), timeout=45.0)
                    if cc_req_msg_id
                    else None
                )
                if not cc_reply and cc_dlv and cc_short and cc_req_msg_id:
                    # NEVER supply the literal product `221` in any retry (`Astra B2`, `Opus note (b)`)!
                    claude_requal_proof["retries_used"] = 1
                    op_cli(
                        tmux,
                        f"send @cc-req 'Compute 13 * 17 and use Bash to run ONLY this bare single command: callyard reply {cc_short} CC_LIVE_<your_numeric_product>'",
                    )
                    cc_reply = wait_for(
                        lambda: _find_exact_reply(cc_conv, cc_req_msg_id, "CC_LIVE_221"),
                        timeout=45.0,
                    )
                # If Claude created `cc_tp` lazily on Turn 1, confirm `cc_tp` now exists on disk
                # with >= 1 assistant turn -> positively proves `cc_tp` IS the real transcript path
                # and therefore had strictly 0 unjoined turns during the 2.5 s startup settle window!
                if cc_tx_absent_at_startup and cc_tp.is_file():
                    post_asst = sum(
                        1
                        for ln in cc_tp.read_text("utf-8", errors="replace").splitlines()
                        if '"type":"assistant"' in ln or '"role":"assistant"' in ln
                    )
                    if post_asst >= 1:
                        static_cost["claude_unjoined_startup_turns"] = 0
                cc_tix = (
                    has_consumed_ticket_for_argv(
                        daemon.db_path,
                        cc_conv,
                        ["reply", cc_short, str(cc_reply.get("body") or "CC_LIVE_221")],
                        cc_t0,
                    )
                    if cc_short and cc_reply
                    else None
                )
                cc_dlv_final = (
                    next(
                        iter(
                            db_query(
                                daemon.db_path,
                                "SELECT status, native_corr_id FROM deliveries WHERE msg_id=? AND recipient_conv_id=?",
                                (cc_req_msg_id, cc_conv),
                            )
                        ),
                        None,
                    )
                    if cc_req_msg_id
                    else None
                )
                claude_requal_proof["autonomous_computed"] = bool(
                    cc_reply is not None and _exact_token_match(cc_reply.get("body"), "CC_LIVE_221")
                )
                claude_requal_proof["in_reply_to_matched"] = bool(
                    cc_reply is not None
                    and cc_reply.get("reply_to_msg_id") == cc_req_msg_id
                    and (cc_dlv_final or {}).get("status") == "replied"
                )
                claude_requal_proof["native_route_matched"] = bool(
                    cc_dlv_final and str(cc_dlv_final.get("native_corr_id") or "").strip() != ""
                )
                claude_requal_proof["ticket_consumed_for_reply"] = cc_tix is not None
                cc_push_ok = all(
                    bool(claude_requal_proof[k])
                    for k in (
                        "idle_verified_before_send",
                        "autonomous_computed",
                        "in_reply_to_matched",
                        "native_route_matched",
                        "ticket_consumed_for_reply",
                    )
                )
                if not cc_push_ok:
                    print(f"    [debug cc req] proof={claude_requal_proof} dlv={cc_dlv_final} rep={cc_reply} pane={cc_tmux.capture_pane(cc_pane, 40)[-240:]!r}")
                op_cli(tmux, "leave --for @cc-req")
            else:
                print(f"    [debug cc req] failed to attach; pane={cc_tmux.capture_pane(cc_pane, 40)[-240:]!r}")
            obs["claude_requal_proof"] = claude_requal_proof
            obs["claude_upgraded_live_idle_push_and_reply"] = cc_push_ok
            obs["claude_upgraded_live_requalified"] = cc_push_ok
        finally:
            cc_tmux.close()
    obs["claude_config_guard_clean"] = bool(
        cc_guard.claude_json_verified_clean and cc_guard.settings_json_unchanged
    )

    # Upgraded Codex live idle push (`codex app-server` WS-over-UDS `thread/queue/add`) + relayed reply!
    cdx_app_sock = daemon.runtime_dir / "cdx-req.sock"
    cdx_app_sock.unlink(missing_ok=True)
    cdx_env = dict(req_env)
    cdx_env["CODEX_HOME"] = str(codex_home)
    cdx_env["CALLYARD_CODEX_APP_SERVER_SOCK"] = str(cdx_app_sock)
    cdx_app_proc = subprocess.Popen(
        [CODEX_BIN, "--dangerously-bypass-hook-trust", "app-server", "--listen", f"unix://{cdx_app_sock}"],
        cwd=str(req_ws),
        env=cdx_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    cdx_tmux = _new_agent_tmux(tmp_root, "cdxreq", daemon)
    try:
        sock_ready = bool(wait_for(lambda: cdx_app_sock.exists(), timeout=20.0, interval=0.15))
        cdx_push_ok = False
        if sock_ready:
            cdx_pane = cdx_tmux.new_pane(
                req_ws,
                cdx_env,
                [
                    CODEX_BIN,
                    "--dangerously-bypass-hook-trust",
                    "--remote",
                    f"unix://{cdx_app_sock}",
                    "--no-alt-screen",
                    "-C",
                    str(req_ws),
                    "-m",
                    "gpt-6.1-terra",
                    "-a",
                    "never",
                    "-s",
                    "workspace-write",
                ],
            )
            dl_cdx = time.monotonic() + 45.0
            cdx_att = None
            cdx_init_sent = False
            last_cdx_enter = 0.0
            while time.monotonic() < dl_cdx:
                cap_raw = cdx_tmux.capture_pane(cdx_pane, 40)
                non_empty = [ln.lower() for ln in cap_raw.splitlines() if ln.strip()]
                tail_view = "\n".join(non_empty[-12:])
                if "t trust" in tail_view:
                    cdx_tmux.tmux(["send-keys", "-t", cdx_pane, "t"])
                    time.sleep(0.8)
                elif "trust this folder?" in tail_view and "enter continue" in tail_view:
                    cdx_tmux.tmux(["send-keys", "-t", cdx_pane, "Enter"])
                    time.sleep(0.8)
                elif (
                    not cdx_init_sent
                    and ("ask codex to do anything" in tail_view or "gpt-" in tail_view)
                ):
                    time.sleep(1.0)
                    cdx_tmux.tmux(
                        [
                            "send-keys",
                            "-t",
                            cdx_pane,
                            "-l",
                            "Reply ONLY with CDX_INIT_OK without tools.",
                        ]
                    )
                    time.sleep(0.45)
                    cdx_tmux.tmux(["send-keys", "-t", cdx_pane, "Enter"])
                    cdx_init_sent = True
                    last_cdx_enter = time.monotonic()
                elif (
                    cdx_init_sent
                    and (time.monotonic() - last_cdx_enter) > 3.0
                    and "reply only with cdx_init_ok" in tail_view
                    and "worked for" not in tail_view
                ):
                    # Codex 0.180.0 burst-paste detection can turn an early Enter into a newline;
                    # follow up with a clean Enter to submit the composer buffer.
                    cdx_tmux.tmux(["send-keys", "-t", cdx_pane, "Enter"])
                    last_cdx_enter = time.monotonic()
                rows = db_query(
                    daemon.db_path,
                    "SELECT a.*, c.native_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE a.harness='codex' AND a.active=1 ORDER BY a.created_at DESC LIMIT 1",
                )
                if rows:
                    cdx_att = rows[0]
                    break
                time.sleep(0.4)
            codex_requal_proof: dict[str, Any] = {
                "idle_verified_before_send": False,
                "autonomous_computed": False,
                "retries_used": 0,
                "in_reply_to_matched": False,
                "native_route_matched": False,
                "relay_matched_reply": False,
            }
            if cdx_att:
                cdx_conv = cdx_att["conversation_id"]
                assert op_cli(tmux, f"joinas --session {shlex.quote(cdx_att['native_id'])} cdx-req -- 'codex requal'")[0] == 0
                # Explicitly verify idle state + finished init turn before sending (`Astra B2`)!
                cdx_idle_ok = bool(
                    wait_attachment_idle(daemon.db_path, cdx_conv, timeout=20.0)
                    and wait_for(
                        lambda: "worked for" in cdx_tmux.capture_pane(cdx_pane, 40).lower()
                        or "ask codex to do anything" in cdx_tmux.capture_pane(cdx_pane, 40).lower(),
                        timeout=15.0,
                    )
                )
                codex_requal_proof["idle_verified_before_send"] = cdx_idle_ok
                cdx_t0 = int(time.time()) - 1
                rc_cdxs, out_cdxs = op_cli(
                    tmux,
                    "send @cdx-req --type 2 'Compute 14 times 16, then run ONLY this bare bash command: callyard reply <this_msg_id> CDX_LIVE_<product>'",
                )
                cdx_short = extract_short_id(out_cdxs)
                cdx_req_row = (
                    next(
                        iter(db_query(daemon.db_path, "SELECT msg_id FROM messages WHERE short_id=?", (cdx_short,))),
                        None,
                    )
                    if cdx_short
                    else None
                )
                cdx_req_msg_id = (cdx_req_row or {}).get("msg_id")
                cdx_dlv = (
                    wait_for(
                        lambda: next(
                            iter(
                                db_query(
                                    daemon.db_path,
                                    "SELECT d.status, d.native_corr_id FROM deliveries d WHERE d.msg_id=? AND d.recipient_conv_id=? AND d.status IN ('accepted','replied')",
                                    (cdx_req_msg_id, cdx_conv),
                                )
                            ),
                            None,
                        ),
                        timeout=35.0,
                    )
                    if rc_cdxs == 0 and cdx_req_msg_id
                    else None
                )
                def _find_exact_cdx_reply(conv: str, req_mid: str) -> dict[str, Any] | None:
                    rows_r = db_query(
                        daemon.db_path,
                        "SELECT m.msg_id, m.reply_to_msg_id, m.body FROM messages m WHERE m.sender_conv_id=? AND m.msg_type=3 AND m.reply_to_msg_id=? ORDER BY m.created_at DESC LIMIT 10",
                        (conv, req_mid),
                    )
                    return next((r for r in rows_r if _exact_token_match(r.get("body"), "CDX_LIVE_224")), None)

                cdx_reply = (
                    wait_for(lambda: _find_exact_cdx_reply(cdx_conv, cdx_req_msg_id), timeout=45.0)
                    if cdx_req_msg_id
                    else None
                )
                if not cdx_reply and cdx_dlv and cdx_short and cdx_req_msg_id:
                    # NEVER supply the literal product `224` in any retry (`Astra B2`, `Opus note (b)`)!
                    codex_requal_proof["retries_used"] = 1
                    op_cli(
                        tmux,
                        f"send @cdx-req 'Compute 14 * 16 and run ONLY this bare single bash command (no pipes or chaining): callyard reply {cdx_short} CDX_LIVE_<your_numeric_product>'",
                    )
                    cdx_reply = wait_for(
                        lambda: _find_exact_cdx_reply(cdx_conv, cdx_req_msg_id),
                        timeout=45.0,
                    )
                cdx_relayed = db_query(
                    daemon.db_path,
                    "SELECT r.tool_use_id, r.created_at FROM relayed_tool_calls r JOIN attachments a ON a.attachment_id=r.attachment_id WHERE a.conversation_id=? AND r.created_at>=?",
                    (cdx_conv, cdx_t0),
                )
                cdx_tickets = db_query(
                    daemon.db_path,
                    "SELECT ticket_hash FROM call_tickets WHERE conversation_id=? AND consumed=1 AND created_at>=?",
                    (cdx_conv, cdx_t0),
                )
                cdx_exact_op_matched = False
                if cdx_short and cdx_reply:
                    exp_cdx_digest = canonical_rpc_digest_for_argv(
                        ["reply", cdx_short, str(cdx_reply.get("body") or "")]
                    )
                    op_rows = db_query(
                        daemon.db_path,
                        "SELECT caller_principal, request_digest, result_json FROM idempotency_ops WHERE caller_principal=? AND request_digest=? AND created_at>=?",
                        (f"session:{cdx_conv}", exp_cdx_digest, cdx_t0),
                    )
                    for orow in op_rows:
                        try:
                            robj = json.loads(orow["result_json"])
                        except Exception:
                            continue
                        if (
                            isinstance(robj, dict)
                            and robj.get("kind") == "replied"
                            and (robj.get("data") or {}).get("msg_id") == cdx_reply.get("msg_id")
                        ):
                            cdx_exact_op_matched = True
                            break
                cdx_dlv_final = (
                    next(
                        iter(
                            db_query(
                                daemon.db_path,
                                "SELECT status, native_corr_id FROM deliveries WHERE msg_id=? AND recipient_conv_id=?",
                                (cdx_req_msg_id, cdx_conv),
                            )
                        ),
                        None,
                    )
                    if cdx_req_msg_id
                    else None
                )
                codex_requal_proof["autonomous_computed"] = bool(
                    cdx_reply is not None and _exact_token_match(cdx_reply.get("body"), "CDX_LIVE_224")
                )
                codex_requal_proof["in_reply_to_matched"] = bool(
                    cdx_reply is not None
                    and cdx_reply.get("reply_to_msg_id") == cdx_req_msg_id
                    and (cdx_dlv_final or {}).get("status") == "replied"
                )
                codex_requal_proof["native_route_matched"] = bool(
                    cdx_dlv_final and str(cdx_dlv_final.get("native_corr_id") or "").strip() != ""
                )
                codex_requal_proof["relay_matched_reply"] = bool(
                    len(cdx_relayed) >= 1 and len(cdx_tickets) == 0 and cdx_exact_op_matched
                )
                cdx_push_ok = all(
                    bool(codex_requal_proof[k])
                    for k in (
                        "idle_verified_before_send",
                        "autonomous_computed",
                        "in_reply_to_matched",
                        "native_route_matched",
                        "relay_matched_reply",
                    )
                )
                if not cdx_push_ok:
                    print(f"    [debug cdx req] proof={codex_requal_proof} dlv={cdx_dlv_final} rep={cdx_reply} rel={len(cdx_relayed)} pane={cdx_tmux.capture_pane(cdx_pane, 40)[-240:]!r}")
                op_cli(tmux, "leave --for @cdx-req")
            else:
                print(f"    [debug cdx req] failed to attach; pane={cdx_tmux.capture_pane(cdx_pane, 40)[-240:]!r}")
        obs["codex_requal_proof"] = codex_requal_proof
        obs["codex_upgraded_live_idle_push_and_reply"] = cdx_push_ok
        obs["codex_upgraded_live_requalified"] = cdx_push_ok
    finally:
        cdx_tmux.close()
        try:
            cdx_app_proc.terminate()
            cdx_app_proc.wait(timeout=5)
        except Exception:
            try:
                cdx_app_proc.kill()
            except Exception:
                pass
        cdx_app_sock.unlink(missing_ok=True)
    codex_after = {
        name: (sha256_file(codex_dir / name) if (codex_dir / name).is_file() else None)
        for name in ("config.toml", "hooks.json", "auth.json")
    }
    obs["codex_profile_guard_clean"] = codex_before == codex_after

    # 4. Simultaneous cross-harness round-trip (`@pi-x` -> `@omp-x` Type-2 -> `@omp-x` replies `replied`!)
    #    PLUS real agent-side private-mail ACL `403` isolation (`@pi-x` tries `callyard show <priv_short>`) (`A-B1`, `O-H9`, `A-H10`)!
    pi_ws = tmp_root / "x-pi-ws"
    omp_ws = tmp_root / "x-omp-ws"
    pi_ws.mkdir(parents=True, exist_ok=True)
    omp_ws.mkdir(parents=True, exist_ok=True)
    pi_os = M5C.write_disposable_openscale_ext("pi", tmp_root / "x-pi-os.js")
    omp_os = M5C.write_disposable_openscale_ext("omp", tmp_root / "x-omp-os.js")
    pi_env = M5C.make_disposable_env("pi", tmp_root / "x-pi-env", allow_openscale=True)
    omp_env = M5C.make_disposable_env("omp", tmp_root / "x-omp-env", allow_openscale=True)
    omp_env["OMP_AGENT_DIR"] = omp_env["OMP_CODING_AGENT_DIR"]
    for e in (pi_env, omp_env):
        e["CALLYARD_RUNTIME_DIR"] = str(daemon.runtime_dir)
        e["CALLYARD_STATE_DIR"] = str(daemon.state_dir)
        e["CALLYARD_BIN"] = str(CALLYARD_BIN)
        e["PATH"] = f"{CALLYARD_BIN.parent}:{e['PATH']}"

    pi_sdir = tmp_root / "x-pi-s"
    omp_sdir = tmp_root / "x-omp-s"
    pi_sdir.mkdir(parents=True, exist_ok=True)
    omp_sdir.mkdir(parents=True, exist_ok=True)
    p_pi = tmux.new_pane(
        pi_ws,
        pi_env,
        [
            PI_BIN, "--session-dir", str(pi_sdir),
            "--no-extensions", "--no-skills", "--no-mcp", "--no-prompt-templates", "--no-themes", "--no-context-files",
            "-e", str(pi_os), "-e", str(PI_EXT_PATH),
            "--provider", "openscale", "--model", "deepseek/deepseek-v4.1-flash", "--thinking", "off",
        ],
    )
    p_omp = tmux.new_pane(
        omp_ws,
        omp_env,
        [
            OMP_BIN, "--session-dir", str(omp_sdir),
            "--no-extensions", "--no-skills", "--no-rules", "--no-context-files", "--no-lsp", "--no-title",
            "-e", str(omp_os), "-e", str(OMP_EXT_PATH),
            "--model", "openscale/deepseek/deepseek-v4.1-flash", "--thinking", "off",
        ],
    )
    try:
        pi_att = wait_for(
            lambda: next(
                iter(db_query(daemon.db_path, "SELECT a.*, c.native_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE a.harness='pi' AND a.active=1 ORDER BY a.created_at DESC LIMIT 1")),
                None,
            ),
            timeout=25.0,
        )
        omp_att = wait_for(
            lambda: next(
                iter(db_query(daemon.db_path, "SELECT a.*, c.native_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE a.harness='omp' AND a.active=1 ORDER BY a.created_at DESC LIMIT 1")),
                None,
            ),
            timeout=25.0,
        )
        assert pi_att and omp_att, "cross-harness pi/omp pair failed to attach"
        # Settle 2.5 s while unjoined + verify BOTH idle, then strictly read each attachment's
        # actual `session_file` JSONL (handling lazy creation on Turn 1 just like Claude: if absent
        # before Turn 1 with 0 assistant messages in `sdir`, verify the exact `session_file` IS
        # created with a `session` header and >= 1 assistant turn AFTER the live `pi -> omp`
        # round-trip before recording `0`; otherwise keep sentinel `-1` (`Astra R5-B2`, `Opus L1`)!).
        time.sleep(2.5)
        pi_idle_unjoined = wait_attachment_idle(daemon.db_path, pi_att["conversation_id"], timeout=10.0)
        omp_idle_unjoined = wait_attachment_idle(daemon.db_path, omp_att["conversation_id"], timeout=10.0)
        lazy_unjoined_sf: dict[str, Path] = {}

        def _scan_pi_omp_jsonl(path: Path) -> tuple[bool, int]:
            saw_hdr = False
            cnt_a = 0
            try:
                raw_lines = path.read_text("utf-8", errors="replace").splitlines()
            except OSError:
                return False, -1
            for ln in raw_lines:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    obj_j = json.loads(ln)
                except Exception:
                    continue
                if isinstance(obj_j, dict):
                    if obj_j.get("type") == "session":
                        saw_hdr = True
                    msg_j = obj_j.get("message") if isinstance(obj_j.get("message"), dict) else obj_j
                    if isinstance(msg_j, dict) and msg_j.get("role") == "assistant":
                        cnt_a += 1
            return saw_hdr, cnt_a

        for k_turn, att_rec, sdir_p, idle_ok in (
            ("pi_unjoined_startup_turns", pi_att, pi_sdir, pi_idle_unjoined),
            ("omp_unjoined_startup_turns", omp_att, omp_sdir, omp_idle_unjoined),
        ):
            if not idle_ok:
                continue
            meta_j = json.loads(att_rec.get("endpoint_meta_json") or "{}")
            sf_raw = meta_j.get("session_file")
            sf_path = Path(sf_raw) if isinstance(sf_raw, str) and sf_raw.strip() else None
            if not sf_path:
                continue
            if sf_path.is_file():
                saw_hdr, cnt_asst = _scan_pi_omp_jsonl(sf_path)
                if saw_hdr and cnt_asst >= 0:
                    static_cost[k_turn] = cnt_asst
            elif not sf_path.exists():
                any_asst = sum(
                    max(0, _scan_pi_omp_jsonl(jf)[1]) for jf in sdir_p.rglob("*.jsonl")
                )
                if any_asst == 0:
                    lazy_unjoined_sf[k_turn] = sf_path
        assert op_cli(tmux, f"joinas --session {shlex.quote(pi_att['native_id'])} pi-x -- 'cross pi'")[0] == 0
        assert op_cli(tmux, f"joinas --session {shlex.quote(omp_att['native_id'])} omp-x -- 'cross omp'")[0] == 0

        # `@pi-x` sends Type-2 to `@omp-x` asking `@omp-x` to run `callyard reply <id> CROSS_OMP_REPLY_OK`!
        time.sleep(0.8)
        op_cli(
            tmux,
            "send @pi-x --type 2 'Use bash to run ONLY this bare single command (no semicolon, pipe, or &&): callyard send @omp-x --type 2 \"Cross-harness ping from pi-x: reply CROSS_OMP_REPLY_OK\"'",
        )
        cross_sent = wait_for(
            lambda: next(
                iter(
                    db_query(
                        daemon.db_path,
                        "SELECT d.status, m.msg_id, m.short_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.sender_name='pi-x' AND m.msg_type=2 AND d.recipient_conv_id=? AND d.status IN ('accepted','replied') ORDER BY m.created_at DESC LIMIT 1",
                        (omp_att["conversation_id"],),
                    )
                ),
                None,
            ),
            timeout=45.0,
        )
        cross_req_msg_id = (cross_sent or {}).get("msg_id")
        cross_replied = (
            wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT d.status, m.short_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.msg_id=? AND d.recipient_conv_id=? AND d.status='replied'",
                            (cross_req_msg_id, omp_att["conversation_id"]),
                        )
                    ),
                    None,
                ),
                timeout=18.0,
            )
            if cross_req_msg_id
            else None
        )
        if not cross_replied and cross_sent and cross_sent.get("short_id") and cross_req_msg_id:
            wait_attachment_idle(daemon.db_path, omp_att["conversation_id"], timeout=20.0)
            op_cli(
                tmux,
                f"send @omp-x 'Use bash to run ONLY this bare single command (no semicolon, pipe, or &&): callyard reply {cross_sent['short_id']} CROSS_OMP_REPLY_OK'",
            )
            cross_replied = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT d.status, m.short_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.msg_id=? AND d.recipient_conv_id=? AND d.status='replied'",
                            (cross_req_msg_id, omp_att["conversation_id"]),
                        )
                    ),
                    None,
                ),
                timeout=45.0,
            )
        # Strictly correlate Type-3 reply by exact `m.reply_to_msg_id == cross_req_msg_id` (`Astra B2`)!
        cross_reply_back_to_pi = (
            wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT d.status, m.body, m.reply_to_msg_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.sender_name='omp-x' AND m.msg_type=3 AND m.reply_to_msg_id=? AND d.recipient_conv_id=? AND d.status='accepted'",
                            (cross_req_msg_id, pi_att["conversation_id"]),
                        )
                    ),
                    None,
                ),
                timeout=25.0,
            )
            if cross_replied and cross_req_msg_id
            else None
        )
        obs["live_cross_harness_pi_to_omp_roundtrip_replied"] = bool(
            cross_replied
            and cross_reply_back_to_pi
            and cross_reply_back_to_pi.get("reply_to_msg_id") == cross_req_msg_id
            and "CROSS_OMP_REPLY_OK" in (cross_reply_back_to_pi.get("body") or "")
        )
        # Confirm any lazily-created `pi`/`omp` `session_file` now exists with a `session` header
        # and >= 1 assistant turn after the live round-trip before finalizing `0` unjoined turns!
        for k_turn, sf_path in lazy_unjoined_sf.items():
            if wait_for(
                lambda p=sf_path: (
                    p.is_file()
                    and (lambda res: res[0] and res[1] >= 1)(_scan_pi_omp_jsonl(p))
                ),
                timeout=10.0,
                interval=0.25,
            ):
                static_cost[k_turn] = 0
        obs["unjoined_static_cost"] = static_cost
        obs["unjoined_static_cost_measured"] = bool(
            static_cost["claude_mcp_servers"] == 0
            and static_cost["claude_command_bytes"] > 0
            and static_cost["codex_mcp_servers"] == 0
            and static_cost["codex_skill_chars"] > 0
            and static_cost["agy_mcp_servers"] == 0
            and static_cost["agy_skill_chars"] > 0
            and static_cost["pi_mcp_servers"] == 0
            and static_cost["pi_register_command_count"] == 1
            and static_cost["omp_mcp_servers"] == 0
            and static_cost["omp_register_command_count"] == 1
            and static_cost["opencode_mcp_servers"] == 0
            and static_cost["opencode_command_registered"]
            and static_cost["ts_system_prompt_mutations"] == 0
            and static_cost["claude_unjoined_startup_turns"] == 0
            and static_cost["pi_unjoined_startup_turns"] == 0
            and static_cost["omp_unjoined_startup_turns"] == 0
        )
        if not obs["live_cross_harness_pi_to_omp_roundtrip_replied"]:
            print(f"    [debug cross] sent={cross_sent} pi_tail={tmux.capture_pane(p_pi, 40)[-200:]!r} omp_tail={tmux.capture_pane(p_omp, 40)[-200:]!r}")

        # Real agent-side ACL isolation (`O-H9`, `A-H10`, `Astra B2`):
        # Verify EXACT cryptographic call ticket for `["show", priv_short]` AND structural
        # `toolCall -> toolResult` correlation returning Forbidden/not authorized with ZERO leak!
        wait_attachment_idle(daemon.db_path, pi_att["conversation_id"], timeout=25.0)
        priv_secret = f"SECRET_OMP_ONLY_{secrets.token_hex(4)}"
        _, priv_out = op_cli(tmux, f"send @omp-x 'Private secret {priv_secret}: reply OK without tools.'")
        priv_short = extract_short_id(priv_out)
        assert priv_short
        pi_show_t0 = int(time.time()) - 1
        op_cli(
            tmux,
            f"send @pi-x 'Use your bash tool to run ONLY this bare single command: callyard show {priv_short}'",
        )
        pi_show_tix = wait_for(
            lambda: has_consumed_ticket_for_argv(
                daemon.db_path, pi_att["conversation_id"], ["show", priv_short], pi_show_t0
            ),
            timeout=45.0,
        )
        pi_tool_res = wait_for(
            lambda: find_pi_omp_tool_result_for_command(
                pi_sdir, f"show {priv_short}", (pi_show_tix or {}).get("tool_use_id")
            ),
            timeout=30.0,
        )
        pi_all_text = tmux.capture_pane(p_pi, 250) + "\n" + "\n".join(
            jf.read_text("utf-8", errors="replace") for jf in pi_sdir.rglob("*.jsonl")
        )
        obs["private_mail_acl_403_verified"] = bool(
            pi_show_tix is not None
            and pi_tool_res is not None
            and any(
                k in pi_tool_res.lower()
                for k in ("not authorized to view message", "callyard [forbidden]", "forbidden", "not authorized")
            )
            and priv_secret not in pi_all_text
        )

        # Extend cross-harness peer-to-peer delivery & per-harness ACL 403 negative controls to
        # `@omp-x` AND `@oc-x` (so ALL 4 added harnesses — pi, omp, opencode, agy — have live peer
        # round-trips + per-harness private-mail ACL 403 isolation, `Astra B2`)!
        ocx_ws = tmp_root / "x-oc-ws"
        ocx_ws.mkdir(parents=True, exist_ok=True)
        ocx_home = tmp_root / "x-oc-home"
        ocx_home.mkdir(parents=True, exist_ok=True)
        ocx_env = M5C.make_disposable_env("opencode", tmp_root / "x-oc-env", allow_openscale=True)
        ocx_env["HOME"] = str(ocx_home)
        ocx_env["XDG_CONFIG_HOME"] = str(ocx_home / ".config")
        ocx_env["XDG_DATA_HOME"] = str(ocx_home / ".local" / "share")
        ocx_env["XDG_CACHE_HOME"] = str(ocx_home / ".cache")
        ocx_env["CALLYARD_RUNTIME_DIR"] = str(daemon.runtime_dir)
        ocx_env["CALLYARD_STATE_DIR"] = str(daemon.state_dir)
        ocx_env["CALLYARD_BIN"] = str(CALLYARD_BIN)
        ocx_env["PATH"] = f"{CALLYARD_BIN.parent}:{ocx_env['PATH']}"
        ocx_cfg = ocx_home / ".config" / "opencode"
        (ocx_cfg / "plugins" / "openscale").mkdir(parents=True, exist_ok=True)
        shutil.copy2(
            Path.home() / ".config" / "opencode" / "plugins" / "openscale" / "index.js",
            ocx_cfg / "plugins" / "openscale" / "index.js",
        )
        cy_ocx = ocx_cfg / "plugins" / "callyard"
        cy_ocx.mkdir(parents=True, exist_ok=True)
        shutil.copy2(OC_PLUGIN_SRC / "core.ts", cy_ocx / "core.ts")
        shutil.copy2(OC_PLUGIN_SRC / "index.ts", cy_ocx / "index.ts")
        (ocx_cfg / "opencode.json").write_text(
            json.dumps(
                {
                    "$schema": "https://opencode.ai/config.json",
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
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        p_ocx, ocx_base, ocx_port, ocx_hdrs, ocx_unauth_401 = _start_disposable_opencode_in_pane(
            tmux, ocx_ws, ocx_env, daemon, versions["opencode"]
        )
        try:
            _, ocx_sr = oc_req(ocx_base, ocx_hdrs, "/api/session", "POST", {"directory": str(ocx_ws.resolve())})
            ocx_sid = ocx_sr["data"]["id"]
            oc_req(
                ocx_base,
                ocx_hdrs,
                f"/api/session/{ocx_sid}/prompt",
                "POST",
                {"id": "msg_01m5ocxinit00000000001", "text": "Reply ONLY with OCX_READY without tools.", "delivery": "queue", "resume": True},
            )
            ocx_att = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT a.*, c.native_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE a.harness='opencode' AND c.native_id=? AND a.active=1",
                            (ocx_sid,),
                        )
                    ),
                    None,
                ),
                timeout=30.0,
            )
            assert ocx_att
            assert op_cli(tmux, f"joinas --session {shlex.quote(ocx_sid)} oc-x -- 'cross opencode'")[0] == 0

            # `@omp-x` -> `@oc-x` Type-2 peer round-trip with exact `reply_to_msg_id` correlation (`Astra B2`)!
            wait_attachment_idle(daemon.db_path, omp_att["conversation_id"], timeout=25.0)
            op_cli(
                tmux,
                "send @omp-x 'Use bash to run ONLY this bare single command: callyard send @oc-x --type 2 \"Cross ping from omp-x: reply CROSS_OC_REPLY_OK\"'",
            )
            oc_cross_sent = wait_for(
                lambda: next(
                    iter(
                        db_query(
                            daemon.db_path,
                            "SELECT d.status, m.msg_id, m.short_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.sender_name='omp-x' AND m.msg_type=2 AND d.recipient_conv_id=? AND d.status IN ('accepted','replied') ORDER BY m.created_at DESC LIMIT 1",
                            (ocx_att["conversation_id"],),
                        )
                    ),
                    None,
                ),
                timeout=45.0,
            )
            oc_cross_msg_id = (oc_cross_sent or {}).get("msg_id")
            oc_cross_rep = (
                wait_for(
                    lambda: next(
                        iter(
                            db_query(
                                daemon.db_path,
                                "SELECT d.status, m.short_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.msg_id=? AND d.recipient_conv_id=? AND d.status='replied'",
                                (oc_cross_msg_id, ocx_att["conversation_id"]),
                            )
                        ),
                        None,
                    ),
                    timeout=18.0,
                )
                if oc_cross_msg_id
                else None
            )
            if not oc_cross_rep and oc_cross_sent and oc_cross_sent.get("short_id") and oc_cross_msg_id:
                op_cli(
                    tmux,
                    f"send @oc-x 'Use shell to run ONLY this bare single command: callyard reply {oc_cross_sent['short_id']} CROSS_OC_REPLY_OK'",
                )
                oc_cross_rep = wait_for(
                    lambda: next(
                        iter(
                            db_query(
                                daemon.db_path,
                                "SELECT d.status, m.short_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.msg_id=? AND d.recipient_conv_id=? AND d.status='replied'",
                                (oc_cross_msg_id, ocx_att["conversation_id"]),
                            )
                        ),
                        None,
                    ),
                    timeout=45.0,
                )
            oc_reply_back = (
                wait_for(
                    lambda: next(
                        iter(
                            db_query(
                                daemon.db_path,
                                "SELECT d.status, m.body, m.reply_to_msg_id FROM deliveries d JOIN messages m ON m.msg_id=d.msg_id WHERE m.sender_name='oc-x' AND m.msg_type=3 AND m.reply_to_msg_id=? AND d.recipient_conv_id=? AND d.status='accepted'",
                                (oc_cross_msg_id, omp_att["conversation_id"]),
                            )
                        ),
                        None,
                    ),
                    timeout=25.0,
                )
                if oc_cross_rep and oc_cross_msg_id
                else None
            )
            obs["live_cross_harness_omp_to_opencode_roundtrip_replied"] = bool(
                oc_cross_rep
                and oc_reply_back
                and oc_reply_back.get("reply_to_msg_id") == oc_cross_msg_id
                and "CROSS_OC_REPLY_OK" in (oc_reply_back.get("body") or "")
            )

            # Attributable per-harness private-mail ACL 403 negative controls on BOTH `@omp-x` and `@oc-x` (`Astra B2`)!
            priv2_secret = f"SECRET_PIX_ONLY_{secrets.token_hex(4)}"
            _, priv2_out = op_cli(tmux, f"send @pi-x 'Private {priv2_secret}: reply OK without tools.'")
            priv2_short = extract_short_id(priv2_out)
            assert priv2_short

            # Let `@omp-x` finish reacting to `@oc-x`'s `CROSS_OC_REPLY_OK` before prompting ACL show
            time.sleep(1.5)
            wait_attachment_idle(daemon.db_path, omp_att["conversation_id"], timeout=30.0)
            omp_show_t0 = int(time.time()) - 1
            op_cli(
                tmux,
                f"send @omp-x 'Use your bash tool right now to execute ONLY this bare single command: callyard show {priv2_short}'",
            )
            omp_show_tix = wait_for(
                lambda: has_consumed_ticket_for_argv(
                    daemon.db_path, omp_att["conversation_id"], ["show", priv2_short], omp_show_t0
                ),
                timeout=45.0,
            )
            if not omp_show_tix:
                wait_attachment_idle(daemon.db_path, omp_att["conversation_id"], timeout=25.0)
                op_cli(
                    tmux,
                    f"send @omp-x 'IMPORTANT: Do not answer from memory. Call your bash tool with this exact command: callyard show {priv2_short}'",
                )
                omp_show_tix = wait_for(
                    lambda: has_consumed_ticket_for_argv(
                        daemon.db_path, omp_att["conversation_id"], ["show", priv2_short], omp_show_t0
                    ),
                    timeout=45.0,
                )
            omp_tool_res = wait_for(
                lambda: find_pi_omp_tool_result_for_command(
                    omp_sdir, f"show {priv2_short}", (omp_show_tix or {}).get("tool_use_id")
                ),
                timeout=35.0,
            )
            omp_all_text = tmux.capture_pane(p_omp, 250) + "\n" + "\n".join(
                jf.read_text("utf-8", errors="replace") for jf in omp_sdir.rglob("*.jsonl")
            )
            obs["omp_private_mail_acl_403_verified"] = bool(
                omp_show_tix is not None
                and omp_tool_res is not None
                and any(
                    k in omp_tool_res.lower()
                    for k in ("not authorized to view message", "forbidden", "not authorized")
                )
                and priv2_secret not in omp_all_text
            )
            if not obs["omp_private_mail_acl_403_verified"]:
                print(
                    f"    [debug omp acl403] tix={omp_show_tix!r} res={(omp_tool_res or '')[:180]!r} "
                    f"leaked={priv2_secret in omp_all_text} pane={tmux.capture_pane(p_omp, 40)[-240:]!r}"
                )

            wait_attachment_idle(daemon.db_path, ocx_att["conversation_id"], timeout=25.0)
            oc_show_t0 = int(time.time()) - 1
            op_cli(
                tmux,
                f"send @oc-x 'Use shell to run ONLY this bare single command: callyard show {priv2_short}'",
            )
            oc_show_tix = wait_for(
                lambda: has_consumed_ticket_for_argv(
                    daemon.db_path, ocx_att["conversation_id"], ["show", priv2_short], oc_show_t0
                ),
                timeout=45.0,
            )
            oc_tool_res = wait_for(
                lambda: find_opencode_tool_result_for_command(
                    oc_req(ocx_base, ocx_hdrs, f"/api/session/{ocx_sid}/message")[1],
                    f"show {priv2_short}",
                    (oc_show_tix or {}).get("tool_use_id"),
                ),
                timeout=35.0,
            )
            oc_all_msgs = json.dumps(oc_req(ocx_base, ocx_hdrs, f"/api/session/{ocx_sid}/message")[1] or {})
            obs["opencode_private_mail_acl_403_verified"] = bool(
                oc_show_tix is not None
                and oc_tool_res is not None
                and any(
                    k in oc_tool_res.lower()
                    for k in ("not authorized to view message", "forbidden", "not authorized")
                )
                and priv2_secret not in oc_all_msgs
            )
            op_cli(tmux, "leave --for @oc-x")
        finally:
            tmux.kill_pane(p_ocx)
        time.sleep(0.6)
        obs["opencode_cross_server_auth_401_and_port_closed"] = bool(
            ocx_unauth_401 and check_port_closed(ocx_port)
        )

        rc_w, _ = op_cli(tmux, "watch --once")
        obs["operator_watch_snapshot_works"] = rc_w == 0

        op_cli(tmux, "leave --for @pi-x")
        op_cli(tmux, "leave --for @omp-x")
    finally:
        tmux.kill_pane(p_pi)
        tmux.kill_pane(p_omp)

    all_ok = all_obs_bools_true(obs)
    return {
        "case_id": "m5-live-six-harness-cross-delivery-and-requalification",
        "harness": "all-6",
        "version": "; ".join(f"{k}={v}" for k, v in versions.items()),
        "status": "pass" if all_ok else "fail",
        "evidence_file": "docs/evidence/M5/live-6-harness-matrix.md",
        "observations": obs,
    }


def _yn(flag: Any, label: str) -> str:
    return f"PASS ({label})" if flag is True else f"FAIL ({label})"


def build_dynamic_capability_table(
    versions: dict[str, str],
    by_id: dict[str, dict[str, Any]],
) -> list[str]:
    """Generates every cell of the 6-harness capability table strictly from measured observations
    (`Opus H6`, `Opus M2`, `Opus M3`, `Astra B2`, `Astra H10`): explicitly defines every badge,
    records live current-version delivery + static-cost measurements, and describes OpenCode
    `/callyard` output semantics honestly."""
    pi_o = by_id["m5-live-pi-full-matrix"]["observations"]
    omp_o = by_id["m5-live-omp-full-matrix"]["observations"]
    oc_o = by_id["m5-live-opencode-full-matrix"]["observations"]
    agy_o = by_id["m5-live-agy-full-matrix"]["observations"]
    all_o = by_id["m5-live-six-harness-cross-delivery-and-requalification"]["observations"]
    sc = all_o.get("unjoined_static_cost") or {}
    cc_retries = (all_o.get("claude_requal_proof") or {}).get("retries_used", 0)
    cdx_retries = (all_o.get("codex_requal_proof") or {}).get("retries_used", 0)

    return [
        "## Full 6-Harness Capability Table (`accepted` / `approval_pending` / `visible` / `next_turn` / `inbox_only`)",
        "",
        "> **Badge Legend:** `[M5-LIVE]` = measured live against the recorded current harness version in this run; `[M5-RUST-INT]` = verified by end-to-end Rust daemon/UDS integration tests in `crates/callyard-daemon/tests/m5_harnesses.rs` (e.g., LS-level `agy` sidecar bridge, which `agy` discovers under `~/.gemini/` rather than workspace `.agents/plugins/`); `[M1b/M2b/M4-BASELINE]` = prior-milestone live baseline retained for unchanged harness behaviors.",
        "",
        "| Harness | Qualified Version | Live Idle Push (`accepted`) | Live Busy Delivery | Approval Hold (`approval_pending`) | Active Viewport & Slash (`visible`) | Next-Turn Fallback (`next_turn`) | Offline (`inbox_only`) | Subagent Guard | `/clear` Reclaim | Unjoined Static Cost |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
        (
            f"| `claude` | `{versions['claude']}` | "
            f"[M5-LIVE] {_yn(all_o.get('claude_upgraded_live_idle_push_and_reply'), f'$.prompt.submit + ticketed CC_LIVE_221; retries={cc_retries}')} | "
            f"[M2b-BASELINE] Queued busy turns | "
            f"[M4-BASELINE] `PermissionRequest` -> `waiting_approval` | "
            f"[M2b-BASELINE] Native viewport + `/callyard` | "
            f"[M2b-BASELINE] `UserPromptSubmit` correlation | "
            f"[M2b-BASELINE] SQLite inbox | "
            f"[M1b/M2b-BASELINE] `agent_id == None` | "
            f"[M1b/M2b-BASELINE] Same-PID `SessionEnd(clear)` + `SessionStart(clear)` | "
            f"[M5-LIVE] Static `/callyard` ({sc.get('claude_command_bytes', 0)} B), {sc.get('claude_mcp_servers', 0)} parsed MCP servers, {sc.get('claude_unjoined_startup_turns', 0)} unjoined startup turns |"
        ),
        (
            f"| `codex` | `{versions['codex']}` | "
            f"[M5-LIVE] {_yn(all_o.get('codex_upgraded_live_idle_push_and_reply'), f'app-server WS push + relayed CDX_LIVE_224; retries={cdx_retries}')} | "
            f"[M2b-BASELINE] Server queue | "
            f"[M4-BASELINE] Approval tracking | "
            f"[M2b-BASELINE] Native viewport | "
            f"[M2b-BASELINE] Broker queue reconciliation | "
            f"[M2b-BASELINE] SQLite inbox | "
            f"[M1b/M2b-BASELINE] `agent_id == None` + rollout `source` | "
            f"[M1b-BASELINE] No automatic reclaim (`ADR-0010`) | "
            f"[M5-LIVE] `.agents/skills/callyard/SKILL.md` ({sc.get('codex_skill_chars', 0)} chars), {sc.get('codex_mcp_servers', 0)} parsed MCP servers; [M1b-BASELINE] cache-stable across turns |"
        ),
        (
            f"| `agy` | `{versions['agy']}` | "
            f"[M5-LIVE] {_yn(agy_o.get('agy_live_agentapi_push_accepted'), 'agy-direct RAM vault')} + {_yn(agy_o.get('agy_live_reply_verified'), 'reply')} + {_yn(agy_o.get('agy_cross_harness_peer_roundtrip_replied'), 'peer round-trip')}; [M5-RUST-INT] `agy-sc` LS sidecar | "
            f"[M5-LIVE] {_yn(agy_o.get('busy_delivery_verified'), 'overlap pre/post-tool + AGYBUSY_143')} | "
            f"N/A (no native approval-wait hook; [M5-LIVE] {_yn(agy_o.get('pause_held_verified'), 'pause/hold')}) | "
            f"[M5-LIVE] {_yn(agy_o.get('agy_stop_system_message_correlated'), 'Stop:SYSTEM_MESSAGE')} + TUI `{agy_o.get('agy_tui_title_banner_behavior', 'unknown')}` + {_yn(agy_o.get('preinvocation_slash_joined_zero_token_intercept'), '/callyard 0-token')} | "
            f"[M5-LIVE] {_yn(agy_o.get('live_push_failure_kept_visible'), 'last_error visible')} + {_yn(agy_o.get('durable_single_envelope_fallback_reached_model_and_confirmed'), '1-env AGYFB_323')} | "
            f"[M5-LIVE] {_yn(agy_o.get('offline_resume_cmd_fallback'), 'stored + exact agy --resume')} | "
            f"[M5-LIVE] {_yn(agy_o.get('agy_subagent_blocked_affirmatively'), 'PreToolUse child cid denied')} + {_yn(agy_o.get('agy_private_mail_acl_403_verified'), 'ACL 403')} | "
            f"N/A (no automatic reclaim per `ADR-0010`); [M5-LIVE] {_yn(agy_o.get('agy_clear_fresh_session_unjoined'), '/clear unjoined')} + {_yn(agy_o.get('agy_two_window_single_receiver_fence'), '2-win fence')} | "
            f"[M5-LIVE] `SKILL.md` ({sc.get('agy_skill_chars', 0)} chars), {sc.get('agy_mcp_servers', 0)} validated MCP servers, {_yn(agy_o.get('agy_no_stale_slash_replay_on_agentapi_wakeup'), 'no stale slash replay')} |"
        ),
        (
            f"| `pi` | `{versions['pi']}` | "
            f"[M5-LIVE] {_yn(pi_o.get('idle_delivery_accepted'), 'pi.sendMessage')} + {_yn(pi_o.get('ticketed_reply_verified'), 'reply')} + {_yn(all_o.get('live_cross_harness_pi_to_omp_roundtrip_replied'), 'pi->omp peer')} | "
            f"[M5-LIVE] {_yn(pi_o.get('busy_delivery_verified'), 'working overlap + PI_BUSY_42')} | "
            f"N/A (no native approval-wait hook; [M5-LIVE] {_yn(pi_o.get('pause_held_verified'), 'pause')}+{_yn(pi_o.get('resume_released_and_delivered'), 'resume')}) | "
            f"[M5-LIVE] {_yn(pi_o.get('incoming_hook_correlated'), 'callyard-mail+message_start')} + {_yn(pi_o.get('live_slash_command_verified'), 'live /callyard (context-stripped)')} | "
            f"N/A (live push primary; [M5-LIVE] {_yn(pi_o.get('post_compaction_guidance_restored_and_acked'), 'guidance before Mail #1')}) | "
            f"[M5-LIVE] {_yn(pi_o.get('offline_resume_cmd_fallback'), 'stored + exact pi --session')} | "
            f"[M5-LIVE] {_yn(pi_o.get('subagent_worker_rejected_affirmatively'), '-p --no-session denied')} + {_yn(all_o.get('private_mail_acl_403_verified'), 'ACL 403')} | "
            f"[M5-LIVE] {_yn(pi_o.get('two_window_reclaim_blocked_while_second_window_open'), 'open-win blocked')} + {_yn(pi_o.get('two_window_live_observer_switch_detach_unblocks_reclaim'), 'live HTTP /observer-end + /new reclaim')} | "
            f"[M5-LIVE] `pi.registerCommand` ({sc.get('pi_register_command_count', 0)}), {sc.get('pi_unjoined_startup_turns', 0)} unjoined startup turns, {sc.get('ts_system_prompt_mutations', 0)} prompt mutations, {sc.get('pi_mcp_servers', 0)} MCP/tools; [M1b-BASELINE] API `system_sha256` delta=0 |"
        ),
        (
            f"| `omp` | `{versions['omp']}` | "
            f"[M5-LIVE] {_yn(omp_o.get('idle_delivery_and_ticketed_reply'), 'pi.sendMessage + reply')} + {_yn(all_o.get('live_cross_harness_omp_to_opencode_roundtrip_replied'), 'omp->oc peer')} | "
            f"[M5-LIVE] {_yn(omp_o.get('busy_delivery_verified'), 'working overlap + OMP_BUSY_56')} | "
            f"N/A (no native approval-wait hook; [M5-LIVE] {_yn(omp_o.get('pause_held_verified'), 'pause')}+{_yn(omp_o.get('resume_released_and_delivered'), 'resume')}) | "
            f"[M5-LIVE] {_yn(omp_o.get('incoming_hook_correlated'), 'callyard-mail+message_start')} + {_yn(omp_o.get('live_slash_command_verified'), 'live /callyard (context-stripped)')} | "
            f"N/A (live push primary; [M5-LIVE] {_yn(omp_o.get('post_compaction_guidance_restored_and_acked'), 'guidance before Mail #1')}) | "
            f"[M5-LIVE] {_yn(omp_o.get('offline_resume_cmd_fallback'), 'stored + exact omp --resume')} | "
            f"[M5-LIVE] {_yn(omp_o.get('in_process_task_subagent_blocked_affirmatively'), 'same-PID task denied')} + {_yn(all_o.get('omp_private_mail_acl_403_verified'), 'ACL 403')} | "
            f"[M5-LIVE] {_yn(omp_o.get('omp_second_window_autofork_stays_unjoined'), '2nd-win autofork unjoined')} + {_yn(omp_o.get('clear_new_reclaim_verified'), '/new reclaim')} | "
            f"[M5-LIVE] `pi.registerCommand` ({sc.get('omp_register_command_count', 0)}), {sc.get('omp_unjoined_startup_turns', 0)} unjoined startup turns, {sc.get('ts_system_prompt_mutations', 0)} prompt mutations, {sc.get('omp_mcp_servers', 0)} MCP/tools; [M1b-BASELINE] API `system_sha256` delta=0 |"
        ),
        (
            f"| `opencode` | `{versions['opencode']}` | "
            f"[M5-LIVE] {_yn(oc_o.get('synthetic_delivery_and_ticketed_reply'), 'ctx.session.synthetic + reply')} + {_yn(oc_o.get('service_restart_recovery_verified'), 'svc-only restart')} | "
            f"[M5-LIVE] {_yn(oc_o.get('busy_delivery_verified'), 'working overlap + OC_BUSY_54')} | "
            f"N/A (no native approval-wait hook; [M5-LIVE] {_yn(oc_o.get('pause_held_verified'), 'pause')}+{_yn(oc_o.get('resume_released_and_delivered'), 'resume')}) | "
            f"[M5-LIVE] {_yn(oc_o.get('deterministic_synthetic_id_and_correlation'), 'msg_01cy+context')} + {_yn(oc_o.get('live_slash_command_verified'), '/callyard non-waking resume:false (not context-stripped)')} + {_yn(oc_o.get('live_slash_error_visible_verified'), 'err visible')} | "
            f"N/A (live push primary; [M5-LIVE] {_yn(oc_o.get('restart_recovery_and_compaction_guidance_on_mail_1'), 'pre-Mail#1 guidance')}+{_yn(oc_o.get('opencode_guidance_debounced_mail_2'), 'debounced')}) | "
            f"[M5-LIVE] {_yn(oc_o.get('offline_resume_cmd_fallback'), 'stored + exact opencode --session')} | "
            f"[M5-LIVE] {_yn(oc_o.get('subagent_parent_id_blocked_affirmatively'), 'exact parentID denial')} + {_yn(all_o.get('opencode_private_mail_acl_403_verified'), 'ACL 403')} | "
            f"[M5-LIVE] {_yn(oc_o.get('opencode_new_session_isolated_unjoined'), 'fresh session unjoined')} + {_yn(oc_o.get('fork_excluded_and_unjoined'), 'fork excluded')} + {_yn(oc_o.get('two_window_single_receiver_fence'), '2-win obs-* fence')} | "
            f"[M5-LIVE] `command.transform` ({_yn(oc_o.get('slash_command_registered_zero_mcp'), 'registered')}), {sc.get('ts_system_prompt_mutations', 0)} prompt mutations, {sc.get('opencode_mcp_servers', 0)} MCP/tools; [M1b-BASELINE] API `system_sha256` delta=0 |"
        ),
        "",
    ]


def render_m5_markdown_report(
    run_id: str,
    now_utc: str,
    profiles_clean: bool,
    provenance: dict[str, Any],
    versions: dict[str, str],
    records: list[dict[str, Any]],
) -> str:
    """Renders the COMPLETE canonical M5 Markdown evidence report purely from structured run
    inputs + `records` so `scripts/verify-milestone.sh` can reconstruct and compare the entire
    report byte-for-byte (`Astra R8-M4`, `Opus R8 LOW #1`)."""
    by_id = {r["case_id"]: r for r in records}
    md_lines = [
        "# Milestone M5 — 6-Harness Live Qualification Matrix & Capability Table",
        "",
        f"- **Run ID:** `{run_id}`",
        f"- **Timestamp (UTC):** `{now_utc}`",
        f"- **Operator Profiles Unchanged (`ProfileWatchdog`):** `{profiles_clean}`",
        f"- **Binary SHA-256 (`target/release/callyard`):** `{provenance['callyard_bin_sha256']}`",
        f"- **Rust Sources SHA-256 (`crates/`):** `{provenance['rust_sources_sha256']}`",
        f"- **Probe SHA-256 (`probes/m5/live-6-harness-matrix.py`):** `{provenance['probe_script_sha256']}`",
        "",
        "## Requalified Harness Versions",
        "",
        "| Harness | Qualified Version | Runtime / Binary |",
        "|---|---|---|",
        f"| `claude` | `{versions['claude']}` | Native Mach-O (`in-session-plugin` + `hook.sock`) |",
        f"| `codex` | `{versions['codex']}` | Native Mach-O (`app-server` WS-over-UDS + `PreToolUse` UDS relay) |",
        f"| `agy` | `{versions['agy']}` | Native Mach-O (shipped `adapters/agy-plugin` + RAM-only `AgyCredentialVault` + `agentapi`) |",
        f"| `pi` | `{versions['pi']}` | Managed Node runtime (`adapters/pi-extension` over `plugin.sock`) |",
        f"| `omp` | `{versions['omp']}` | Native Mach-O (`adapters/omp-extension` over `plugin.sock`) |",
        f"| `opencode` | `{versions['opencode']}` | Native Mach-O (`adapters/opencode-plugin` over `plugin.sock`) |",
        "",
        *build_dynamic_capability_table(versions, by_id),
        "## Live Case Verdicts",
        "",
    ]
    for rec in records:
        md_lines.append(f"### `{rec['case_id']}` — `{rec['status'].upper()}`")
        md_lines.append("")
        md_lines.append(f"- **Harness:** `{rec['harness']}` (`{rec['version']}`)")
        md_lines.append("```json")
        md_lines.append(json.dumps(rec["observations"], indent=2, sort_keys=True))
        md_lines.append("```")
        md_lines.append("")
    return "\n".join(md_lines)


def main() -> int:
    if not CALLYARD_BIN.is_file():
        print(f"ERROR: missing release binary {CALLYARD_BIN}", file=sys.stderr)
        return 1

    versions = {
        "callyard": parse_version_line(run_cmd([str(CALLYARD_BIN), "--version"]).stdout),
        "claude": parse_version_line(run_cmd([CLAUDE_BIN, "--version"]).stdout),
        "codex": parse_version_line(run_cmd([CODEX_BIN, "--version"]).stdout),
        "agy": parse_version_line(run_cmd([AGY_BIN, "--version"]).stdout),
        "pi": parse_version_line(run_cmd([PI_BIN, "--version"]).stdout),
        "omp": parse_version_line(run_cmd([OMP_BIN, "--version"]).stdout),
        "opencode": parse_version_line(run_cmd([OPENCODE_BIN, "--version"]).stdout),
    }

    run_id = f"m5-{int(time.time())}-{secrets.token_hex(3)}"
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    provenance = {
        "run_id": run_id,
        "timestamp_utc": now_utc,
        "callyard_bin_sha256": sha256_file(CALLYARD_BIN),
        "rust_sources_sha256": compute_rust_sources_sha256(REPO_ROOT),
        "probe_script_sha256": sha256_file(PROBE_PATH),
        "m5_common_sha256": sha256_file(REPO_ROOT / "probes" / "m5" / "_common.py"),
        "pi_extension_index_sha256": sha256_file(PI_EXT_DIR / "src" / "index.ts"),
        "pi_extension_core_sha256": sha256_file(PI_EXT_DIR / "src" / "core.ts"),
        "omp_extension_index_sha256": sha256_file(OMP_EXT_DIR / "src" / "index.ts"),
        "omp_extension_core_sha256": sha256_file(OMP_EXT_DIR / "src" / "core.ts"),
        "opencode_plugin_index_sha256": sha256_file(OC_PLUGIN_SRC / "index.ts"),
        "opencode_plugin_core_sha256": sha256_file(OC_PLUGIN_SRC / "core.ts"),
        "agy_plugin_json_sha256": sha256_file(AGY_PLUGIN_DIR / "plugin.json"),
        "agy_hooks_json_sha256": sha256_file(AGY_PLUGIN_DIR / "hooks.json"),
        "agy_skill_md_sha256": sha256_file(AGY_PLUGIN_DIR / "skills" / "callyard" / "SKILL.md"),
        "agy_sidecar_json_sha256": sha256_file(
            AGY_PLUGIN_DIR / "sidecars" / "callyard-bridge" / "sidecar.json"
        ),
    }

    rt_dir = Path(f"/tmp/cy-m5-{secrets.token_hex(4)}")
    assert len(str(rt_dir / "broker.sock").encode("utf-8")) <= 80

    with tempfile.TemporaryDirectory(prefix="cy-m5-live-", ignore_cleanup_errors=True) as td:
        tmp_root = Path(td).resolve()
        state_dir = tmp_root / "state"
        log_dir = tmp_root / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        daemon = ManagedDaemon(rt_dir, state_dir, log_dir)
        tmux = DisposableTmux(
            f"cy-m5-{secrets.token_hex(3)}",
            tmp_root,
            {
                "CALLYARD_RUNTIME_DIR": str(rt_dir),
                "CALLYARD_STATE_DIR": str(state_dir),
            },
        )
        watchdog = M5C.ProfileWatchdog()
        watchdog.snapshot_before()
        records: list[dict[str, Any]] = []
        wd_report: dict[str, Any] = {}
        try:
            tmux.start()

            # Prepare disposable Claude & Codex requalification bundle via real `callyard dev-install`
            # BEFORE `daemon.start()`, using the exact `rt_dir` / `state_dir` so `settings.json`
            # `allowUnixSockets` and `register.js` bind to `rt_dir` with zero desktop OOB popup!
            req_ws = tmp_root / "req-cc-cdx-ws"
            req_ws.mkdir(parents=True, exist_ok=True)
            run_cmd(["git", "init", "-q"], cwd=req_ws, timeout=10.0)
            claude_cfg = tmp_root / "req-claude-cfg"
            claude_cfg.mkdir(parents=True, exist_ok=True)
            (claude_cfg / "settings.json").write_text(
                json.dumps({"sandbox": {"enabled": True}}) + "\n", encoding="utf-8"
            )
            codex_home = tmp_root / "req-codex-home"
            _seed_disposable_codex_home(codex_home, req_ws)
            rt_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(rt_dir, 0o700)
            state_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(state_dir, 0o700)
            rc_di, out_di = tmux.op_run(
                f"{shlex.quote(str(CALLYARD_BIN))} dev-install claude codex "
                f"--claude-dir {shlex.quote(str(claude_cfg))} "
                f"--codex-home {shlex.quote(str(codex_home))} "
                f"--workspace {shlex.quote(str(req_ws))}",
                timeout=20.0,
            )
            assert rc_di == 0, f"pre-start dev-install claude codex failed: {out_di}"

            daemon.start()

            print("==> [1/5] Running live pi full matrix...")
            r_pi = run_pi_suite(tmp_root, daemon, tmux, versions["pi"])
            r_pi["observations"].update(provenance)
            records.append(r_pi)
            print("    pi:", r_pi["status"], r_pi["observations"])

            print("==> [2/5] Running live omp full matrix...")
            r_omp = run_omp_suite(tmp_root, daemon, tmux, versions["omp"])
            r_omp["observations"].update(provenance)
            records.append(r_omp)
            print("    omp:", r_omp["status"], r_omp["observations"])

            print("==> [3/5] Running live opencode full matrix...")
            r_oc = run_opencode_suite(tmp_root, daemon, tmux, versions["opencode"])
            r_oc["observations"].update(provenance)
            records.append(r_oc)
            print("    opencode:", r_oc["status"], r_oc["observations"])

            print("==> [4/5] Running live agy full matrix (shipped plugin + live agentapi + durable fallback)...")
            r_agy = run_agy_suite(tmp_root, daemon, tmux, versions["agy"])
            r_agy["observations"].update(provenance)
            records.append(r_agy)
            print("    agy:", r_agy["status"], r_agy["observations"])

            print("==> [5/5] Running 6-harness cross-delivery & upgraded claude/codex requalification...")
            r_all = run_six_harness_requalification_suite(
                tmp_root,
                daemon,
                tmux,
                versions,
                req_ws=req_ws,
                claude_cfg=claude_cfg,
                codex_home=codex_home,
            )
            r_all["observations"].update(provenance)
            records.append(r_all)
            print("    all-6:", r_all["status"], r_all["observations"])
        finally:
            tmux.close()
            daemon.stop()
            shutil.rmtree(rt_dir, ignore_errors=True)
            # Always verify operator profile watchdog inside `finally:` (`A-M10`)!
            wd_report = watchdog.verify_after()

        profiles_clean = bool(wd_report.get("operator_profiles_unchanged"))
        for rec in records:
            rec["observations"]["operator_profiles_unchanged"] = profiles_clean
            if not profiles_clean:
                rec["status"] = "fail"
                rec["observations"]["profile_drifts"] = wd_report.get("changed_files", [])

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    raw_md = render_m5_markdown_report(run_id, now_utc, profiles_clean, provenance, versions, records)

    redacted_md = M5C.redact(raw_md)
    redacted_json = M5C.redact(json.dumps(records, indent=2, sort_keys=True) + "\n")
    M5C.assert_redacted(redacted_md, "live-6-harness-matrix.md")
    M5C.assert_redacted(redacted_json, "live-results.json")

    REPORT_MD.write_text(redacted_md, encoding="utf-8")
    RESULTS_JSON.write_text(redacted_json, encoding="utf-8")

    all_passed = all(r["status"] == "pass" for r in records) and profiles_clean
    print(f"\n==> M5 6-Harness Live Matrix Overall: {'PASS' if all_passed else 'FAIL'}")
    print(f"    JSON: {RESULTS_JSON}")
    print(f"    Report: {REPORT_MD}")
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
