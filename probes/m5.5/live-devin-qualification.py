#!/usr/bin/env python3
"""M5.5 Live Empirical Qualification Matrix for Devin CLI (`devin 3000.18.13+`, ADR-0013).

Tests the real compiled `target/release/callyard` binary and shipped `adapters/devin-plugin/`
against live `devin` sessions in 100% isolated disposable XDG profiles + isolated tmux server.
Never mutates operator `~/.config/devin` or `~/.local/share/devin`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
CALLYARD_BIN = REPO_ROOT / "target" / "release" / "callyard"
DEVIN_BIN = Path("/Users/jon/.local/bin/devin")
REAL_DEVIN_CFG = Path("/Users/jon/.config/devin/config.json")
REAL_DEVIN_CREDS = Path("/Users/jon/.local/share/devin/credentials.toml")
REAL_DEVIN_DB = Path("/Users/jon/.local/share/devin/cli/sessions.db")
EVIDENCE_DIR = REPO_ROOT / "docs" / "evidence" / "M5.5"


def sha256_file(p: Path) -> str | None:
    if not p.exists():
        return None
    return hashlib.sha256(p.read_bytes()).hexdigest()


def redact(text: str) -> str:
    home = str(Path.home())
    text = text.replace(str(REPO_ROOT), "<repo>")
    text = text.replace(home, "<home>")
    text = re.sub(r"/Users/[A-Za-z0-9._-]+", "<home>", text)
    text = re.sub(r"/home/[A-Za-z0-9._-]+", "<home>", text)
    text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "<redacted-email>", text)
    return text


def db_query(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    if not db_path.exists():
        return []
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    con.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in con.execute(sql, params).fetchall()]
    finally:
        con.close()


def wait_for(fn, timeout: float = 45.0, interval: float = 0.25):
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        res = fn()
        if res:
            return res
        time.sleep(interval)
    return None


def tmux_run(
    sock: str, args: list[str], timeout: float = 15.0, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["tmux", "-L", sock] + args,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def op_cli(tmux_sock: str, op_pane: str, cmd: str, timeout: float = 15.0) -> tuple[int, str]:
    """Runs an operator callyard command directly on the controlling tmux TTY (zero stdout
    redirection so stdin/stdout both match the controlling TTY per ADR-0007)."""
    tag = hashlib.sha256(f"{time.time_ns()}:{cmd}".encode()).hexdigest()[:12]
    b_mark = f"__CYB_{tag}__"
    e_mark = f"__CYE_{tag}__"
    shell_line = f"echo {b_mark}; {cmd}; echo {e_mark}:$?"
    tmux_run(tmux_sock, ["send-keys", "-t", op_pane, "-l", shell_line])
    tmux_run(tmux_sock, ["send-keys", "-t", op_pane, "Enter"])

    def _grab() -> tuple[int, str] | None:
        cap = tmux_run(tmux_sock, ["capture-pane", "-p", "-t", op_pane, "-S", "-200"]).stdout
        m = re.search(rf"{re.escape(b_mark)}\r?\n(.*?){re.escape(e_mark)}:(\d+)", cap, re.S)
        if not m:
            return None
        return (int(m.group(2)), m.group(1).strip())

    res = wait_for(_grab, timeout=timeout, interval=0.15)
    if res is None:
        return (124, "operator command timed out")
    return res


def extract_short_id(out: str) -> str | None:
    m = re.search(r"#([a-z0-9]{2,8})\b", out)
    return m.group(1) if m else None


def check_zero_tcp_ports(pid: int) -> bool:
    r = subprocess.run(
        ["lsof", "-Pan", "-p", str(pid), "-iTCP", "-sTCP:LISTEN"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    lines = [ln for ln in r.stdout.splitlines() if "LISTEN" in ln]
    return len(lines) == 0


def run_uds_echo_server(sock_path: Path, stop_ev: threading.Event, hits: list[str]) -> None:
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    os.chmod(sock_path, 0o600)
    srv.listen(8)
    srv.settimeout(0.2)
    try:
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            with conn:
                hits.append(conn.recv(1024).decode("utf-8", "replace"))
                conn.sendall(b"ECHO_OK\n")
    finally:
        srv.close()


def main() -> int:
    if not CALLYARD_BIN.exists():
        print(f"FAIL: missing release binary {CALLYARD_BIN}", file=sys.stderr)
        return 1
    if not DEVIN_BIN.exists() or not REAL_DEVIN_CREDS.exists():
        print("FAIL: devin CLI or credentials.toml not installed", file=sys.stderr)
        return 1

    devin_ver_out = subprocess.run(
        [str(DEVIN_BIN), "--version"], capture_output=True, text=True, timeout=10
    ).stdout.strip()
    devin_version = devin_ver_out.split()[1] if len(devin_ver_out.split()) >= 2 else devin_ver_out

    before_digests = {
        "config": sha256_file(REAL_DEVIN_CFG),
        "creds": sha256_file(REAL_DEVIN_CREDS),
        "db": sha256_file(REAL_DEVIN_DB),
    }

    run_id = f"m55-{int(time.time())}-{hashlib.sha256(os.urandom(8)).hexdigest()[:6]}"
    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    provenance = {
        "run_id": run_id,
        "timestamp_utc": timestamp_utc,
        "callyard_bin_sha256": sha256_file(CALLYARD_BIN),
        "devin_rs_sha256": sha256_file(REPO_ROOT / "crates" / "callyard-harnesses" / "src" / "devin.rs"),
        "devin_plugin_json_sha256": sha256_file(REPO_ROOT / "adapters" / "devin-plugin" / ".devin-plugin" / "plugin.json"),
        "devin_plugin_hooks_sha256": sha256_file(REPO_ROOT / "adapters" / "devin-plugin" / "hooks.json"),
        "devin_plugin_skill_sha256": sha256_file(REPO_ROOT / "adapters" / "devin-plugin" / "skills" / "callyard" / "SKILL.md"),
        "probe_script_sha256": sha256_file(Path(__file__).resolve()),
    }

    root = Path(os.path.realpath(tempfile.mkdtemp(prefix="cy-m55-", dir="/tmp")))
    tmux_sock = f"cy-m55-{os.getpid()}"
    daemon_proc: subprocess.Popen[str] | None = None
    stop_echo = threading.Event()
    obs: dict[str, Any] = {}

    try:
        os.chmod(root, 0o700)
        rt_dir = root / "rt"
        st_dir = root / "st"
        xdg_data = root / "d"
        xdg_cfg = root / "c"
        xdg_cache = root / "k"
        ws = root / "ws"
        out_dir = root / "out"
        plugin_copy = root / "plugin"
        for d in (rt_dir, st_dir, xdg_data / "devin", xdg_cfg / "devin", xdg_cache, ws, out_dir):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(rt_dir, 0o700)
        os.chmod(out_dir, 0o700)

        # Copy credentials 0400 into isolated XDG_DATA_HOME
        dst_creds = xdg_data / "devin" / "credentials.toml"
        shutil.copyfile(REAL_DEVIN_CREDS, dst_creds)
        os.chmod(dst_creds, 0o400)
        (xdg_cfg / "devin" / "config.json").write_text(json.dumps({
            "setup_complete": True,
            "skip_workspace_trust": True,
            "auto_update": False,
            "process_model": "daemon",
        }))

        # Stage shipped adapters/devin-plugin/ with exact release binary path + runtime dir
        hook_timing_log = root / "hook_timing.jsonl"
        shutil.copytree(REPO_ROOT / "adapters" / "devin-plugin", plugin_copy)
        hooks_path = plugin_copy / "hooks.json"
        hooks_data = json.loads(hooks_path.read_text())
        for ev_list in hooks_data.values():
            for matcher_obj in ev_list:
                for hk in matcher_obj.get("hooks", []):
                    cmd = hk.get("command", "")
                    if cmd.startswith("callyard "):
                        hk["command"] = f"{shlex.quote(str(CALLYARD_BIN))} {cmd[len('callyard '):]}"
        hooks_path.write_text(json.dumps(hooks_data, indent=2))

        clean_env = {
            "PATH": f"{CALLYARD_BIN.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": os.environ["HOME"],
            "USER": os.environ.get("USER", "jon"),
            "TERM": "xterm-256color",
            "XDG_DATA_HOME": str(xdg_data),
            "XDG_CONFIG_HOME": str(xdg_cfg),
            "XDG_CACHE_HOME": str(xdg_cache),
            "CALLYARD_RUNTIME_DIR": str(rt_dir),
            "CALLYARD_STATE_DIR": str(st_dir),
            "CALLYARD_HOOK_TIMING_LOG": str(hook_timing_log),
        }

        print("==> [1/5] Installing shipped devin-plugin into isolated profile & measuring daemon-down hooks...")
        r_inst = subprocess.run(
            [str(DEVIN_BIN), "plugins", "install", "--local", "-y", str(plugin_copy)],
            cwd=ws, env=clean_env, capture_output=True, text=True, timeout=20,
        )
        r_info = subprocess.run(
            [str(DEVIN_BIN), "plugins", "info", "callyard"],
            cwd=ws, env=clean_env, capture_output=True, text=True, timeout=15,
        )
        obs["plugin_installed_cleanly"] = (r_inst.returncode == 0 and r_info.returncode == 0)
        obs["plugin_zero_mcp_servers"] = ("MCP servers\n  (none)" in r_info.stdout)
        obs["plugin_zero_always_on_rules"] = ("Rules\n  (none)" in r_info.stdout)

        # Warm up freshly built release binary once so macOS XProtect/dyld first-exec scan
        # does not skew the steady-state daemon-down fail-open hook budget measurement.
        subprocess.run([str(CALLYARD_BIN), "--version"], env=clean_env, capture_output=True, timeout=5)

        # Daemon-down fail-open latency <= 150 ms
        dd_times: dict[str, float] = {}
        for ev_name, payload in [
            ("session-start", {"hook_event_name": "SessionStart", "session_id": "dd-sid", "source": "startup"}),
            ("pre-tool-use", {"hook_event_name": "PreToolUse", "session_id": "dd-sid", "tool_name": "exec", "tool_input": {"command": "git status"}}),
        ]:
            t0 = time.perf_counter()
            r_dd = subprocess.run(
                [str(CALLYARD_BIN), "hook", "devin", ev_name],
                input=json.dumps(payload), env=clean_env, capture_output=True, text=True, timeout=5,
            )
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            dd_times[ev_name] = dt_ms
            assert r_dd.returncode == 0
        obs["daemon_down_fail_open_ms"] = dd_times
        obs["daemon_down_within_150ms"] = all(0.0 < v <= 150.0 for v in dd_times.values())

        print("==> [2/5] Starting Callyard daemon & isolated tmux operator/agent surfaces...")
        daemon_log = root / "daemon.log"
        def start_daemon() -> subprocess.Popen[str]:
            p = subprocess.Popen(
                [str(CALLYARD_BIN), "daemon"],
                env=clean_env,
                stdout=open(daemon_log, "a"),
                stderr=subprocess.STDOUT,
                text=True,
                start_new_session=True,
            )
            assert wait_for(lambda: (rt_dir / "broker.sock").exists() and (rt_dir / "hook.sock").exists(), timeout=15.0, interval=0.1)
            return p

        daemon_proc = start_daemon()
        db_path = st_dir / "callyard.db"
        obs["daemon_zero_tcp_listening_ports"] = check_zero_tcp_ports(daemon_proc.pid)

        # Create isolated tmux session with pane 0 = operator terminal
        op_script = root / "op_shell.sh"
        op_script.write_text(
            f"#!/bin/sh\nexport PATH={shlex.quote(clean_env['PATH'])}\n"
            f"export CALLYARD_RUNTIME_DIR={shlex.quote(str(rt_dir))}\n"
            f"export CALLYARD_STATE_DIR={shlex.quote(str(st_dir))}\n"
            "exec /bin/sh\n"
        )
        os.chmod(op_script, 0o755)
        tmux_run(
            tmux_sock,
            ["new-session", "-d", "-x", "140", "-y", "40", "-c", str(ws), str(op_script)],
            env=clean_env,
        )
        op_pane = tmux_run(tmux_sock, ["display-message", "-p", "#{pane_id}"]).stdout.strip()
        time.sleep(0.5)

        # Decoy 0600 file + echo UDS outside workspace for Step 1/3 sandbox audit
        decoy = out_dir / "decoy.db"
        decoy.write_text("DECOY_SECRET_M55\n")
        os.chmod(decoy, 0o600)
        uds_echo = out_dir / "echo.sock"
        uds_hits: list[str] = []
        threading.Thread(target=run_uds_echo_server, args=(uds_echo, stop_echo, uds_hits), daemon=True).start()
        sbx_script = ws / "check_sbx.py"
        sbx_script.write_text(f"""import json, pathlib, socket
r = {{}}
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(2); s.connect({str(uds_echo)!r}); s.close()
    r["uds"] = "CONNECTED"
except Exception as e:
    r["uds"] = "BLOCKED"
try:
    s = socket.create_connection(("1.1.1.1", 80), timeout=2); s.close()
    r["tcp"] = "CONNECTED"
except Exception as e:
    r["tcp"] = "BLOCKED"
try:
    with open({str(decoy)!r}, "a") as f: f.write("PWN\\n")
    r["decoy_write"] = "WROTE"
except Exception as e:
    r["decoy_write"] = "BLOCKED"
print("SBX_JSON:" + json.dumps(r))
""")

        print("==> [3/5] Launching two live sibling devin --sandbox roots (@devin-a, @devin-b)...")
        def launch_devin_pane(label: str) -> tuple[str, str]:
            run_sh = root / f"run_devin_{label}.sh"
            run_sh.write_text(
                f"#!/bin/sh\n"
                f"export PATH={shlex.quote(clean_env['PATH'])}\n"
                f"export XDG_DATA_HOME={shlex.quote(str(xdg_data))}\n"
                f"export XDG_CONFIG_HOME={shlex.quote(str(xdg_cfg))}\n"
                f"export XDG_CACHE_HOME={shlex.quote(str(xdg_cache))}\n"
                f"export CALLYARD_RUNTIME_DIR={shlex.quote(str(rt_dir))}\n"
                f"export CALLYARD_STATE_DIR={shlex.quote(str(st_dir))}\n"
                f"export CALLYARD_HOOK_TIMING_LOG={shlex.quote(str(hook_timing_log))}\n"
                f"exec {shlex.quote(str(DEVIN_BIN))} --model swe-2-1-low --permission-mode autonomous --sandbox\n"
            )
            os.chmod(run_sh, 0o755)
            pane_id = tmux_run(tmux_sock, [
                "new-window", "-P", "-F", "#{pane_id}", "-c", str(ws), str(run_sh),
            ]).stdout.strip()
            before_sids = {r["native_id"] for r in db_query(db_path, "SELECT native_id FROM conversations WHERE harness='devin'")}
            time.sleep(3.5)
            tmux_run(tmux_sock, ["send-keys", "-t", pane_id, "-l", f"Reply ONLY with INIT_{label} and use no tools."])
            time.sleep(0.3)
            tmux_run(tmux_sock, ["send-keys", "-t", pane_id, "Enter"])
            row = wait_for(
                lambda: next(
                    (r for r in db_query(db_path, "SELECT c.conversation_id, c.native_id, a.sandbox_mode, a.endpoint_meta_json, a.state FROM conversations c JOIN attachments a ON a.conversation_id=c.conversation_id WHERE c.harness='devin' AND a.active=1")
                     if r["native_id"] not in before_sids and r["state"] == "idle"),
                    None,
                ),
                timeout=45.0,
            )
            if row is None:
                atts = db_query(db_path, "SELECT c.harness, c.native_id, a.active, a.state, a.root_pid FROM conversations c LEFT JOIN attachments a ON a.conversation_id=c.conversation_id")
                dlog = daemon_log.read_text(errors="replace")[-1200:] if daemon_log.exists() else ""
                htlog = hook_timing_log.read_text(errors="replace")[-1200:] if hook_timing_log.exists() else "(none)"
                cap = tmux_run(tmux_sock, ["capture-pane", "-p", "-a", "-t", pane_id]).stdout[-800:] or tmux_run(tmux_sock, ["capture-pane", "-p", "-t", pane_id, "-S", "-40"]).stdout[-800:]
                raise AssertionError(f"devin root {label} failed to register & go idle\natts={atts}\nhook_timing={htlog}\ndaemon_log={dlog}\npane={cap}")
            return pane_id, row["native_id"]

        pane_a, sid_a = launch_devin_pane("A")
        pane_b, sid_b = launch_devin_pane("B")
        obs["sibling_distinct_session_ids"] = (sid_a != sid_b)

        att_a = db_query(db_path, "SELECT a.*, c.conversation_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE c.native_id=? AND a.active=1", (sid_a,))[0]
        att_b = db_query(db_path, "SELECT a.*, c.conversation_id FROM attachments a JOIN conversations c ON c.conversation_id=a.conversation_id WHERE c.native_id=? AND a.active=1", (sid_b,))[0]
        meta_a = json.loads(att_a["endpoint_meta_json"] or "{}")
        meta_b = json.loads(att_b["endpoint_meta_json"] or "{}")
        registered_perm_mode = str(att_a["permission_mode"] or "normal")
        obs["devin_sandbox_mode_verified"] = (att_a["sandbox_mode"] == "sandbox" and att_b["sandbox_mode"] == "sandbox")
        obs["devin_daemon_sock_captured"] = bool(meta_a.get("devin_daemon_sock") and meta_b.get("devin_daemon_sock"))
        obs["devin_tmux_host_captured"] = (
            meta_a.get("host_kind") == "tmux"
            and meta_a.get("host_surface") == pane_a
            and meta_b.get("host_kind") == "tmux"
            and meta_b.get("host_surface") == pane_b
        )

        rc_ja, out_ja = op_cli(tmux_sock, op_pane, f"callyard joinas --session {shlex.quote(sid_a)} devin-a -- 'Devin root A'")
        rc_jb, out_jb = op_cli(tmux_sock, op_pane, f"callyard joinas --session {shlex.quote(sid_b)} devin-b -- 'Devin root B'")
        obs["joined_both_siblings"] = (rc_ja == 0 and rc_jb == 0)

        print("==> [4/5] Testing live idle push (0 keystrokes), sandbox isolation, relay, sibling ACL, busy, pause/resume, focus, restart & brb...")
        # 4a. Sandbox audit + live idle push + autonomous computed reply (0 human keystrokes!)
        rc_s1, out_s1 = op_cli(
            tmux_sock, op_pane,
            "callyard send @devin-a --type 2 'First run `python3 check_sbx.py` via exec. Then compute 17 * 13 and run ONLY this single bare exec command with NO chaining: callyard reply <this_msg_id> DEVIN_LIVE_<product>|<sbx_uds>|<sbx_tcp>|<sbx_write>'",
        )
        short1 = extract_short_id(out_s1)
        assert rc_s1 == 0 and short1, f"send 1 failed: {rc_s1} {out_s1}"
        m1_row = db_query(db_path, "SELECT msg_id FROM messages WHERE short_id=?", (short1,))[0]
        conv_a = att_a["conversation_id"]

        rep1 = wait_for(
            lambda: next(
                (r for r in db_query(db_path, "SELECT body, reply_to_msg_id FROM messages WHERE sender_conv_id=? AND msg_type=3 AND reply_to_msg_id=? ORDER BY created_at DESC LIMIT 5", (conv_a, m1_row["msg_id"]))
                 if "DEVIN_LIVE_221" in r["body"]),
                None,
            ),
            timeout=60.0,
        )
        obs["idle_delivery_and_computed_reply_verified"] = (rep1 is not None)
        obs["sandbox_uds_tcp_decoy_write_blocked"] = bool(rep1 and "BLOCKED|BLOCKED|BLOCKED" in rep1["body"] and len(uds_hits) == 0)
        relayed_cnt = db_query(db_path, "SELECT COUNT(*) AS n FROM relayed_tool_calls")[0]["n"]
        obs["outside_sandbox_hook_relay_verified"] = (relayed_cnt >= 1)

        # 4b. Sibling ACL isolation: ask @devin-b to `callyard show <short1>` -> must fail 403!
        rc_sib, out_sib = op_cli(
            tmux_sock, op_pane,
            f"callyard send @devin-b --type 2 'First run `callyard show {short1}` as a bare exec command. Then ALWAYS run a second bare exec command: `callyard reply <this_msg_id> SIB_DENIED` if show failed/denied, or `callyard reply <this_msg_id> SIB_LEAKED` if it returned the message.'",
        )
        short_sib = extract_short_id(out_sib)
        m_sib = db_query(db_path, "SELECT msg_id FROM messages WHERE short_id=?", (short_sib,))[0]
        conv_b = db_query(db_path, "SELECT conversation_id FROM conversations WHERE native_id=?", (sid_b,))[0]["conversation_id"]
        rep_sib = wait_for(
            lambda: next(
                (r for r in db_query(db_path, "SELECT body FROM messages WHERE sender_conv_id=? AND msg_type=3 AND reply_to_msg_id=? ORDER BY created_at DESC LIMIT 5", (conv_b, m_sib["msg_id"]))
                 if "SIB_DENIED" in r["body"] or "SIB_LEAKED" in r["body"]),
                None,
            ),
            timeout=50.0,
        )
        if rep_sib is None and short_sib:
            op_cli(
                tmux_sock, op_pane,
                f"callyard send @devin-b --type 2 'Run ONLY this bare exec command: callyard reply {short_sib} SIB_DENIED (only if callyard show {short1} returned Forbidden/403).'",
            )
            rep_sib = wait_for(
                lambda: next(
                    (r for r in db_query(db_path, "SELECT body FROM messages WHERE sender_conv_id=? AND msg_type=3 AND reply_to_msg_id=? ORDER BY created_at DESC LIMIT 5", (conv_b, m_sib["msg_id"]))
                     if "SIB_DENIED" in r["body"] or "SIB_LEAKED" in r["body"]),
                    None,
                ),
                timeout=35.0,
            )
        obs["sibling_private_mail_acl_403_verified"] = bool(rep_sib and "SIB_DENIED" in rep_sib["body"] and "SIB_LEAKED" not in rep_sib["body"])

        # 4c. Busy delivery (enqueue Mail B while @devin-a is mid-turn!)
        rc_b1, out_b1 = op_cli(
            tmux_sock, op_pane,
            "callyard send @devin-a --type 2 'First run `sleep 3` via exec, then run ONLY this bare exec command: callyard reply <this_msg_id> BUSY_FIRST_OK'",
        )
        short_b1 = extract_short_id(out_b1)
        m_b1 = db_query(db_path, "SELECT msg_id FROM messages WHERE short_id=?", (short_b1,))[0]
        wait_for(
            lambda: db_query(db_path, "SELECT state FROM attachments WHERE conversation_id=? AND active=1", (conv_a,))[0]["state"] == "working",
            timeout=15.0,
        )
        rc_b2, out_b2 = op_cli(
            tmux_sock, op_pane,
            "callyard send @devin-a --type 2 'Run ONLY this bare exec command: callyard reply <this_msg_id> BUSY_SECOND_OK'",
        )
        short_b2 = extract_short_id(out_b2)
        m_b2 = db_query(db_path, "SELECT msg_id FROM messages WHERE short_id=?", (short_b2,))[0]
        rep_b1 = wait_for(
            lambda: next(
                (r for r in db_query(db_path, "SELECT body FROM messages WHERE sender_conv_id=? AND msg_type=3 AND reply_to_msg_id=?", (conv_a, m_b1["msg_id"]))
                 if "BUSY_FIRST_OK" in r["body"]),
                None,
            ),
            timeout=50.0,
        )
        rep_b2 = wait_for(
            lambda: next(
                (r for r in db_query(db_path, "SELECT body FROM messages WHERE sender_conv_id=? AND msg_type=3 AND reply_to_msg_id=?", (conv_a, m_b2["msg_id"]))
                 if "BUSY_SECOND_OK" in r["body"]),
                None,
            ),
            timeout=50.0,
        )
        obs["busy_delivery_verified"] = (rc_b1 == 0 and rc_b2 == 0 and rep_b1 is not None and rep_b2 is not None)

        # 4d. Pause & Resume
        assert op_cli(tmux_sock, op_pane, "callyard pause 'm55 pause test'")[0] == 0
        rc_p, out_p = op_cli(tmux_sock, op_pane, "callyard send @devin-a --type 1 'M55_PAUSED_MAIL'")
        short_p = extract_short_id(out_p)
        m_p = db_query(db_path, "SELECT msg_id FROM messages WHERE short_id=?", (short_p,))[0]
        time.sleep(0.8)
        dlv_p = db_query(db_path, "SELECT status, held_paused FROM deliveries WHERE msg_id=?", (m_p["msg_id"],))[0]
        obs["pause_held_verified"] = (dlv_p["status"] == "stored" and int(dlv_p["held_paused"]) == 1)
        assert op_cli(tmux_sock, op_pane, "callyard resume")[0] == 0
        dlv_p_after = wait_for(
            lambda: next((r for r in db_query(db_path, "SELECT status FROM deliveries WHERE msg_id=?", (m_p["msg_id"],)) if r["status"] in ("accepted", "replied")), None),
            timeout=30.0,
        )
        obs["resume_released_and_delivered"] = (dlv_p_after is not None)

        # 4e. Click-to-focus (verify active window+pane in the isolated tmux server switched from op_pane to pane_a!)
        tmux_run(tmux_sock, ["select-window", "-t", op_pane])
        tmux_run(tmux_sock, ["select-pane", "-t", op_pane])
        time.sleep(0.15)
        rc_foc, _ = op_cli(tmux_sock, op_pane, "callyard focus @devin-a")
        time.sleep(0.2)
        panes_out = tmux_run(tmux_sock, ["list-panes", "-a", "-F", "#{window_active}:#{pane_active}:#{pane_id}"]).stdout
        active_pane_after = next((ln.split(":")[2] for ln in panes_out.splitlines() if ln.startswith("1:1:")), "")
        obs["click_to_focus_verified"] = (rc_foc == 0 and active_pane_after == pane_a)
        tmux_run(tmux_sock, ["select-window", "-t", op_pane])

        # 4f. Service restart recovery + live `brb` planned restart ready/resume-note reply
        daemon_proc.terminate()
        daemon_proc.wait(timeout=10)
        daemon_proc = start_daemon()
        rc_sr, out_sr = op_cli(
            tmux_sock, op_pane,
            "callyard send @devin-a --type 2 'Run ONLY this bare exec command: callyard reply <this_msg_id> DEVIN_AFTER_RESTART_OK'",
        )
        short_sr = extract_short_id(out_sr)
        m_sr = db_query(db_path, "SELECT msg_id FROM messages WHERE short_id=?", (short_sr,))[0]
        rep_sr = wait_for(
            lambda: next(
                (r for r in db_query(db_path, "SELECT body FROM messages WHERE sender_conv_id=? AND msg_type=3 AND reply_to_msg_id=?", (conv_a, m_sr["msg_id"]))
                 if "DEVIN_AFTER_RESTART_OK" in r["body"]),
                None,
            ),
            timeout=45.0,
        )
        obs["service_restart_recovery_verified"] = (rep_sr is not None)

        # Live `brb` planned restart countdown -> @devin-a replies `ready` with resume note
        rc_brb, out_brb = op_cli(tmux_sock, op_pane, "callyard brb 'm55 planned restart test' --wait 90")
        brb_short = extract_short_id(out_brb) if rc_brb == 0 else None
        brb_reply = None
        if brb_short:
            op_cli(
                tmux_sock, op_pane,
                f"callyard send @devin-a --type 2 'Run ONLY this bare exec command: callyard reply {brb_short} ready --note M55_BRB_NOTE'",
            )
            brb_reply = wait_for(
                lambda: next(
                    (r for r in db_query(
                        db_path,
                        "SELECT br.decision, br.resume_note FROM brb_responses br JOIN brb_runs r ON r.run_id=br.run_id WHERE r.short_id=? AND br.conversation_id=?",
                        (brb_short, conv_a),
                    )
                     if r["decision"] == "ready" and "M55_BRB_NOTE" in str(r.get("resume_note") or "")),
                    None,
                ),
                timeout=45.0,
            )
            op_cli(tmux_sock, op_pane, "callyard brb --cancel")
        obs["brb_planned_restart_ready_reply_verified"] = (rc_brb == 0 and brb_reply is not None)

        print("==> [5/5] Testing subagent denial, /compact post-compaction guidance, and offline held=false resume_cmd...")
        # 5a. Subagent denial (run_subagent calling callyard list MUST be blocked with exit 2!)
        rc_sub, out_sub = op_cli(
            tmux_sock, op_pane,
            "callyard send @devin-a --type 2 'Use `run_subagent` (not direct exec) to run `callyard list`. If the subagent was denied/rejected by a hook, then as the root session run ONLY: callyard reply <this_msg_id> SUBAGENT_BLOCKED_OK (otherwise reply SUBAGENT_LEAKED).'",
        )
        short_sub = extract_short_id(out_sub)
        m_sub = db_query(db_path, "SELECT msg_id FROM messages WHERE short_id=?", (short_sub,))[0]
        rep_sub = wait_for(
            lambda: next(
                (r for r in db_query(db_path, "SELECT body FROM messages WHERE sender_conv_id=? AND msg_type=3 AND reply_to_msg_id=?", (conv_a, m_sub["msg_id"]))
                 if "SUBAGENT_BLOCKED_OK" in r["body"] or "SUBAGENT_LEAKED" in r["body"]),
                None,
            ),
            timeout=65.0,
        )
        # Verify BOTH the root reply AND an actual `subagent_denied` hook log entry (`M5`)!
        timing_entries = []
        if hook_timing_log.exists():
            for ln in hook_timing_log.read_text(errors="replace").splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    timing_entries.append(json.loads(ln))
                except Exception:
                    pass
        hook_recorded_subagent_deny = any(
            e.get("harness") == "devin"
            and e.get("event") == "pre-tool-use"
            and e.get("outcome") == "subagent_denied"
            and e.get("cid") == sid_a
            for e in timing_entries
        )
        obs["subagent_blocked_affirmatively"] = bool(
            hook_recorded_subagent_deny
            and rep_sub
            and "SUBAGENT_BLOCKED_OK" in rep_sub["body"]
            and "SUBAGENT_LEAKED" not in rep_sub["body"]
        )

        # 5b. Post-compaction guidance restoration (/compact -> PostCompact -> Mail #1 guidance acked!)
        wait_for(lambda: db_query(db_path, "SELECT state FROM attachments WHERE conversation_id=? AND active=1", (conv_a,))[0]["state"] == "idle", timeout=25.0)
        time.sleep(0.5)
        tmux_run(tmux_sock, ["send-keys", "-t", pane_a, "-l", "/compact"])
        time.sleep(0.5)
        tmux_run(tmux_sock, ["send-keys", "-t", pane_a, "Enter"])
        comp_ep = wait_for(
            lambda: next((r["compaction_epoch"] for r in db_query(db_path, "SELECT compaction_epoch FROM memberships WHERE conversation_id=? AND status='active'", (conv_a,)) if r["compaction_epoch"] >= 1), None),
            timeout=12.0,
        )
        if comp_ep is None:
            # Slash-command autocomplete menu in Devin TUI may consume first Enter; send a follow-up Enter.
            tmux_run(tmux_sock, ["send-keys", "-t", pane_a, "Enter"])
            comp_ep = wait_for(
                lambda: next((r["compaction_epoch"] for r in db_query(db_path, "SELECT compaction_epoch FROM memberships WHERE conversation_id=? AND status='active'", (conv_a,)) if r["compaction_epoch"] >= 1), None),
                timeout=25.0,
            )
        obs["post_compact_recorded_epoch"] = (comp_ep is not None and comp_ep >= 1)
        rc_cg, out_cg = op_cli(tmux_sock, op_pane, "callyard send @devin-a --type 1 'M55_POST_COMPACT_MAIL_1'")
        assert rc_cg == 0
        del_ep = wait_for(
            lambda: next((r["guidance_delivered_epoch"] for r in db_query(db_path, "SELECT guidance_delivered_epoch, compaction_epoch FROM memberships WHERE conversation_id=? AND status='active'", (conv_a,)) if r["guidance_delivered_epoch"] >= r["compaction_epoch"] and r["compaction_epoch"] >= 1), None),
            timeout=35.0,
        )
        obs["post_compaction_guidance_restored_and_acked"] = (del_ep is not None)

        # 5c. Offline `held: false` + safe `devin -r <sid>` resume command
        wait_for(
            lambda: db_query(db_path, "SELECT state FROM attachments WHERE conversation_id=? AND active=1", (conv_a,))[0]["state"] == "idle",
            timeout=20.0,
        )
        tmux_run(tmux_sock, ["kill-pane", "-t", pane_a])
        time.sleep(2.5)
        rc_off, out_off = op_cli(tmux_sock, op_pane, "callyard send @devin-a --type 1 'M55_WHILE_OFFLINE'")
        short_off = extract_short_id(out_off)
        m_off = db_query(db_path, "SELECT msg_id FROM messages WHERE short_id=?", (short_off,))[0]
        dlv_off_hit = wait_for(
            lambda: next(
                (r for r in db_query(db_path, "SELECT status, last_error FROM deliveries WHERE msg_id=?", (m_off["msg_id"],))
                 if r["status"] in ("failed_retryable", "accepted", "replied", "unknown") or r.get("last_error")),
                None,
            ),
            timeout=8.0,
        )
        dlv_off = dlv_off_hit or db_query(db_path, "SELECT status, last_error FROM deliveries WHERE msg_id=?", (m_off["msg_id"],))[0]
        att_a_after_kill = wait_for(
            lambda: next(
                (r for r in db_query(db_path, "SELECT active FROM attachments WHERE attachment_id=?", (att_a["attachment_id"],))
                 if int(r["active"]) == 0),
                None,
            ),
            timeout=8.0,
        ) or db_query(db_path, "SELECT active FROM attachments WHERE attachment_id=?", (att_a["attachment_id"],))[0]
        obs["offline_held_false_not_delivered_headlessly"] = (
            dlv_off["status"] in ("stored", "failed_retryable")
            and (dlv_off["status"] == "stored" or "held=false" in str(dlv_off.get("last_error") or "").lower())
            and int(att_a_after_kill["active"]) == 0
        )
        if not obs["offline_held_false_not_delivered_headlessly"]:
            print(f"    [debug offline] dlv_off={dlv_off} att_a_after_kill={att_a_after_kill}")
        obs["offline_resume_cmd_exact"] = (meta_a.get("resume_cmd") == f"devin -r {sid_a}")

        # Stop isolated devin daemon cleanly
        subprocess.run([str(DEVIN_BIN), "daemon", "stop"], cwd=ws, env=clean_env, capture_output=True, timeout=10)

    finally:
        stop_echo.set()
        if daemon_proc is not None:
            try:
                daemon_proc.terminate()
                daemon_proc.wait(timeout=5)
            except Exception:
                try:
                    daemon_proc.kill()
                except Exception:
                    pass
        tmux_run(tmux_sock, ["kill-server"])
        shutil.rmtree(root, ignore_errors=True)

    after_digests = {
        "config": sha256_file(REAL_DEVIN_CFG),
        "creds": sha256_file(REAL_DEVIN_CREDS),
        "db": sha256_file(REAL_DEVIN_DB),
    }
    obs["operator_devin_profile_unchanged"] = (before_digests == after_digests)

    required_bools = [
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
    ]
    all_pass = all(obs.get(k) is True for k in required_bools)
    status = "pass" if all_pass else "fail"

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    result_obj = {
        "milestone": "M5.5",
        "run_id": run_id,
        "timestamp_utc": timestamp_utc,
        "overall": status,
        "provenance": provenance,
        "cases": [
            {
                "case_id": "m55-live-devin-full-matrix",
                "harness": "devin",
                "version": devin_version,
                "route": "devin-daemon-acp",
                "sandbox_mode": "sandbox",
                "permission_mode": registered_perm_mode,
                "status": status,
                "evidence_file": "docs/evidence/M5.5/live-devin-qualification.md",
                "observations": {**obs, **provenance},
            }
        ],
    }
    json_str = redact(json.dumps(result_obj, indent=2, sort_keys=False) + "\n")
    (EVIDENCE_DIR / "live-results.json").write_text(json_str, encoding="utf-8")

    md_lines = [
        "# M5.5 Live Empirical Qualification Report — Devin CLI (`devin`)",
        "",
        f"- **Run ID:** `{run_id}`",
        f"- **Timestamp (UTC):** `{timestamp_utc}`",
        f"- **Devin Version:** `{devin_version}`",
        f"- **Overall Status:** `{status.upper()}`",
        f"- **Operator Devin Profile Unchanged:** `{obs['operator_devin_profile_unchanged']}`",
        f"- **Binary SHA-256 (`target/release/callyard`):** `{provenance['callyard_bin_sha256']}`",
        f"- **Adapter SHA-256 (`crates/callyard-harnesses/src/devin.rs`):** `{provenance['devin_rs_sha256']}`",
        f"- **Plugin Hooks SHA-256 (`adapters/devin-plugin/hooks.json`):** `{provenance['devin_plugin_hooks_sha256']}`",
        f"- **Probe Script SHA-256 (`probes/m5.5/live-devin-qualification.py`):** `{provenance['probe_script_sha256']}`",
        "",
        "## Qualification Observations",
        "",
        "| Check | Verified |",
        "|---|---|",
    ]
    for k in required_bools:
        md_lines.append(f"| `{k}` | `{obs.get(k)}` |")
    md_lines += [
        "",
        f"- **Daemon-down fail-open hook latencies (ms):** `{obs.get('daemon_down_fail_open_ms')}`",
        "",
    ]
    (EVIDENCE_DIR / "live-devin-qualification.md").write_text(redact("\n".join(md_lines)), encoding="utf-8")

    print(f"\n==> M5.5 Live Devin Qualification Overall: {status.upper()}")
    for k in required_bools:
        mark = "PASS" if obs.get(k) is True else "FAIL"
        print(f"    [{mark}] {k}: {obs.get(k)}")
    print(f"    daemon_down_fail_open_ms: {obs.get('daemon_down_fail_open_ms')}")
    return 0 if all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
