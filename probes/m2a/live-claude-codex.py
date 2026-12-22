#!/usr/bin/env python3
"""Milestone M2a-07 Live Interactive Claude Code <-> Codex Verification Suite.

Exercises the compiled Rust `callyard` binary end-to-end outside `cmux 2` using:
  - 100% disposable harness configs & workspaces + `ClaudeConfigGuard` + real SHA-256
    pre/post verification of `~/.codex/*` and `~/.claude/settings.json` (H13).
  - Sandboxed Claude Code (`sandbox.enabled = true`, ONLY `broker.sock` in `allowUnixSockets`,
    NO `--allowedTools Bash` so real `PreToolUse` ticket injection & auto-approval runs, H13).
  - Sandboxed Codex (`workspace-write`, `NET_BLOCKED` Bash using outside-sandbox `hook.sock` relay).
  - Real transparent UDS proxy in front of `codex app-server` to prove BOTH:
      (a) Real pre-submission `kill -9` recovery (`failed_retryable` -> daemon #2 delivers cleanly), AND
      (b) Real mid-delivery `kill -9` while SQLite is `attempting` after `thread/queue/add` hit the wire
          (`attempting` -> `unknown` with ZERO duplicate resend and follow-up advancing past gap, H13!).
  - Unjoined AND live joined `PreToolUse` hook latency measurements (`<= 150 ms`, M10).

Emits:
  - docs/evidence/M2a/live-results.json
  - docs/evidence/M2a/live-claude-codex.md (redacted, zero raw home paths or secrets)
"""

from __future__ import annotations

import json
import os
import re
import select
import shlex
import shutil
import signal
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
sys.path.insert(0, str(REPO_ROOT / "probes" / "m1b"))
import _common as C  # noqa: E402

CALLYARD_BIN = REPO_ROOT / "target" / "debug" / "callyard"
CLAUDE_BIN = "/Users/jon/.local/bin/claude"
CODEX_BIN = shutil.which("codex") or "codex"
TMUX_BIN = shutil.which("tmux") or "/opt/homebrew/bin/tmux"

EVIDENCE_DIR = REPO_ROOT / "docs" / "evidence" / "M2a"
LIVE_JSON = EVIDENCE_DIR / "live-results.json"
LIVE_MD = EVIDENCE_DIR / "live-claude-codex.md"


def summarize_dev_install_output(raw: str) -> str:
    """Keep all diff headers and non-JS config diffs while collapsing verbose register.js lines."""
    out: list[str] = []
    in_js = False
    js_lines = 0
    for line in raw.splitlines():
        if line.startswith("--- "):
            if in_js:
                out.append(f"+ <register.js template: {js_lines} lines installed>")
                in_js = False
                js_lines = 0
            if line.endswith("register.js"):
                out.append(line)
                in_js = True
                continue
        if in_js:
            if line.startswith(("+", "-")):
                js_lines += 1
                continue
            out.append(f"+ <register.js template: {js_lines} lines installed>")
            in_js = False
            js_lines = 0
        out.append(line)
    if in_js:
        out.append(f"+ <register.js template: {js_lines} lines installed>")
    return "\n".join(out)


def redact(text: str) -> str:
    return C.redact(text)


def get_version(binary: str) -> str:
    r = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=10)
    return (r.stdout or r.stderr).strip().splitlines()[0] if (r.stdout or r.stderr).strip() else "unknown"


class CodexUdsProxy:
    """Transparent UDS proxy in front of `codex app-server` for real mid-delivery `kill -9` proofs.

    Inspects WebSocket frames from client -> server (unmasking client-masked RFC 6455 frames)
    to count exact `thread/queue/add` deliveries and optionally:
      - `refuse_connections`: closes accepted sockets immediately BEFORE forwarding anything
        (triggers genuine pre-submission `failed_retryable` with 0 upstream writes).
      - `hold_response_for_token`: when a client WS frame contains `token`, forwards it to
        `codex app-server`, fires `forwarded_event`, and holds server->client response bytes
        until `release_event` is set (keeping real `callyard daemon` in `attempting` while we
        send real `kill -9`!).
    """

    def __init__(self, listen_path: Path, upstream_path: Path) -> None:
        self.listen_path = listen_path
        self.upstream_path = upstream_path
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.refuse_connections = False
        self.hold_response_for_token: str | None = None
        self.forwarded_event = threading.Event()
        self.release_event = threading.Event()
        self.queue_add_frames: list[str] = []
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self.listen_path.exists():
            self.listen_path.unlink()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(self.listen_path))
        os.chmod(self.listen_path, 0o600)
        s.listen(16)
        s.settimeout(0.2)
        self._sock = s
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        self.release_event.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=3.0)
        try:
            if self.listen_path.exists():
                self.listen_path.unlink()
        except OSError:
            pass

    def count_queue_adds_containing(self, needle: str) -> int:
        with self.lock:
            return sum(1 for frame in self.queue_add_frames if needle in frame)

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self.stop_event.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                refuse = self.refuse_connections
            if refuse:
                client.close()
                continue
            threading.Thread(target=self._handle_conn, args=(client,), daemon=True).start()

    @staticmethod
    def _extract_ws_text_frames(buf: bytearray) -> list[str]:
        texts: list[str] = []
        # Skip leading HTTP upgrade request if present
        if buf.startswith(b"GET "):
            idx = buf.find(b"\r\n\r\n")
            if idx < 0:
                return texts
            del buf[: idx + 4]
        while len(buf) >= 2:
            b0, b1 = buf[0], buf[1]
            masked = (b1 & 0x80) != 0
            plen = b1 & 0x7F
            off = 2
            if plen == 126:
                if len(buf) < 4:
                    break
                plen = int.from_bytes(buf[2:4], "big")
                off = 4
            elif plen == 127:
                if len(buf) < 10:
                    break
                plen = int.from_bytes(buf[2:10], "big")
                off = 10
            mask_len = 4 if masked else 0
            if len(buf) < off + mask_len + plen:
                break
            mask = bytes(buf[off : off + 4]) if masked else b""
            payload = bytearray(buf[off + mask_len : off + mask_len + plen])
            del buf[: off + mask_len + plen]
            if masked:
                for i in range(len(payload)):
                    payload[i] ^= mask[i % 4]
            if (b0 & 0x0F) in (0x1, 0x0):
                texts.append(payload.decode("utf-8", errors="replace"))
        return texts

    def _handle_conn(self, client: socket.socket) -> None:
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            upstream.connect(str(self.upstream_path))
        except OSError:
            client.close()
            return

        client.setblocking(False)
        upstream.setblocking(False)
        c2u_buf = bytearray()
        hold_this_conn = False

        try:
            while not self.stop_event.is_set():
                rlist = [client]
                if not hold_this_conn or self.release_event.is_set():
                    rlist.append(upstream)
                ready, _, _ = select.select(rlist, [], [], 0.1)
                if client in ready:
                    try:
                        data = client.recv(65536)
                    except OSError:
                        break
                    if not data:
                        break
                    # Forward immediately so real `codex app-server` receives the frame!
                    upstream.setblocking(True)
                    upstream.sendall(data)
                    upstream.setblocking(False)

                    c2u_buf.extend(data)
                    for txt in self._extract_ws_text_frames(c2u_buf):
                        if "thread/queue/add" in txt:
                            with self.lock:
                                self.queue_add_frames.append(txt)
                                tok = self.hold_response_for_token
                            if tok and tok in txt:
                                hold_this_conn = True
                                self.forwarded_event.set()
                if upstream in ready:
                    try:
                        data = upstream.recv(65536)
                    except OSError:
                        break
                    if not data:
                        break
                    if hold_this_conn and not self.release_event.is_set():
                        # Block response until test finishes `kill -9`!
                        self.release_event.wait(timeout=15.0)
                    client.setblocking(True)
                    client.sendall(data)
                    client.setblocking(False)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            try:
                upstream.close()
            except OSError:
                pass


class CleanOperatorTmux:
    """Isolated `tmux -L` server running a clean outside operator terminal pane."""

    def __init__(self, label: str, work_dir: Path, extra_env: dict[str, str]) -> None:
        self.label = label
        self.work_dir = work_dir
        self.extra_env = extra_env
        self.pane_target = "op:0.0"

    def start(self) -> None:
        env = os.environ.copy()
        for k in list(env):
            if k == "AI_AGENT" or any(
                k.startswith(p)
                for p in ("CLAUDE", "CODEX", "ANTIGRAVITY", "PI_", "OMP_", "OPENCODE", "CMUX_", "TMUX")
            ):
                env.pop(k, None)
        env.update(self.extra_env)
        r = subprocess.run(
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
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if r.returncode != 0:
            raise RuntimeError(f"failed to start tmux -L {self.label}: {r.stderr}")
        time.sleep(0.4)
        exports = " ".join(f"{k}={shlex.quote(v)}" for k, v in self.extra_env.items())
        self.run(f"export {exports}", timeout=5.0)

    def run(self, cmd: str, timeout: float = 20.0) -> tuple[int, str]:
        tag = f"OP_{int(time.time() * 1000)}_{os.getpid()}"
        start_marker = f"__START_{tag}__"
        end_marker = f"__END_{tag}__"
        pane_cmd = (
            f"printf '{start_marker}\\n'; {cmd}; "
            f"printf '\\n{end_marker}:%s\\n' $?"
        )
        subprocess.run(
            [TMUX_BIN, "-L", self.label, "send-keys", "-t", self.pane_target, pane_cmd, "Enter"],
            check=True,
            timeout=5,
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            cap = subprocess.run(
                [TMUX_BIN, "-L", self.label, "capture-pane", "-t", self.pane_target, "-p", "-J", "-S", "-400"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            txt = cap.stdout
            m_end = re.search(rf"{re.escape(end_marker)}:(\d+)", txt)
            if m_end:
                rc = int(m_end.group(1))
                s_idx = txt.rfind(start_marker + "\n")
                e_idx = m_end.start()
                body = txt[s_idx + len(start_marker) + 1 : e_idx].strip() if s_idx >= 0 else txt
                return rc, body
            time.sleep(0.15)
        cap = subprocess.run(
            [TMUX_BIN, "-L", self.label, "capture-pane", "-t", self.pane_target, "-p", "-S", "-200"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return 124, f"TIMEOUT waiting for `{cmd}`; pane tail:\n{cap.stdout[-800:]}"

    def stop(self) -> None:
        subprocess.run(
            [TMUX_BIN, "-L", self.label, "kill-server"],
            capture_output=True,
            timeout=5,
        )


def stop_proc(proc: subprocess.Popen[Any] | None, sig: int = signal.SIGTERM) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, sig)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=4.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass


def query_db(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(sql, params)
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def measure_hook_latencies(
    bin_path: Path, env: dict[str, str], harness: str, command: str = "git status", sid: str | None = None, samples: int = 5
) -> list[float]:
    times_ms: list[float] = []
    for i in range(samples):
        payload = json.dumps(
            {
                "session_id": sid or f"unjoined-{harness}-lat",
                "hook_event_name": "PreToolUse",
                "cwd": "/tmp",
                "tool_name": "Bash",
                "tool_use_id": f"toolu_lat_{harness}_{i}_{int(time.time()*1000)}",
                "tool_input": {"command": command},
            }
        )
        t0 = time.perf_counter()
        r = subprocess.run(
            [str(bin_path), "hook", harness, "pre-tool-use"],
            input=payload,
            text=True,
            capture_output=True,
            env=env,
            timeout=5,
        )
        dt = (time.perf_counter() - t0) * 1000.0
        if r.returncode != 0:
            raise RuntimeError(f"unexpected hook rc ({harness}): rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
        if command == "git status" and r.stdout.strip() != "{}":
            raise RuntimeError(f"unexpected unrelated hook output ({harness}): {r.stdout!r}")
        times_ms.append(round(dt, 2))
    return times_ms


def daemon_tcp_listen_count(pid: int) -> int:
    r = subprocess.run(
        ["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), "-iTCP", "-sTCP:LISTEN"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    lines = [ln for ln in r.stdout.splitlines() if ln.strip() and not ln.startswith("COMMAND")]
    return len(lines)


def wait_for_attachment(db_path: Path, harness: str, timeout: float = 35.0) -> dict[str, Any] | None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if db_path.is_file():
            rows = query_db(
                db_path,
                """
                SELECT a.attachment_id, a.conversation_id, c.native_id, a.attachment_gen,
                       a.root_pid, a.plugin_cap_hash, a.sandbox_mode, a.endpoint_meta_json
                FROM attachments a
                JOIN conversations c ON c.conversation_id = a.conversation_id
                WHERE c.harness = ? AND a.active = 1
                ORDER BY a.updated_at DESC LIMIT 1
                """,
                (harness,),
            )
            if rows:
                return rows[0]
        time.sleep(0.3)
    return None


def snapshot_operator_codex_files() -> dict[str, str | None]:
    codex_dir = Path.home() / ".codex"
    return {
        name: C.sha256_file(codex_dir / name)
        for name in ("config.toml", "hooks.json", "auth.json")
    }


def main() -> int:
    if not CALLYARD_BIN.is_file():
        raise RuntimeError(f"missing compiled binary: {CALLYARD_BIN}; run `cargo build -p callyard-cli` first")

    claude_ver = get_version(CLAUDE_BIN)
    codex_ver = get_version(CODEX_BIN)
    callyard_ver = get_version(str(CALLYARD_BIN))
    run_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    codex_before = snapshot_operator_codex_files()

    # Short /tmp root so socket paths stay well under macOS's 80-byte ceiling (`ADR-0005`).
    tmp_root = Path(tempfile.mkdtemp(prefix="cym2a-", dir="/tmp"))
    rt_dir = tmp_root / "rt"
    state_dir = tmp_root / "st"
    ws_dir = tmp_root / "ws"
    claude_cfg = tmp_root / "cc"
    codex_home = tmp_root / "cx"
    bin_dir = tmp_root / "bin"
    app_sock = tmp_root / "app.sock"
    proxy_sock = tmp_root / "px.sock"

    for d in (state_dir, ws_dir, claude_cfg, codex_home, bin_dir):
        d.mkdir(parents=True, exist_ok=True)
    os.symlink(CALLYARD_BIN, bin_dir / "callyard")
    os.symlink(CALLYARD_BIN, bin_dir / "cyrd")

    # Seed pre-existing Claude settings.json WITH `sandbox.enabled = true` AND a user hook (`H8`/`H13`)!
    orig_claude_settings_obj = {
        "m2a_sentinel": True,
        "sandbox": {"enabled": True},
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Read",
                    "hooks": [{"type": "command", "command": "true"}],
                }
            ]
        },
    }
    orig_claude_settings = json.dumps(orig_claude_settings_obj, indent=2) + "\n"
    (claude_cfg / "settings.json").write_text(orig_claude_settings, encoding="utf-8")

    # Seed disposable CODEX_HOME with read-only auth.json + trusted workspace + hooks=true.
    src_auth = Path.home() / ".codex" / "auth.json"
    if not src_auth.is_file():
        raise RuntimeError("Missing ~/.codex/auth.json for disposable CODEX_HOME")
    shutil.copy2(src_auth, codex_home / "auth.json")
    os.chmod(codex_home / "auth.json", 0o400)
    ws_real = os.path.realpath(ws_dir)
    (codex_home / "config.toml").write_text(
        f'model = "gpt-6.1-terra"\n'
        f'model_reasoning_effort = "low"\n'
        f'approval_policy = "never"\n'
        f'sandbox_mode = "workspace-write"\n'
        f'suppress_unstable_features_warning = true\n\n'
        f'[features]\n'
        f'hooks = true\n\n'
        f'[projects."{ws_dir}"]\n'
        f'trust_level = "trusted"\n\n'
        f'[projects."{ws_real}"]\n'
        f'trust_level = "trusted"\n',
        encoding="utf-8",
    )

    base_env = os.environ.copy()
    for k in list(base_env):
        if any(k.startswith(p) for p in ("CMUX_", "ANTIGRAVITY_", "CLAUDE", "CODEX")):
            base_env.pop(k, None)
    base_env.pop("ANTHROPIC_API_KEY", None)
    base_env["PATH"] = f"{bin_dir}:{base_env.get('PATH', '')}"
    base_env["CALLYARD_RUNTIME_DIR"] = str(rt_dir)
    base_env["CALLYARD_STATE_DIR"] = str(state_dir)
    base_env["CODEX_HOME"] = str(codex_home)
    # Point Codex endpoint metadata at our transparent UDS proxy -> real `codex app-server`!
    base_env["CALLYARD_CODEX_APP_SERVER_SOCK"] = str(proxy_sock)
    # Opt-in timing log for genuine joined `PreToolUse` ticket-mint and relay latencies (`Medium 3`).
    hook_timing_log = tmp_root / "hook-timing.jsonl"
    base_env["CALLYARD_HOOK_TIMING_LOG"] = str(hook_timing_log)
    # NEVER set synthetic `CALLYARD_SANDBOX_MODE` (`Medium 2`): hook.rs must derive sandbox_mode
    # directly from Claude's live `--settings` JSON and Codex's live `-s` / `config.toml`!
    base_env.pop("CALLYARD_SANDBOX_MODE", None)

    claude_env = dict(base_env)
    codex_env = dict(base_env)

    db_path = state_dir / "callyard.db"
    tmux_label = f"cym2a-{os.getpid()}"
    op_tmux = CleanOperatorTmux(
        tmux_label,
        ws_dir,
        {
            "PATH": base_env["PATH"],
            "CALLYARD_RUNTIME_DIR": str(rt_dir),
            "CALLYARD_STATE_DIR": str(state_dir),
        },
    )

    daemon_proc: subprocess.Popen[bytes] | None = None
    daemon_proc_2: subprocess.Popen[bytes] | None = None
    daemon_proc_3: subprocess.Popen[bytes] | None = None
    codex_app_proc: subprocess.Popen[bytes] | None = None
    codex_proxy: CodexUdsProxy | None = None
    claude_pty: C.PtySession | None = None
    codex_pty: C.PtySession | None = None

    evidence_log: list[str] = []
    cases: list[dict[str, Any]] = []
    claude_guard = C.ClaudeConfigGuard()
    claude_guard.__enter__()
    claude_guard.trust_workspace(ws_dir)

    try:
        op_tmux.start()

        # =====================================================================
        # Case 1: Cold `dev-install` (preserving user hook + allowlisting ONLY broker.sock)
        #         + unjoined hook latency
        # =====================================================================
        rc_inst, out_inst = op_tmux.run(
            f"callyard dev-install claude codex "
            f"--claude-dir {shlex.quote(str(claude_cfg))} "
            f"--codex-home {shlex.quote(str(codex_home))} "
            f"--workspace {shlex.quote(str(ws_dir))}",
            timeout=15.0,
        )
        evidence_log.append(
            f"### 1. Cold `callyard dev-install claude codex` (rc={rc_inst})\n```\n{summarize_dev_install_output(out_inst)}\n```"
        )
        intents = query_db(db_path, "SELECT kind, status FROM external_intents ORDER BY created_at ASC")
        merged_cc = json.loads((claude_cfg / "settings.json").read_text(encoding="utf-8"))
        allow_socks = merged_cc.get("sandbox", {}).get("network", {}).get("allowUnixSockets", [])
        only_broker_sock = len(allow_socks) == 1 and allow_socks[0].endswith("/broker.sock")
        user_hook_preserved = any(
            h.get("matcher") == "Read" for h in merged_cc.get("hooks", {}).get("PreToolUse", [])
        )
        sandbox_enabled = merged_cc.get("sandbox", {}).get("enabled") is True
        plugin_exists = (claude_cfg / "callyard-plugin" / "hooks" / "register.js").is_file()
        manifest_exists = (claude_cfg / "callyard-plugin" / ".claude-plugin" / "plugin.json").is_file()
        codex_hooks_exists = (codex_home / "hooks.json").is_file()
        codex_skill_exists = (ws_dir / ".agents" / "skills" / "callyard" / "SKILL.md").is_file()

        claude_lat_ms = measure_hook_latencies(CALLYARD_BIN, claude_env, "claude", samples=5)
        codex_lat_ms = measure_hook_latencies(CALLYARD_BIN, codex_env, "codex", samples=5)
        max_unjoined_lat_ms = max(claude_lat_ms + codex_lat_ms)
        evidence_log.append(
            f"### 2. Unjoined Hook Latency & Install Hygiene (ceiling 150 ms)\n"
            f"- `sandbox.enabled`: `{sandbox_enabled}`; `allowUnixSockets` broker-only: `{only_broker_sock}` (`{allow_socks}`)\n"
            f"- Pre-existing Claude user hook preserved: `{user_hook_preserved}`\n"
            f"- Claude PreToolUse unrelated Bash (ms): `{claude_lat_ms}` (max `{max(claude_lat_ms)} ms`)\n"
            f"- Codex PreToolUse unrelated Bash (ms): `{codex_lat_ms}` (max `{max(codex_lat_ms)} ms`)"
        )

        case1_ok = (
            rc_inst == 0
            and sandbox_enabled
            and only_broker_sock
            and user_hook_preserved
            and plugin_exists
            and manifest_exists
            and codex_hooks_exists
            and codex_skill_exists
            and "/hooks" in out_inst
            and any(i["kind"] == "dev-install" and i["status"] == "completed" for i in intents)
            and max_unjoined_lat_ms <= 150.0
        )
        cases.append(
            {
                "case_id": "m2a-live-dev-install-and-hook-latency",
                "version": f"callyard={callyard_ver}; claude={claude_ver}; codex={codex_ver}",
                "status": "pass" if case1_ok else "fail",
                "evidence_file": "docs/evidence/M2a/live-claude-codex.md",
                "observations": {
                    "dev_install_rc": rc_inst,
                    "sandbox_enabled": sandbox_enabled,
                    "allow_unix_sockets_broker_only": only_broker_sock,
                    "user_hook_preserved": user_hook_preserved,
                    "durable_intent_completed": any(
                        i["kind"] == "dev-install" and i["status"] == "completed" for i in intents
                    ),
                    "claude_plugin_installed": plugin_exists and manifest_exists,
                    "codex_hooks_and_skill_installed": codex_hooks_exists and codex_skill_exists,
                    "claude_unjoined_hook_latency_ms": claude_lat_ms,
                    "codex_unjoined_hook_latency_ms": codex_lat_ms,
                    "max_unjoined_hook_latency_ms": max_unjoined_lat_ms,
                },
            }
        )

        # =====================================================================
        # Case 2: Real Rust `callyard daemon` (0 TCP ports, 3 sockets) + OOB `confirm`
        # =====================================================================
        daemon_proc = subprocess.Popen(
            [str(CALLYARD_BIN), "daemon"],
            cwd=str(ws_dir),
            env=base_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        sock_deadline = time.monotonic() + 10.0
        while time.monotonic() < sock_deadline:
            if (
                (rt_dir / "broker.sock").exists()
                and (rt_dir / "hook.sock").exists()
                and (rt_dir / "plugin.sock").exists()
            ):
                break
            time.sleep(0.1)
        if not ((rt_dir / "broker.sock").exists() and (rt_dir / "hook.sock").exists() and (rt_dir / "plugin.sock").exists()):
            raise RuntimeError(f"daemon failed to bind all 3 sockets: err={daemon_proc.stderr.read().decode(errors='replace')}")

        tcp_ports = daemon_tcp_listen_count(daemon_proc.pid)
        lock_in_state_dir = (state_dir / "daemon.lock").is_file() and not (rt_dir / "daemon.lock").exists()

        rc_req, out_req = op_tmux.run("callyard config set retention-days 45", timeout=10.0)
        m_cfm = re.search(r"callyard confirm (cfm-[a-z0-9]+)", out_req)
        cfm_id = m_cfm.group(1) if m_cfm else None

        # Live H-E negative control: detached `script` PTY with clean env (`callyard -> sh -> script -> launchd`)
        # MUST be rejected with `NotOperatorTerminal` because it has no verified interactive terminal host!
        script_bypass_rejected = False
        script_bypass_out = ""
        if cfm_id:
            script_env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "HOME": os.environ.get("HOME", "/tmp"),
                "TERM": "xterm-256color",
                "CALLYARD_RUNTIME_DIR": str(rt_dir),
                "CALLYARD_STATE_DIR": str(state_dir),
            }
            # Double-fork / setsid detaches `script` directly under PID 1 (`launchd`) so its ancestry is
            # `callyard -> script -> launchd` with a real PTY and clean non-empty env!
            probe_out_file = tmp_root / "script-bypass.out"
            probe_rc_file = tmp_root / "script-bypass.rc"
            launcher = (
                "import os, subprocess, sys\n"
                "pid = os.fork()\n"
                "if pid > 0: os._exit(0)\n"
                "os.setsid()\n"
                "pid2 = os.fork()\n"
                "if pid2 > 0: os._exit(0)\n"
                "r = subprocess.run(['/usr/bin/script', '-q', '/dev/null', sys.argv[1], 'confirm', sys.argv[2]], "
                "stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=10)\n"
                "open(sys.argv[3], 'w').write(r.stdout)\n"
                "open(sys.argv[4], 'w').write(str(r.returncode))\n"
            )
            subprocess.run(
                [sys.executable, "-c", launcher, str(CALLYARD_BIN), cfm_id, str(probe_out_file), str(probe_rc_file)],
                env=script_env,
                timeout=10,
                check=True,
            )
            dl_bypass = time.monotonic() + 10.0
            while time.monotonic() < dl_bypass and not probe_rc_file.is_file():
                time.sleep(0.05)
            if probe_rc_file.is_file():
                script_rc = int(probe_rc_file.read_text().strip())
                script_bypass_out = probe_out_file.read_text(errors="replace").strip()
                script_bypass_rejected = (
                    script_rc != 0
                    and (
                        "NotOperatorTerminal" in script_bypass_out
                        or "no verified interactive terminal host" in script_bypass_out
                    )
                )

        rc_cfm, out_cfm = op_tmux.run(f"callyard confirm {cfm_id}", timeout=10.0) if cfm_id else (1, "missing cfm_id")
        rc_apply, out_apply = (
            op_tmux.run(f"callyard config set retention-days 45 --confirmation-id {cfm_id}", timeout=10.0)
            if cfm_id
            else (1, "missing cfm_id")
        )
        rc_get, out_get = op_tmux.run("callyard config get retention-days", timeout=10.0)

        evidence_log.append(
            f"### 3. Daemon Zero-TCP, 3-Socket Separation & Outside-Terminal OOB `confirm`\n"
            f"- Daemon listening TCP ports: `{tcp_ports}`; `daemon.lock` in persistent `state_dir`: `{lock_in_state_dir}`\n"
            f"- Unconfirmed `config set retention-days 45` (rc={rc_req}): `{out_req}`\n"
            f"- Detached `script` PTY bypass rejected (`H-E`): `{script_bypass_rejected}` (`{redact(script_bypass_out)}`)\n"
            f"- `callyard confirm {cfm_id}` (rc={rc_cfm}): `{out_cfm}`\n"
            f"- Confirmed apply (rc={rc_apply}): `{out_apply}`\n"
            f"- `config get retention-days` (rc={rc_get}): `{out_get}`"
        )
        case2_ok = (
            tcp_ports == 0
            and lock_in_state_dir
            and rc_req != 0
            and cfm_id is not None
            and script_bypass_rejected
            and rc_cfm == 0
            and rc_apply == 0
            and rc_get == 0
            and out_get.strip() == "45"
        )
        cases.append(
            {
                "case_id": "m2a-live-daemon-zero-tcp-and-confirm",
                "version": f"callyard={callyard_ver}",
                "status": "pass" if case2_ok else "fail",
                "evidence_file": "docs/evidence/M2a/live-claude-codex.md",
                "observations": {
                    "daemon_tcp_listen_ports": tcp_ports,
                    "daemon_lock_in_state_dir": lock_in_state_dir,
                    "three_sockets_bound": True,
                    "unconfirmed_rejected": rc_req != 0 and cfm_id is not None,
                    "detached_script_pty_bypass_rejected": script_bypass_rejected,
                    "confirm_rc": rc_cfm,
                    "confirmed_apply_rc": rc_apply,
                    "retention_days_after": out_get.strip(),
                },
            }
        )

        # =====================================================================
        # Case 3: Live Interactive Sandboxed Claude Code <-> Sandboxed Codex Exchange
        #         (NO `--allowedTools Bash`; real PreToolUse auto-approval & OS isolation!)
        # =====================================================================
        codex_app_proc = subprocess.Popen(
            [CODEX_BIN, "app-server", "--listen", f"unix://{app_sock}"],
            cwd=str(ws_dir),
            env=codex_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        app_deadline = time.monotonic() + 20.0
        while time.monotonic() < app_deadline:
            if app_sock.exists():
                break
            time.sleep(0.15)
        if not app_sock.exists():
            raise RuntimeError("codex app-server socket did not appear")

        # Launch our transparent UDS proxy in front of `codex app-server`
        codex_proxy = CodexUdsProxy(proxy_sock, app_sock)
        codex_proxy.start()

        codex_pty = C.PtySession(
            [
                CODEX_BIN,
                "--remote",
                f"unix://{app_sock}",
                "--no-alt-screen",
                "-C",
                str(ws_dir),
                "-m",
                "gpt-6.1-terra",
                "-a",
                "never",
                "-s",
                "workspace-write",
            ],
            cwd=ws_dir,
            env=codex_env,
        )
        codex_pty.start()

        # Sandboxed interactive Claude Code: NO `--allowedTools Bash` (`H13`)!
        # `settings.json` has `sandbox.enabled = true` + `allowUnixSockets: [broker.sock]` ONLY.
        claude_argv = [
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
            "default",
        ]
        claude_launched_without_allowed_tools_bash = (
            "--allowedTools" not in claude_argv and sandbox_enabled
        )
        claude_pty = C.PtySession(
            claude_argv,
            cwd=ws_dir,
            env=claude_env,
        )
        claude_pty.start()

        codex_hook_trust_prompt_seen = False
        codex_hook_trust_accepted = False
        codex_init_turn_sent = False
        cc_att = None
        cx_att = None
        reg_deadline = time.monotonic() + 75.0
        while time.monotonic() < reg_deadline:
            cx_screen = codex_pty.active_viewport_text()
            if not codex_hook_trust_accepted:
                if "Trust all and continue" in cx_screen or "Hooks need review" in cx_screen:
                    codex_hook_trust_prompt_seen = True
                    time.sleep(0.25)
                    codex_pty.write("\x1b[B")
                    time.sleep(0.15)
                    codex_pty.write("\r")
                    codex_hook_trust_accepted = True
            elif not codex_init_turn_sent and "Ask Codex to do anything" in cx_screen:
                time.sleep(0.3)
                codex_pty.write("Reply with exactly: READY_FOR_CALLYARD")
                time.sleep(0.3)
                codex_pty.write("\r")
                codex_init_turn_sent = True

            if cc_att is None or cc_att.get("plugin_cap_hash") is None or cc_att.get("sandbox_mode") != "sandbox-enabled":
                cc_att = wait_for_attachment(db_path, "claude", timeout=0.2)
            if cx_att is None:
                cx_att = wait_for_attachment(db_path, "codex", timeout=0.2)
            if (
                cc_att
                and cc_att.get("plugin_cap_hash")
                and cc_att.get("sandbox_mode") == "sandbox-enabled"
                and cx_att
                and "READY_FOR_CALLYARD" in codex_pty.full_text_with_scrollback()
                and "Ask Codex to do anything" in codex_pty.active_viewport_text()
            ):
                break
            time.sleep(0.35)

        evidence_log.append(
            f"### 4. Live Interactive Sandboxed Registrations\n"
            f"- Codex one-time hook trust prompt seen: `{codex_hook_trust_prompt_seen}`, accepted: `{codex_hook_trust_accepted}`\n"
            f"- Claude attachment: `native_id={cc_att['native_id'] if cc_att else None}`, "
            f"`sandbox_mode={cc_att['sandbox_mode'] if cc_att else None}`, "
            f"`plugin_bound={bool(cc_att and cc_att.get('plugin_cap_hash'))}`\n"
            f"- Codex attachment: `native_id={cx_att['native_id'] if cx_att else None}`, "
            f"`sandbox_mode={cx_att['sandbox_mode'] if cx_att else None}`"
        )
        if not (cc_att and cc_att.get("plugin_cap_hash") and cx_att):
            raise RuntimeError(
                f"interactive registration timed out: cc_att={cc_att} cx_att={cx_att}\n"
                f"claude viewport:\n{claude_pty.active_viewport_text()[-600:]}\n"
                f"codex viewport:\n{codex_pty.active_viewport_text()[-600:]}"
            )

        # Outside-terminal `joinas --session` for both Claude and Codex + `callyard list`
        rc_jc, out_jc = op_tmux.run(
            f"callyard joinas claude --session {shlex.quote(cc_att['native_id'])} -- interactive sandboxed claude",
            timeout=10.0,
        )
        rc_jx, out_jx = op_tmux.run(
            f"callyard joinas codex --session {shlex.quote(cx_att['native_id'])} -- interactive sandboxed codex",
            timeout=10.0,
        )
        rc_ls, out_ls = op_tmux.run("callyard list", timeout=10.0)
        both_isolated = "no OS isolation boundary" not in out_ls and "sandbox-enabled" in out_ls and "workspace-write" in out_ls
        no_hook_state_on_disk = not (state_dir / "hook-state").exists()

        evidence_log.append(
            f"### 5. Outside-Terminal Join, Isolation Audit & Zero Disk Hook Tokens\n"
            f"- `joinas claude` (rc={rc_jc}): `{out_jc}`\n"
            f"- `joinas codex` (rc={rc_jx}): `{out_jx}`\n"
            f"- Both OS-isolated in `callyard list`: `{both_isolated}`; zero `hook-state/` files on disk: `{no_hook_state_on_disk}`\n"
            f"- `callyard list` (rc={rc_ls}):\n```\n{out_ls}\n```"
        )

        # Prompt sandboxed interactive Claude (NO `--allowedTools Bash`!) using the DOCUMENTED
        # SPEC flag order (`callyard send @codex --type 2 ...`, proving H-A live!) so real
        # `PreToolUse` hook auto-approves the rebuilt command + single-use ticket -> `broker.sock`!
        codex_stdin_before = codex_pty.stdin_bytes_written
        claude_prompt = (
            'Run this exact Bash command right now and nothing else: '
            'callyard send @codex --type 2 "Compute 19 + 23. Reply ONLY by running Bash: '
            'callyard reply <short_id_from_header> M2A_LIVE_SUM_42"'
        )
        claude_pty.write(claude_prompt)
        time.sleep(0.25)
        claude_pty.write("\r")

        sent_msg: dict[str, Any] | None = None
        reply_msg: dict[str, Any] | None = None
        reply_dlv: dict[str, Any] | None = None
        parent_dlv: dict[str, Any] | None = None
        ex_deadline = time.monotonic() + 110.0
        while time.monotonic() < ex_deadline:
            msgs = query_db(
                db_path,
                "SELECT msg_id, short_id, sender_name, msg_type, reply_to_msg_id, body FROM messages ORDER BY created_at ASC",
            )
            if sent_msg is None:
                for m in msgs:
                    if m["sender_name"] == "claude" and m["msg_type"] == 2:
                        sent_msg = m
                        break
            if sent_msg is not None:
                p_dlvs = query_db(
                    db_path,
                    "SELECT delivery_id, status, attempt_count, replied_at, reply_msg_id FROM deliveries WHERE msg_id = ?",
                    (sent_msg["msg_id"],),
                )
                if p_dlvs:
                    parent_dlv = p_dlvs[0]
                for m in msgs:
                    if m["sender_name"] == "codex" and m["msg_type"] == 3 and m["reply_to_msg_id"] == sent_msg["msg_id"]:
                        reply_msg = m
                        r_dlvs = query_db(
                            db_path,
                            "SELECT delivery_id, status, attempt_count FROM deliveries WHERE msg_id = ?",
                            (m["msg_id"],),
                        )
                        if r_dlvs:
                            reply_dlv = r_dlvs[0]
                        break
            if (
                sent_msg
                and parent_dlv
                and parent_dlv["status"] == "replied"
                and reply_msg
                and reply_dlv
                and reply_dlv["status"] == "accepted"
            ):
                break
            time.sleep(0.5)

        codex_stdin_after = codex_pty.stdin_bytes_written
        rc_show, out_show = (
            op_tmux.run(f"callyard show {sent_msg['short_id']}", timeout=10.0)
            if sent_msg
            else (1, "no message sent")
        )
        show_framed_ok = (
            rc_show == 0
            and "deliveries:" in out_show
            and any(ln.startswith("  | ") for ln in out_show.splitlines())
        )
        ob_rows = (
            query_db(
                db_path,
                "SELECT state, reply_msg_id FROM request_obligations WHERE msg_id = ?",
                (sent_msg["msg_id"],),
            )
            if sent_msg
            else []
        )

        # Read genuine joined PreToolUse hook latencies captured from the live Claude ticket-mint
        # (`outcome == "ticket_minted"`) and live Codex relay (`outcome == "relayed"`) hooks (`Medium 3`)!
        timing_rows: list[dict[str, Any]] = []
        if hook_timing_log.is_file():
            for ln in hook_timing_log.read_text(encoding="utf-8").splitlines():
                if ln.strip():
                    timing_rows.append(json.loads(ln))
        joined_claude_hook_ms = [
            float(r["elapsed_ms"])
            for r in timing_rows
            if r.get("harness") == "claude"
            and r.get("event") == "pre-tool-use"
            and r.get("outcome") == "ticket_minted"
        ]
        joined_codex_hook_ms = [
            float(r["elapsed_ms"])
            for r in timing_rows
            if r.get("harness") == "codex"
            and r.get("event") == "pre-tool-use"
            and r.get("outcome") == "relayed"
        ]
        max_joined_hook_ms = max(joined_claude_hook_ms + joined_codex_hook_ms) if (joined_claude_hook_ms and joined_codex_hook_ms) else 9999.0

        evidence_log.append(
            f"### 6. Live Sandboxed Claude -> Codex Type-2 Request (SPEC flag order) & Codex -> Claude Reply\n"
            f"- Real joined PreToolUse hook latency (ms): claude ticket_minted=`{joined_claude_hook_ms}`, "
            f"codex relayed=`{joined_codex_hook_ms}` (max `{max_joined_hook_ms} ms`, ceiling 150 ms)\n"
            f"- Sent msg: `{sent_msg}`\n"
            f"- Parent delivery: `{parent_dlv}`\n"
            f"- Request obligation: `{ob_rows}`\n"
            f"- Reply msg: `{reply_msg}`\n"
            f"- Reply delivery to Claude plugin: `{reply_dlv}`\n"
            f"- Codex stdin bytes written during live idle delivery: `{codex_stdin_after - codex_stdin_before}`\n"
            f"- `callyard show` output (rc={rc_show}, body framed=`{show_framed_ok}`):\n```\n{out_show}\n```"
        )

        case3_ok = (
            rc_jc == 0
            and rc_jx == 0
            and rc_ls == 0
            and claude_launched_without_allowed_tools_bash
            and both_isolated
            and no_hook_state_on_disk
            and bool(joined_claude_hook_ms)
            and bool(joined_codex_hook_ms)
            and max_joined_hook_ms <= 150.0
            and sent_msg is not None
            and parent_dlv is not None
            and parent_dlv["status"] == "replied"
            and bool(ob_rows)
            and ob_rows[0]["state"] == "replied"
            and reply_msg is not None
            and "M2A_LIVE_SUM_42" in (reply_msg.get("body") or "")
            and reply_dlv is not None
            and reply_dlv["status"] == "accepted"
            and (codex_stdin_after - codex_stdin_before) == 0
            and show_framed_ok
        )
        cases.append(
            {
                "case_id": "m2a-live-claude-codex-roundtrip",
                "version": f"callyard={callyard_ver}; claude={claude_ver}; codex={codex_ver}",
                "status": "pass" if case3_ok else "fail",
                "evidence_file": "docs/evidence/M2a/live-claude-codex.md",
                "observations": {
                    "claude_sandboxed_without_allowed_tools_bash": claude_launched_without_allowed_tools_bash,
                    "sandbox_mode_derived_without_env_override": "CALLYARD_SANDBOX_MODE" not in claude_env and "CALLYARD_SANDBOX_MODE" not in codex_env,
                    "both_os_isolated_in_list": both_isolated,
                    "zero_hook_state_files_on_disk": no_hook_state_on_disk,
                    "joined_claude_ticket_mint_ms": joined_claude_hook_ms,
                    "joined_codex_relay_ms": joined_codex_hook_ms,
                    "joined_hook_max_latency_ms": max_joined_hook_ms,
                    "claude_sent_type2": sent_msg is not None,
                    "codex_idle_stdin_bytes": codex_stdin_after - codex_stdin_before,
                    "codex_replied_sum_42": bool(reply_msg and "M2A_LIVE_SUM_42" in (reply_msg.get("body") or "")),
                    "parent_status": parent_dlv["status"] if parent_dlv else None,
                    "obligation_state": ob_rows[0]["state"] if ob_rows else None,
                    "reply_delivered_to_claude_status": reply_dlv["status"] if reply_dlv else None,
                    "show_framed_and_included_deliveries": show_framed_ok,
                },
            }
        )

        # =====================================================================
        # Case 4: REAL Pre-Submission & REAL Mid-Delivery Daemon `kill -9` Recovery
        #         (ZERO synthetic SQLite row inserts — real Claude -> real Daemon ->
        #          real CodexUdsProxy -> real codex app-server, H13!)
        #         + Leave + Reversible `dev-uninstall` preserving user hook!
        # =====================================================================
        # Wait briefly for Claude's turn after receiving Codex's reply to settle idle.
        time.sleep(2.5)

        # --- 4A. REAL PRE-SUBMISSION `kill -9` ---
        # Close proxy so real daemon #1 attempts connect -> fails BEFORE any native write -> `failed_retryable` (0 forwards).
        with codex_proxy.lock:
            codex_proxy.refuse_connections = True

        pre_tok = f"K9_PRE_{int(time.time())}"
        claude_pty.write(f'Run this exact Bash command right now and nothing else: callyard send @codex "{pre_tok}"')
        time.sleep(0.25)
        claude_pty.write("\r")

        pre_dlv: dict[str, Any] | None = None
        pre_deadline = time.monotonic() + 50.0
        while time.monotonic() < pre_deadline:
            rows = query_db(
                db_path,
                """
                SELECT d.delivery_id, d.status, d.attempt_count
                FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id
                WHERE m.body LIKE ?
                """,
                (f"%{pre_tok}%",),
            )
            if rows and rows[0]["status"] == "failed_retryable":
                pre_dlv = rows[0]
                break
            time.sleep(0.25)
        pre_forwards_before_kill = codex_proxy.count_queue_adds_containing(pre_tok)

        # REAL `kill -9` on daemon #1 BEFORE any native submission!
        gen1 = int(query_db(db_path, "SELECT value FROM meta WHERE key = 'daemon_gen'")[0]["value"])
        os.kill(daemon_proc.pid, signal.SIGKILL)
        daemon_proc.wait(timeout=5.0)
        daemon_proc = None

        # Re-open proxy and start REAL daemon #2 over the same SQLite DB -> recovers & delivers `pre_tok` ONCE!
        with codex_proxy.lock:
            codex_proxy.refuse_connections = False
        daemon_proc_2 = subprocess.Popen(
            [str(CALLYARD_BIN), "daemon"],
            cwd=str(ws_dir),
            env=base_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        d2_deadline = time.monotonic() + 15.0
        pre_dlv_after: dict[str, Any] | None = None
        while time.monotonic() < d2_deadline:
            if pre_dlv:
                rows = query_db(
                    db_path,
                    "SELECT delivery_id, status, attempt_count FROM deliveries WHERE delivery_id = ?",
                    (pre_dlv["delivery_id"],),
                )
                if rows and rows[0]["status"] == "accepted":
                    pre_dlv_after = rows[0]
                    break
            time.sleep(0.25)
        pre_forwards_after_recover = codex_proxy.count_queue_adds_containing(pre_tok)

        # --- 4B. REAL MID-DELIVERY `kill -9` (during SQLite `attempting` AFTER wire write!) ---
        mid_tok = f"K9_MID_{int(time.time())}"
        codex_proxy.forwarded_event.clear()
        codex_proxy.release_event.clear()
        with codex_proxy.lock:
            codex_proxy.hold_response_for_token = mid_tok

        # Wait briefly for Claude's prompt to be ready, then send real `mid_tok` to `@codex`!
        time.sleep(2.0)
        claude_pty.write(f'Run this exact Bash command right now and nothing else: callyard send @codex "{mid_tok}"')
        time.sleep(0.25)
        claude_pty.write("\r")

        mid_forwarded = codex_proxy.forwarded_event.wait(timeout=50.0)
        mid_dlv_during_attempt: dict[str, Any] | None = None
        if mid_forwarded:
            rows = query_db(
                db_path,
                """
                SELECT d.delivery_id, d.status, d.attempt_id, d.attempt_count
                FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id
                WHERE m.body LIKE ?
                """,
                (f"%{mid_tok}%",),
            )
            if rows:
                mid_dlv_during_attempt = rows[0]

        # REAL `kill -9` on daemon #2 RIGHT WHILE SQLite IS `attempting` AND `thread/queue/add` ALREADY HIT THE WIRE!
        gen2 = int(query_db(db_path, "SELECT value FROM meta WHERE key = 'daemon_gen'")[0]["value"])
        os.kill(daemon_proc_2.pid, signal.SIGKILL)
        daemon_proc_2.wait(timeout=5.0)
        daemon_proc_2 = None

        # Release proxy hold, clear hold token, and start REAL daemon #3 over the SAME SQLite DB!
        with codex_proxy.lock:
            codex_proxy.hold_response_for_token = None
        codex_proxy.release_event.set()

        daemon_proc_3 = subprocess.Popen(
            [str(CALLYARD_BIN), "daemon"],
            cwd=str(ws_dir),
            env=base_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        d3_deadline = time.monotonic() + 10.0
        while time.monotonic() < d3_deadline:
            g_rows = query_db(db_path, "SELECT value FROM meta WHERE key = 'daemon_gen'")
            if g_rows and int(g_rows[0]["value"]) > gen2:
                break
            time.sleep(0.1)

        # Immediately check startup recovery (`attempting -> unknown`), then wait 2s to verify ZERO duplicate resend!
        mid_dlv_on_startup: dict[str, Any] | None = None
        if mid_dlv_during_attempt:
            rows = query_db(
                db_path,
                "SELECT delivery_id, status, attempt_count, uncertain_attempt_id FROM deliveries WHERE delivery_id = ?",
                (mid_dlv_during_attempt["delivery_id"],),
            )
            if rows:
                mid_dlv_on_startup = rows[0]
        time.sleep(2.0)
        mid_forwards_total = codex_proxy.count_queue_adds_containing(mid_tok)

        # Clean outside-terminal `leave` for both members
        rc_lc, out_lc = op_tmux.run("callyard leave --for @claude", timeout=10.0)
        rc_lx, out_lx = op_tmux.run("callyard leave --for @codex", timeout=10.0)
        rc_ls_after, out_ls_after = op_tmux.run("callyard list", timeout=10.0)

        # Stop sessions, proxy, and daemon #3 before reversible `dev-uninstall`
        claude_pty.close()
        claude_pty = None
        codex_pty.close()
        codex_pty = None
        codex_proxy.stop()
        codex_proxy = None
        stop_proc(codex_app_proc)
        codex_app_proc = None
        stop_proc(daemon_proc_3)
        daemon_proc_3 = None

        rc_un, out_un = op_tmux.run(
            f"callyard dev-uninstall claude codex "
            f"--claude-dir {shlex.quote(str(claude_cfg))} "
            f"--codex-home {shlex.quote(str(codex_home))} "
            f"--workspace {shlex.quote(str(ws_dir))}",
            timeout=15.0,
        )
        after_un_cc = json.loads((claude_cfg / "settings.json").read_text(encoding="utf-8"))
        user_hook_survived_uninstall = any(
            h.get("matcher") == "Read" for h in after_un_cc.get("hooks", {}).get("PreToolUse", [])
        )
        callyard_hooks_removed = not any(
            "callyard" in json.dumps(h) for h in after_un_cc.get("hooks", {}).values()
        )
        cleaned_ok = (
            user_hook_survived_uninstall
            and callyard_hooks_removed
            and after_un_cc.get("m2a_sentinel") is True
            and not (claude_cfg / "callyard-plugin").exists()
            and not (codex_home / "hooks.json").exists()
            and not (ws_dir / ".agents" / "skills" / "callyard").exists()
        )

        evidence_log.append(
            f"### 7. REAL Pre-Submission & Mid-Delivery Daemon `kill -9` + Surgical `dev-uninstall`\n"
            f"- **4A Pre-Submission `kill -9`** (`daemon_gen` {gen1} -> {gen2}):\n"
            f"  - Before kill: `status={pre_dlv.get('status') if pre_dlv else None}`, proxy forwards=`{pre_forwards_before_kill}`\n"
            f"  - After daemon #2 recovery: `{pre_dlv_after}`, proxy forwards=`{pre_forwards_after_recover}`\n"
            f"- **4B Mid-Delivery `kill -9`** (`daemon_gen` {gen2} -> {gen2 + 1}):\n"
            f"  - Proxy forwarded `thread/queue/add`: `{mid_forwarded}`\n"
            f"  - SQLite row at exact moment of `kill -9`: `{mid_dlv_during_attempt}`\n"
            f"  - SQLite row after daemon #3 startup recovery: `{mid_dlv_on_startup}`\n"
            f"  - Total proxy `thread/queue/add` forwards for `{mid_tok}` (MUST be 1, zero duplicate resend): `{mid_forwards_total}`\n"
            f"- `leave --for @claude` (rc={rc_lc}): `{out_lc}`\n"
            f"- `leave --for @codex` (rc={rc_lx}): `{out_lx}`\n"
            f"- `callyard list` after leave (rc={rc_ls_after}): `{out_ls_after}`\n"
            f"- `callyard dev-uninstall` (rc={rc_un}):\n```\n{out_un}\n```\n"
            f"- User hook survived surgical uninstall: `{user_hook_survived_uninstall}`; Callyard hooks/files cleaned: `{cleaned_ok}`"
        )

        case4_ok = (
            pre_dlv is not None
            and pre_forwards_before_kill == 0
            and pre_dlv_after is not None
            and pre_dlv_after["status"] == "accepted"
            and pre_forwards_after_recover == 1
            and mid_forwarded
            and mid_dlv_during_attempt is not None
            and mid_dlv_during_attempt["status"] == "attempting"
            and mid_dlv_on_startup is not None
            and mid_dlv_on_startup["status"] == "unknown"
            and mid_dlv_on_startup["uncertain_attempt_id"] == mid_dlv_during_attempt["attempt_id"]
            and mid_forwards_total == 1
            and rc_lc == 0
            and rc_lx == 0
            and rc_un == 0
            and cleaned_ok
        )
        cases.append(
            {
                "case_id": "m2a-live-kill9-recovery-and-dev-uninstall",
                "version": f"callyard={callyard_ver}",
                "status": "pass" if case4_ok else "fail",
                "evidence_file": "docs/evidence/M2a/live-claude-codex.md",
                "observations": {
                    "real_pre_submit_kill9_zero_before_one_after": (
                        pre_forwards_before_kill == 0
                        and pre_forwards_after_recover == 1
                        and bool(pre_dlv_after and pre_dlv_after["status"] == "accepted")
                    ),
                    "real_mid_delivery_kill9_was_attempting": bool(
                        mid_dlv_during_attempt and mid_dlv_during_attempt["status"] == "attempting"
                    ),
                    "real_mid_delivery_recovered_to_unknown": bool(
                        mid_dlv_on_startup and mid_dlv_on_startup["status"] == "unknown"
                    ),
                    "real_mid_delivery_zero_duplicate_resend": mid_forwards_total == 1,
                    "uncertain_attempt_id_preserved": bool(
                        mid_dlv_during_attempt
                        and mid_dlv_on_startup
                        and mid_dlv_on_startup["uncertain_attempt_id"] == mid_dlv_during_attempt["attempt_id"]
                    ),
                    "leave_both_ok": rc_lc == 0 and rc_lx == 0,
                    "dev_uninstall_rc": rc_un,
                    "user_hook_survived_surgical_uninstall": user_hook_survived_uninstall,
                    "installed_files_cleaned": cleaned_ok,
                },
            }
        )

    finally:
        if claude_pty:
            claude_pty.close()
        if codex_pty:
            codex_pty.close()
        if codex_proxy:
            codex_proxy.stop()
        stop_proc(codex_app_proc)
        stop_proc(daemon_proc)
        stop_proc(daemon_proc_2)
        stop_proc(daemon_proc_3)
        op_tmux.stop()
        claude_guard.__exit__(None, None, None)
        # Clean up disposable Claude project dir created for `/private/tmp/cym2a-*`
        proj_slug = str(os.path.realpath(ws_dir)).replace("/", "-").replace(".", "-")
        disp_cc_proj = Path.home() / ".claude" / "projects" / proj_slug
        if disp_cc_proj.is_dir() and "cym2a-" in proj_slug:
            shutil.rmtree(disp_cc_proj, ignore_errors=True)
        shutil.rmtree(tmp_root, ignore_errors=True)

    # Compute REAL pre/post profile integrity checks (NEVER hardcoded strings, H13)!
    codex_after = snapshot_operator_codex_files()
    codex_unchanged = codex_before == codex_after
    claude_audit = claude_guard.audit_summary()
    if not (codex_unchanged and claude_audit["claude_json_verified_clean"] and claude_audit["settings_json_unchanged"]):
        raise RuntimeError(f"Operator profile integrity check failed: codex={codex_unchanged} claude={claude_audit}")

    # Write redacted durable evidence under docs/evidence/M2a/
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    md_content = (
        f"# Milestone M2a Live Interactive Claude Code <-> Codex Verification\n\n"
        f"- **Run UTC:** `{run_ts}`\n"
        f"- **Binary:** `{callyard_ver}`\n"
        f"- **Claude Code:** `{claude_ver}`\n"
        f"- **Codex:** `{codex_ver}`\n"
        f"- **Operator `~/.codex` SHA-256 unchanged:** `{codex_unchanged}`\n"
        f"- **Operator `~/.claude/settings.json` SHA-256 unchanged:** `{claude_audit['settings_json_unchanged']}` (prefix `{claude_audit['settings_sha256_prefix']}`)\n"
        f"- **Operator `~/.claude.json` guard (temporary disposable workspace trust restored):** `verified_clean={claude_audit['claude_json_verified_clean']}`, `mode={claude_audit['restored_mode']}`, `exact_snapshot_restored={claude_audit['exact_snapshot_restored']}`\n\n"
        + "\n\n".join(evidence_log)
        + "\n"
    )
    redacted_md = redact(md_content)
    redacted_json = redact(json.dumps(cases, indent=2) + "\n")
    C.assert_redacted(redacted_md, "docs/evidence/M2a/live-claude-codex.md")
    C.assert_redacted(redacted_json, "docs/evidence/M2a/live-results.json")
    LIVE_MD.write_text(redacted_md, encoding="utf-8")
    LIVE_JSON.write_text(redacted_json, encoding="utf-8")

    all_ok = all(c["status"] == "pass" for c in cases)
    print(json.dumps({"all_pass": all_ok, "cases": cases}, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
