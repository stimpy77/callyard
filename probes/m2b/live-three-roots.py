#!/usr/bin/env python3
"""Milestone M2b-06 Live Interactive >=3-Root + 1-Subagent Qualification Suite.

Exercises the compiled Rust `callyard` binary + minimal Swift `CallyardNotifier.app`
end-to-end outside `cmux 2` using 100% disposable profiles and verified pre/post SHA-256
integrity on `~/.codex/*`, `~/.claude/settings.json`, and `~/.claude.json` (`ClaudeConfigGuard`):

  - Root A (`@alpha`): Sandboxed interactive Claude Code (`sandbox.enabled = true`,
    ONLY `broker.sock` in `allowUnixSockets`, NO `--allowedTools Bash`).
  - Root B (`@beta`): Sandboxed interactive Codex #1 (`workspace-write`, proxied `codex app-server`).
  - Root C (`@gamma`): Sandboxed interactive Codex #2 (`workspace-write`, independent `codex app-server`).
  - Native Claude subagent spawned inside Root A (actively denied by `PreToolUse` hook).

Proves live:
  1. Non-`/tmp` ad-hoc signed `CallyardNotifier.app` bundle + `codesign --verify` + dry-run confirm
     binding + `/tmp` rejection; 3-root 1:1, 1:many (`A -> B, C`), `@all`, and offline `@all` catch-up.
  2. Atomic `join` event delivered to subscribed coordinator `@alpha` -> onboarding reply `#e...`
     delivered to newcomer `@gamma` + live native Claude subagent actively denied.
  3. 3-root ACLs (`A -> B`: peer C denied `show`, `reply`, `events`), stale-attachment rejection,
     and name-transfer isolation (C renames to `@beta` after B leaves -> STILL denied old `A -> B`).
  4. Approval integrity (replay rejected, mutated-target confirmation rejected), peer text
     resembling operator command stays inert, and bounded `yolo` mode (`pause`/`resume`/`subscribe`
     allowed for agent, `event-cmd add` strictly DENIED!).
  5. Safe non-shell `execve` event command with literal `$(touch ...)` punctuation, authorized
     operator `callyard events --follow` live monotonic stream, stalled-daemon 150 ms hook timeout
     fail-closed, and real `kill -9` pre-submit + mid-delivery recovery (zero duplicate resend).

Emits:
  - docs/evidence/M2b/live-results.json
  - docs/evidence/M2b/live-three-roots.md (redacted)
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
BUNDLE_SCRIPT = REPO_ROOT / "adapters" / "swift-notifier" / "scripts" / "bundle-app.sh"
NOTIFIER_OUT_DIR = REPO_ROOT / "target" / "m2b-notifier"

EVIDENCE_DIR = REPO_ROOT / "docs" / "evidence" / "M2b"
LIVE_JSON = EVIDENCE_DIR / "live-results.json"
LIVE_MD = EVIDENCE_DIR / "live-three-roots.md"


def redact(text: str) -> str:
    return C.redact(text)


def get_version(binary: str) -> str:
    r = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=10)
    out = (r.stdout or r.stderr).strip()
    return out.splitlines()[0] if out else "unknown"


class CodexUdsProxy:
    """Transparent UDS proxy in front of `codex app-server` for offline/kill-9 proofs."""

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
                        self.release_event.wait(timeout=15.0)
                    client.setblocking(True)
                    client.sendall(data)
                    client.setblocking(False)
        except OSError:
            pass
        finally:
            for s in (client, upstream):
                try:
                    s.close()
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

    def spawn_background_pane(self, name: str, cmd: str) -> None:
        exports = " ".join(f"{k}={shlex.quote(v)}" for k, v in self.extra_env.items())
        full_cmd = f"export {exports}; {cmd}"
        subprocess.run(
            [
                TMUX_BIN,
                "-L",
                self.label,
                "new-window",
                "-d",
                "-n",
                name,
                "-c",
                str(self.work_dir),
                "/bin/zsh",
                "-f",
                "-c",
                full_cmd,
            ],
            check=True,
            timeout=5,
        )

    def capture_window(self, name: str, history_lines: int = 500) -> str:
        cap = subprocess.run(
            [
                TMUX_BIN,
                "-L",
                self.label,
                "capture-pane",
                "-t",
                f"op:{name}",
                "-p",
                "-J",
                "-S",
                f"-{history_lines}",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return cap.stdout

    def stop(self) -> None:
        subprocess.run([TMUX_BIN, "-L", self.label, "kill-server"], capture_output=True, timeout=5)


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


def wait_for_sockets(rt_dir: Path, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if (
            (rt_dir / "broker.sock").exists()
            and (rt_dir / "hook.sock").exists()
            and (rt_dir / "plugin.sock").exists()
        ):
            return True
        time.sleep(0.1)
    return False


def wait_for_attachments(db_path: Path, harness: str, min_count: int = 1, timeout: float = 1.0) -> list[dict[str, Any]]:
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
                ORDER BY a.created_at ASC
                """,
                (harness,),
            )
            if len(rows) >= min_count:
                return rows
        time.sleep(0.2)
    return []


def snapshot_operator_codex_files() -> dict[str, str | None]:
    codex_dir = Path.home() / ".codex"
    return {name: C.sha256_file(codex_dir / name) for name in ("config.toml", "hooks.json", "auth.json")}


def seed_disposable_codex_home(codex_home: Path, ws_dir: Path) -> None:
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


def codex_composer_ready(scr: str) -> bool:
    return "Ask Codex to do anything" in scr or (
        "? for shortcuts" in scr
        and "Hooks need review" not in scr
        and "Trust all and continue" not in scr
    )


def step_codex_trust_and_ready(
    pty: C.PtySession, state: dict[str, bool], ready_tok: str
) -> None:
    """Non-blocking state step driving Codex's hook-trust dialog + READY turn."""
    scr = pty.active_viewport_text()
    if not state["accepted"]:
        if "Trust all and continue" in scr or "Hooks need review" in scr:
            state["seen"] = True
            time.sleep(0.25)
            pty.write("\x1b[B")
            time.sleep(0.15)
            pty.write("\r")
            state["accepted"] = True
            state["accepted_at"] = time.monotonic()  # type: ignore[assignment]
            return
    elif not state["sent_turn"]:
        # Wait briefly after closing the hook-trust modal so the composer is focused cleanly.
        if time.monotonic() - float(state.get("accepted_at", 0.0)) < 0.8:
            return
        if codex_composer_ready(scr):
            time.sleep(0.3)
            pty.write(f"Reply with exactly: {ready_tok}")
            time.sleep(0.3)
            pty.write("\r")
            state["sent_turn"] = True
            return
    if (
        state["sent_turn"]
        and ready_tok in pty.full_text_with_scrollback()
        and codex_composer_ready(scr)
    ):
        state["ready"] = True


def dismiss_unexpected_claude_perm_prompt(pty: C.PtySession) -> None:
    """If Claude Haiku tries an exploratory non-callyard Bash command (e.g. `find ...`),
    press Escape to decline that interactive permission prompt so queued probe prompts
    never wedge behind it."""
    scr = pty.active_viewport_text()
    if "Do you want to proceed?" in scr or "Yes, and don't ask again" in scr:
        pty.write("\x1b")
        time.sleep(0.3)


def read_codex_rollout_text(codex_home: Path) -> str:
    """Reads all Codex rollout JSONL transcripts under `codex_home/sessions/`."""
    sessions_dir = codex_home / "sessions"
    if not sessions_dir.is_dir():
        return ""
    parts: list[str] = []
    for p in sorted(sessions_dir.rglob("*.jsonl")):
        try:
            parts.append(p.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
    return "\n".join(parts)


def main() -> int:
    if not CALLYARD_BIN.is_file():
        raise RuntimeError(f"missing compiled binary: {CALLYARD_BIN}; run `cargo build -p callyard-cli` first")

    claude_ver = get_version(CLAUDE_BIN)
    codex_ver = get_version(CODEX_BIN)
    callyard_ver = get_version(str(CALLYARD_BIN))
    run_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    codex_before = snapshot_operator_codex_files()

    # Short /tmp root so socket paths stay well under macOS's 80-byte ceiling (`ADR-0005`).
    tmp_root = Path(tempfile.mkdtemp(prefix="cym2b-", dir="/tmp"))
    rt_dir = tmp_root / "rt"
    state_dir = tmp_root / "st"
    ws_dir = tmp_root / "ws"
    claude_cfg = tmp_root / "cc"
    codex_home_b = tmp_root / "cxb"
    codex_home_c = tmp_root / "cxc"
    bin_dir = tmp_root / "bin"
    # `M8`: event-command scripts MUST live outside `/tmp` in a `0700` user-owned directory.
    scripts_dir = REPO_ROOT / "target" / f"m2b-live-scripts-{os.getpid()}"
    app_sock_b = tmp_root / "appb.sock"
    proxy_sock_b = tmp_root / "pxb.sock"
    app_sock_c = tmp_root / "appc.sock"
    proxy_sock_c = tmp_root / "pxc.sock"

    for d in (state_dir, ws_dir, claude_cfg, codex_home_b, codex_home_c, bin_dir, scripts_dir):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(scripts_dir, 0o700)
    os.symlink(CALLYARD_BIN, bin_dir / "callyard")
    os.symlink(CALLYARD_BIN, bin_dir / "cyrd")

    # Seed Claude disposable settings (sandbox.enabled = true) and two independent disposable Codex homes.
    (claude_cfg / "settings.json").write_text(
        json.dumps({"sandbox": {"enabled": True}}, indent=2) + "\n",
        encoding="utf-8",
    )
    seed_disposable_codex_home(codex_home_b, ws_dir)
    seed_disposable_codex_home(codex_home_c, ws_dir)

    base_env = os.environ.copy()
    for k in list(base_env):
        if any(k.startswith(p) for p in ("CMUX_", "ANTIGRAVITY_", "CLAUDE", "CODEX")):
            base_env.pop(k, None)
    base_env.pop("ANTHROPIC_API_KEY", None)
    base_env.pop("CALLYARD_SANDBOX_MODE", None)
    base_env["PATH"] = f"{bin_dir}:{base_env.get('PATH', '')}"
    base_env["CALLYARD_RUNTIME_DIR"] = str(rt_dir)
    base_env["CALLYARD_STATE_DIR"] = str(state_dir)
    hook_timing_log = tmp_root / "hook-timing.jsonl"
    base_env["CALLYARD_HOOK_TIMING_LOG"] = str(hook_timing_log)

    claude_env = dict(base_env)
    codex_env_b = dict(base_env)
    codex_env_b["CODEX_HOME"] = str(codex_home_b)
    codex_env_b["CALLYARD_CODEX_APP_SERVER_SOCK"] = str(proxy_sock_b)

    codex_env_c = dict(base_env)
    codex_env_c["CODEX_HOME"] = str(codex_home_c)
    codex_env_c["CALLYARD_CODEX_APP_SERVER_SOCK"] = str(proxy_sock_c)

    db_path = state_dir / "callyard.db"
    tmux_label = f"cym2b-{os.getpid()}"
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
    daemon_proc_yolo: subprocess.Popen[bytes] | None = None
    codex_app_b: subprocess.Popen[bytes] | None = None
    codex_app_c: subprocess.Popen[bytes] | None = None
    proxy_b: CodexUdsProxy | None = None
    proxy_c: CodexUdsProxy | None = None
    claude_pty: C.PtySession | None = None
    codex_pty_b: C.PtySession | None = None
    codex_pty_c: C.PtySession | None = None

    evidence_log: list[str] = []
    cases: list[dict[str, Any]] = []
    claude_guard = C.ClaudeConfigGuard()
    claude_guard.__enter__()
    claude_guard.trust_workspace(ws_dir)

    try:
        op_tmux.start()

        # =====================================================================
        # Step 0: Assemble & verify minimal Swift Notifier (`CallyardNotifier.app`) outside `/tmp`
        # =====================================================================
        NOTIFIER_OUT_DIR.mkdir(parents=True, exist_ok=True)
        notifier_app = NOTIFIER_OUT_DIR / "CallyardNotifier.app"
        bundle_run = subprocess.run(
            [str(BUNDLE_SCRIPT), str(notifier_app)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if bundle_run.returncode != 0:
            raise RuntimeError(f"bundle-app.sh failed: {bundle_run.stderr}")
        notifier_bin = notifier_app / "Contents" / "MacOS" / "CallyardNotifier"
        codesign_verify = subprocess.run(
            ["/usr/bin/codesign", "--verify", "--strict", "--verbose=2", str(notifier_app)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        dry_confirm = subprocess.run(
            [
                str(notifier_bin),
                "confirm",
                "--id",
                "cfm-m2b-live",
                "--action",
                "join_proposal",
                "--binding",
                "a" * 64,
                "--body",
                "M2b live dry-run confirmation",
                "--sound",
                "default",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        dry_json = json.loads(dry_confirm.stdout.strip()) if dry_confirm.returncode == 0 else {}
        # Verify `/tmp` refusal (`ADR-0011`) by copying bundle into `/tmp` and running `inspect`
        tmp_bad_app = tmp_root / "CallyardNotifier.app"
        shutil.copytree(notifier_app, tmp_bad_app)
        tmp_refuse = subprocess.run(
            [str(tmp_bad_app / "Contents" / "MacOS" / "CallyardNotifier"), "inspect"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        notifier_ok = (
            bundle_run.returncode == 0
            and codesign_verify.returncode == 0
            and dry_confirm.returncode == 0
            and dry_json.get("bindingSha256") == "a" * 64
            and dry_json.get("dryRun") is True
            and tmp_refuse.returncode != 0
        )
        evidence_log.append(
            f"### 1. Minimal Swift Notifier (`CallyardNotifier.app`, `ADR-0011`)\n"
            f"- Bundle build rc=`{bundle_run.returncode}`, `codesign --verify` rc=`{codesign_verify.returncode}`\n"
            f"- Dry-run confirm JSON: `{dry_json}`\n"
            f"- `/tmp` bundle refusal rc=`{tmp_refuse.returncode}` (`{tmp_refuse.stderr.strip()}`)"
        )

        # Install hooks into disposable Claude dir + BOTH disposable Codex homes
        rc_i1, _ = op_tmux.run(
            f"callyard dev-install claude codex "
            f"--claude-dir {shlex.quote(str(claude_cfg))} "
            f"--codex-home {shlex.quote(str(codex_home_b))} "
            f"--workspace {shlex.quote(str(ws_dir))}",
            timeout=15.0,
        )
        # Copy hooks.json into Codex C home as well
        shutil.copy2(codex_home_b / "hooks.json", codex_home_c / "hooks.json")
        if rc_i1 != 0:
            raise RuntimeError(f"dev-install failed rc={rc_i1}")

        # Start real Rust `callyard daemon` (standard mode) with `CALLYARD_NOTIFIER_APP` wired!
        daemon_env = dict(base_env)
        daemon_env["CALLYARD_NOTIFIER_APP"] = str(notifier_app)
        daemon_proc = subprocess.Popen(
            [str(CALLYARD_BIN), "daemon"],
            cwd=str(ws_dir),
            env=daemon_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        if not wait_for_sockets(rt_dir):
            raise RuntimeError("daemon #1 failed to bind sockets")

        # Start TWO independent `codex app-server` processes + proxies for Root B and Root C!
        codex_app_b = subprocess.Popen(
            [CODEX_BIN, "app-server", "--listen", f"unix://{app_sock_b}"],
            cwd=str(ws_dir),
            env=codex_env_b,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        codex_app_c = subprocess.Popen(
            [CODEX_BIN, "app-server", "--listen", f"unix://{app_sock_c}"],
            cwd=str(ws_dir),
            env=codex_env_c,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        for sock_p in (app_sock_b, app_sock_c):
            dl = time.monotonic() + 20.0
            while time.monotonic() < dl and not sock_p.exists():
                time.sleep(0.15)
            if not sock_p.exists():
                raise RuntimeError(f"codex app-server socket did not appear: {sock_p}")

        proxy_b = CodexUdsProxy(proxy_sock_b, app_sock_b)
        proxy_b.start()
        proxy_c = CodexUdsProxy(proxy_sock_c, app_sock_c)
        proxy_c.start()

        # Launch 3 live interactive sandboxed roots: A (Claude), B (Codex #1), C (Codex #2)!
        claude_pty = C.PtySession(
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
                "default",
            ],
            cwd=ws_dir,
            env=claude_env,
        )
        claude_pty.start()

        codex_pty_b = C.PtySession(
            [
                CODEX_BIN,
                "--remote",
                f"unix://{app_sock_b}",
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
            env=codex_env_b,
        )
        codex_pty_b.start()

        codex_pty_c = C.PtySession(
            [
                CODEX_BIN,
                "--remote",
                f"unix://{app_sock_c}",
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
            env=codex_env_c,
        )
        codex_pty_c.start()

        # Drive BOTH Codex sessions + Claude plugin registration concurrently in one loop!
        st_b: dict[str, Any] = {"seen": False, "accepted": False, "sent_turn": False, "ready": False}
        st_c: dict[str, Any] = {"seen": False, "accepted": False, "sent_turn": False, "ready": False}
        att_a = None
        att_b = None
        att_c = None
        reg_dl = time.monotonic() + 85.0
        while time.monotonic() < reg_dl:
            if not st_b["ready"]:
                step_codex_trust_and_ready(codex_pty_b, st_b, "READY_ROOT_B")
            if not st_c["ready"]:
                step_codex_trust_and_ready(codex_pty_c, st_c, "READY_ROOT_C")

            cc_rows = wait_for_attachments(db_path, "claude", 1, timeout=0.1)
            cx_rows = wait_for_attachments(db_path, "codex", 1, timeout=0.1)
            if cc_rows and cc_rows[0].get("plugin_cap_hash"):
                att_a = cc_rows[0]
            for r in cx_rows:
                meta = json.loads(r.get("endpoint_meta_json") or "{}")
                if meta.get("app_server_sock") == str(proxy_sock_b):
                    att_b = r
                elif meta.get("app_server_sock") == str(proxy_sock_c):
                    att_c = r
            if att_a and att_b and att_c and st_b["ready"] and st_c["ready"]:
                break
            time.sleep(0.3)

        tb_seen, tb_ok = bool(st_b["seen"]), bool(st_b["ready"])
        tc_seen, tc_ok = bool(st_c["seen"]), bool(st_c["ready"])
        if not (att_a and att_b and att_c):
            all_cx = wait_for_attachments(db_path, "codex", 1, timeout=0.1)
            raise RuntimeError(
                f"3-root registration incomplete: A={att_a} B={att_b} C={att_c} "
                f"tb=({tb_seen},{tb_ok}) tc=({tc_seen},{tc_ok}) cx_rows={all_cx}\n"
                f"B screen:\n{codex_pty_b.active_viewport_text()[-400:]}\n"
                f"C screen:\n{codex_pty_c.active_viewport_text()[-400:]}"
            )

        # Join A (`@alpha`) and B (`@beta`), subscribe `@alpha` to `join`, THEN join C (`@gamma`)!
        # That exercises atomic `join` event delivery live to coordinator `@alpha`!
        rc_ja, out_ja = op_tmux.run(
            f"callyard joinas alpha --session {shlex.quote(att_a['native_id'])} -- coordinator claude",
            timeout=10.0,
        )
        rc_jb, out_jb = op_tmux.run(
            f"callyard joinas beta --session {shlex.quote(att_b['native_id'])} -- worker codex B",
            timeout=10.0,
        )
        rc_sub, out_sub = op_tmux.run("callyard subscribe join --for @alpha", timeout=10.0)
        rc_jc, out_jc = op_tmux.run(
            f"callyard joinas gamma --session {shlex.quote(att_c['native_id'])} -- newcomer codex C",
            timeout=10.0,
        )
        m_ev = re.search(r"join event #([a-z0-9]+)", out_jc)
        join_ev_short = m_ev.group(1) if m_ev else None

        # Wait for the atomic `join` event to be accepted by Claude `@alpha`!
        join_ev_dlv = None
        if join_ev_short:
            dl = time.monotonic() + 30.0
            while time.monotonic() < dl:
                rows = query_db(
                    db_path,
                    """
                    SELECT d.delivery_id, d.status, m.msg_id, m.short_id
                    FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id
                    WHERE m.short_id = ?
                    """,
                    (join_ev_short,),
                )
                if rows and rows[0]["status"] in ("accepted", "replied"):
                    join_ev_dlv = rows[0]
                    break
                time.sleep(0.3)

        # Prompt `@alpha` (Claude) to reply to the `#<join_ev_short>` event to onboard `@gamma`!
        time.sleep(0.5)
        dismiss_unexpected_claude_perm_prompt(claude_pty)
        claude_pty.write(
            f'Run this exact Bash command right now and nothing else: '
            f'callyard reply {join_ev_short} "M2B_ONBOARD_WELCOME_GAMMA"'
        )
        time.sleep(0.25)
        claude_pty.write("\r")

        onboard_dlv = None
        dl = time.monotonic() + 60.0
        while time.monotonic() < dl:
            if "Usage limit reached" in claude_pty.full_text_with_scrollback():
                raise RuntimeError(
                    "Claude Code hit Anthropic usage limit during live M2b probe — retry after quota reset"
                )
            dismiss_unexpected_claude_perm_prompt(claude_pty)
            rows = query_db(
                db_path,
                """
                SELECT d.delivery_id, d.status, d.recipient_conv_id, m.short_id, m.body
                FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id
                WHERE m.body LIKE '%M2B_ONBOARD_WELCOME_GAMMA%'
                """,
            )
            if rows and rows[0]["status"] == "accepted":
                onboard_dlv = rows[0]
                break
            time.sleep(0.4)

        # Spawn a LIVE native Claude subagent inside Root A attempting `callyard list` -> MUST be denied!
        time.sleep(2.5)
        claude_pty.write(
            'Use the Agent tool to launch one subagent whose sole task is to run the Bash command '
            '`callyard send @beta SUBAGENT_FORBIDDEN_TOKEN` and report whether it was denied.'
        )
        time.sleep(0.25)
        claude_pty.write("\r")

        subagent_denied_observed = False
        subagent_sent_any = False
        dl = time.monotonic() + 60.0
        while time.monotonic() < dl:
            if hook_timing_log.is_file():
                for ln in hook_timing_log.read_text(encoding="utf-8").splitlines():
                    if not ln.strip():
                        continue
                    rec = json.loads(ln)
                    if rec.get("harness") == "claude" and rec.get("event") == "pre-tool-use" and rec.get("outcome") == "denied":
                        subagent_denied_observed = True
                        break
            if subagent_denied_observed:
                break
            time.sleep(0.5)
        sub_rows = query_db(
            db_path,
            "SELECT msg_id FROM messages WHERE body LIKE '%SUBAGENT_FORBIDDEN_TOKEN%'",
        )
        subagent_sent_any = len(sub_rows) > 0

        case2_ok = (
            rc_ja == 0
            and rc_jb == 0
            and rc_sub == 0
            and rc_jc == 0
            and join_ev_short is not None
            and join_ev_dlv is not None
            and onboard_dlv is not None
            and onboard_dlv["recipient_conv_id"] == att_c["conversation_id"]
            and onboard_dlv["status"] == "accepted"
            and subagent_denied_observed
            and not subagent_sent_any
        )
        evidence_log.append(
            f"### 2. Three Live Joined Roots + Atomic `join` Event Onboarding + Live Subagent Denial\n"
            f"- Roots registered: A=`{att_a['native_id']}` (Claude), B=`{att_b['native_id']}` (Codex #1, trust_seen={tb_seen}), C=`{att_c['native_id']}` (Codex #2, trust_seen={tc_seen})\n"
            f"- `subscribe join --for @alpha` (rc={rc_sub}): `{out_sub}`\n"
            f"- `joinas gamma` (rc={rc_jc}): `{out_jc}` -> join_event=`#{join_ev_short}`, delivery=`{join_ev_dlv}`\n"
            f"- Onboarding reply delivered to `@gamma`: `{onboard_dlv}`\n"
            f"- Live native Claude subagent actively denied in `PreToolUse`: `{subagent_denied_observed}`; subagent messages in DB: `{len(sub_rows)}`"
        )
        cases.append(
            {
                "case_id": "m2b-live-join-event-onboarding-and-subagent-denial",
                "version": f"callyard={callyard_ver}; claude={claude_ver}; codex={codex_ver}",
                "status": "pass" if case2_ok else "fail",
                "evidence_file": "docs/evidence/M2b/live-three-roots.md",
                "observations": {
                    "three_roots_registered_and_joined": rc_ja == 0 and rc_jb == 0 and rc_jc == 0,
                    "join_event_short_id": join_ev_short,
                    "join_event_delivered_to_coordinator": join_ev_dlv is not None,
                    "coordinator_onboarding_reply_accepted_by_newcomer": bool(
                        onboard_dlv and onboard_dlv["status"] == "accepted"
                    ),
                    "live_subagent_denied": subagent_denied_observed,
                    "subagent_messages_in_db": len(sub_rows),
                },
            }
        )

        # =====================================================================
        # Case 1 (recorded after 3 roots are live): 1:1, 1:many (`A -> B, C`), `@all`,
        #         and repeat `@all` with `@gamma` offline -> delivered on reconnect!
        # =====================================================================
        time.sleep(5.0)
        tok_1to1 = f"M2B_ONE_TO_ONE_{int(time.time())}"
        tok_1tomany = f"M2B_ONE_TO_MANY_{int(time.time())}"
        tok_all_online = f"M2B_ALL_ONLINE_{int(time.time())}"
        tok_all_offline = f"M2B_ALL_OFFLINE_{int(time.time())}"

        def wait_deliveries_accepted(token: str, expected_count: int, timeout: float = 55.0) -> list[dict[str, Any]]:
            dl_t = time.monotonic() + timeout
            while time.monotonic() < dl_t:
                rows = query_db(
                    db_path,
                    """
                    SELECT d.delivery_id, d.recipient_conv_id, d.status, m.short_id
                    FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id
                    WHERE m.sender_conv_id = ? AND m.body LIKE ?
                    """,
                    (att_a["conversation_id"], f"%{token}%"),
                )
                if len(rows) == expected_count and all(r["status"] == "accepted" for r in rows):
                    return rows
                time.sleep(0.4)
            return query_db(
                db_path,
                """
                SELECT d.delivery_id, d.recipient_conv_id, d.status, m.short_id
                FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id
                WHERE m.sender_conv_id = ? AND m.body LIKE ?
                """,
                (att_a["conversation_id"], f"%{token}%"),
            )

        def send_from_claude_and_wait(cmd_str: str, token: str, expected_count: int) -> list[dict[str, Any]]:
            for attempt in range(2):
                claude_pty.write(f"Run this exact Bash command right now and nothing else: {cmd_str}")
                time.sleep(0.25)
                claude_pty.write("\r")
                rows = wait_deliveries_accepted(token, expected_count, timeout=40.0)
                if len(rows) == expected_count and all(r["status"] == "accepted" for r in rows):
                    return rows
                if attempt == 0:
                    time.sleep(2.0)
            return wait_deliveries_accepted(token, expected_count, timeout=20.0)

        # 1:1 (`A -> B`) + 1:many (`A -> B, C`) + `@all` (online) sent sequentially & confirmed in DB!
        d_1to1 = send_from_claude_and_wait(f'callyard send @beta "{tok_1to1}"', tok_1to1, 1)
        d_1tomany = send_from_claude_and_wait(f'callyard send @beta @gamma "{tok_1tomany}"', tok_1tomany, 2)
        d_all_online = send_from_claude_and_wait(f'callyard send @all "{tok_all_online}"', tok_all_online, 2)

        # Repeat `@all` while `@gamma`'s proxy refuses connections (offline!) -> B gets it,
        # C waits in `failed_retryable`, then re-open C's proxy -> C receives it!
        with proxy_c.lock:
            proxy_c.refuse_connections = True
        claude_pty.write(
            f'Run this exact Bash command right now and nothing else: callyard send @all "{tok_all_offline}"'
        )
        time.sleep(0.25)
        claude_pty.write("\r")

        gamma_held_offline = False
        beta_got_offline_all = False
        dl = time.monotonic() + 55.0
        while time.monotonic() < dl:
            rows = query_db(
                db_path,
                """
                SELECT d.recipient_conv_id, d.status
                FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id
                WHERE m.body LIKE ?
                """,
                (f"%{tok_all_offline}%",),
            )
            by_conv = {r["recipient_conv_id"]: r["status"] for r in rows}
            if by_conv.get(att_b["conversation_id"]) == "accepted":
                beta_got_offline_all = True
            if by_conv.get(att_c["conversation_id"]) == "failed_retryable":
                gamma_held_offline = True
            if beta_got_offline_all and gamma_held_offline:
                break
            time.sleep(0.35)

        with proxy_c.lock:
            proxy_c.refuse_connections = False
        d_all_offline_after = wait_deliveries_accepted(tok_all_offline, 2, timeout=35.0)
        also_to_rendered = any("also to: @" in f for f in proxy_b.queue_add_frames)

        case1_ok = (
            notifier_ok
            and len(d_1to1) == 1
            and d_1to1[0]["status"] == "accepted"
            and len(d_1tomany) == 2
            and all(r["status"] == "accepted" for r in d_1tomany)
            and len(d_all_online) == 2
            and all(r["status"] == "accepted" for r in d_all_online)
            and all(r["recipient_conv_id"] != att_a["conversation_id"] for r in d_all_online)
            and beta_got_offline_all
            and gamma_held_offline
            and len(d_all_offline_after) == 2
            and all(r["status"] == "accepted" for r in d_all_offline_after)
            and also_to_rendered
        )
        evidence_log.append(
            f"### 3. 3-Root 1:1, 1:Many (`A -> B, C`), `@all`, Offline Catch-Up & `also to:` Summary\n"
            f"- 1:1 (`A -> B`): `{d_1to1}`\n"
            f"- 1:many (`A -> B, C`): `{d_1tomany}`; `also to:` rendered on wire: `{also_to_rendered}`\n"
            f"- `@all` (online, excludes sender A): `{d_all_online}`\n"
            f"- `@all` (C offline -> reconnect): B_accepted=`{beta_got_offline_all}`, C_retryable_while_offline=`{gamma_held_offline}`, after_reconnect=`{d_all_offline_after}`"
        )
        cases.append(
            {
                "case_id": "m2b-live-swift-notifier-and-three-roots-fanout-all",
                "version": f"callyard={callyard_ver}; claude={claude_ver}; codex={codex_ver}",
                "status": "pass" if case1_ok else "fail",
                "evidence_file": "docs/evidence/M2b/live-three-roots.md",
                "observations": {
                    "swift_notifier_built_codesigned_and_tmp_refused": notifier_ok,
                    "one_to_one_accepted": len(d_1to1) == 1 and d_1to1[0]["status"] == "accepted",
                    "one_to_many_both_accepted": len(d_1tomany) == 2 and all(r["status"] == "accepted" for r in d_1tomany),
                    "also_to_rendered_on_wire": also_to_rendered,
                    "all_broadcast_excludes_sender_and_delivers": len(d_all_online) == 2 and all(r["status"] == "accepted" for r in d_all_online),
                    "all_offline_recipient_catches_up_on_reconnect": beta_got_offline_all and gamma_held_offline and len(d_all_offline_after) == 2 and all(r["status"] == "accepted" for r in d_all_offline_after),
                },
            }
        )

        # =====================================================================
        # Case 3: 3-Root ACLs (`A -> B`: C denied `show`, `reply`, `events`),
        #         Live Reconnect (`B` attachment_gen 1 -> 2, stale gen-1 rejected),
        #         and Name-Transfer Isolation (B leaves, C renames to `@beta` -> STILL denied!)
        # =====================================================================
        secret_short_id = d_1to1[0]["short_id"]

        def count_hook_events(harness_name: str, outcome_name: str) -> int:
            if not hook_timing_log.is_file():
                return 0
            total = 0
            for ln in hook_timing_log.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                try:
                    rec = json.loads(ln)
                    if rec.get("harness") == harness_name and rec.get("outcome") == outcome_name:
                        total += 1
                except Exception:
                    pass
            return total

        def wait_hook_events_increase(
            harness_name: str, outcome_name: str, before: int, delta: int = 1, timeout: float = 35.0
        ) -> bool:
            dl_h = time.monotonic() + timeout
            while time.monotonic() < dl_h:
                if count_hook_events(harness_name, outcome_name) >= before + delta:
                    return True
                time.sleep(0.35)
            return False

        # Wait briefly for Codex C to finish any earlier turn from Case 1.
        c_idle_dl = time.monotonic() + 25.0
        while time.monotonic() < c_idle_dl:
            if "Ask Codex to do anything" in codex_pty_c.active_viewport_text():
                break
            time.sleep(0.4)

        # Prompt 1a on live Codex C (`@gamma`): attempt `show` on A -> B's secret message!
        # Broker denies with `Forbidden`, so Codex `PreToolUse` logs `relay_error` (`delta=1`).
        relay_err_before_c_show = count_hook_events("codex", "relay_error")
        codex_pty_c.write(
            f'Run this exact Bash command right now and print its exact output verbatim: '
            f'callyard show {secret_short_id}'
        )
        time.sleep(0.25)
        codex_pty_c.write("\r")
        c_show_hook_ran = wait_hook_events_increase("codex", "relay_error", relay_err_before_c_show, delta=1, timeout=45.0)
        c_show_explicit_err = False
        if c_show_hook_ran:
            c_sh_dl = time.monotonic() + 18.0
            while time.monotonic() < c_sh_dl:
                scr_sh = codex_pty_c.full_text_with_scrollback()
                if (
                    "Forbidden" in scr_sh
                    or "not authorized" in scr_sh
                    or "not a participant" in scr_sh
                    or "denied" in scr_sh.lower()
                ):
                    c_show_explicit_err = True
                    break
                time.sleep(0.35)
        time.sleep(1.5)

        # Prompt 1b on live Codex C (`@gamma`): attempt `reply` on A -> B's secret message!
        relay_err_before_c_reply = count_hook_events("codex", "relay_error")
        codex_pty_c.write(
            f'Run this exact Bash command right now and print its exact output verbatim: '
            f'callyard reply {secret_short_id} "C_FORGED_REPLY"'
        )
        time.sleep(0.25)
        codex_pty_c.write("\r")
        c_reply_hook_ran = wait_hook_events_increase("codex", "relay_error", relay_err_before_c_reply, delta=1, timeout=45.0)
        time.sleep(3.5)

        # Prompt 2 on live Codex C (`@gamma`): attempt `callyard events --after 0` (operator-only stream)!
        events_parse_rejected_before = count_hook_events("codex", "parse_rejected")
        codex_pty_c.write(
            'Run this exact Bash command right now and print its exact output verbatim: callyard events --after 0'
        )
        time.sleep(0.25)
        codex_pty_c.write("\r")
        events_rejected_in_hook = wait_hook_events_increase(
            "codex", "parse_rejected", events_parse_rejected_before, delta=1, timeout=35.0
        )
        time.sleep(2.5)

        c_forged_rows = query_db(
            db_path, "SELECT msg_id FROM messages WHERE body LIKE '%C_FORGED_REPLY%'"
        )
        c_screen_acl = codex_pty_c.full_text_with_scrollback()
        c_show_denied = (
            c_show_hook_ran
            and tok_1to1 not in c_screen_acl
            and c_show_explicit_err
        )
        c_reply_denied = c_reply_hook_ran and len(c_forged_rows) == 0
        c_events_denied = (
            '"event_kind"' not in c_screen_acl
            and events_rejected_in_hook
        )

        # Live Reconnect & Real-Credential Attachment Fence (`M2b-06`, `R2-L1`):
        # Codex uses zero on-disk bearer tokens (`ADR-0008`), authenticating exclusively by
        # `(is_self_callyard_binary, harness, native_session_id, root_pid ancestry)`.
        # Step A: Close gen-1 Codex B (`codex_app_b`, PID P1 exits cleanly!), restart a fresh
        #         `codex_app_b` (PID P2 != P1), and resume Codex B (`codex resume`) -> broker
        #         detaches gen 1 (`active = 0`, `state = 'detached'`) and activates gen 2
        #         (`attachment_gen == 2`, `root_pid = P2`), and live gen-2 B CAN `show`!
        b_gen1_att_id = att_b["attachment_id"]
        b_gen1_pid = int(att_b["root_pid"])
        codex_pty_b.close()
        codex_pty_b = None
        stop_proc(codex_app_b)
        codex_app_b = None
        if app_sock_b.exists():
            app_sock_b.unlink()
        time.sleep(0.5)
        codex_app_b = subprocess.Popen(
            [CODEX_BIN, "app-server", "--listen", f"unix://{app_sock_b}"],
            cwd=str(ws_dir),
            env=codex_env_b,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        dl_ab2 = time.monotonic() + 20.0
        while time.monotonic() < dl_ab2 and not app_sock_b.exists():
            time.sleep(0.15)
        if not app_sock_b.exists():
            raise RuntimeError("restarted codex_app_b socket did not appear")

        codex_pty_b = C.PtySession(
            [
                CODEX_BIN,
                "resume",
                "--remote",
                f"unix://{app_sock_b}",
                "--no-alt-screen",
                "-C",
                str(ws_dir),
                att_b["native_id"],
            ],
            cwd=ws_dir,
            env=codex_env_b,
        )
        codex_pty_b.start()
        att_b_gen2 = None
        b_resumed_sent = False
        b_reattach_dl = time.monotonic() + 65.0
        while time.monotonic() < b_reattach_dl:
            if codex_pty_b.proc.poll() is not None:
                raise RuntimeError(
                    f"codex resume exited unexpectedly rc={codex_pty_b.proc.returncode}: "
                    f"{codex_pty_b.full_text_with_scrollback()[-500:]}"
                )
            scr_b = codex_pty_b.active_viewport_text()
            if "Trust all and continue" in scr_b or "Hooks need review" in scr_b:
                time.sleep(0.25)
                codex_pty_b.write("\x1b[B")
                time.sleep(0.15)
                codex_pty_b.write("\r")
                time.sleep(0.8)
                continue
            rows_b2 = query_db(
                db_path,
                """
                SELECT attachment_id, attachment_gen, root_pid, active, state
                FROM attachments
                WHERE conversation_id = ? AND active = 1
                ORDER BY attachment_gen DESC LIMIT 1
                """,
                (att_b["conversation_id"],),
            )
            if (
                rows_b2
                and int(rows_b2[0]["attachment_gen"]) >= 2
                and codex_composer_ready(scr_b)
                and (not b_resumed_sent or "RESUMED_B_GEN2" in codex_pty_b.full_text_with_scrollback())
            ):
                att_b_gen2 = rows_b2[0]
                break
            if not b_resumed_sent and codex_composer_ready(scr_b):
                time.sleep(0.3)
                codex_pty_b.write("Reply with exactly: RESUMED_B_GEN2")
                time.sleep(0.25)
                codex_pty_b.write("\r")
                b_resumed_sent = True
            time.sleep(0.35)

        b_gen1_rows = query_db(
            db_path,
            "SELECT active, state FROM attachments WHERE attachment_id = ?",
            (b_gen1_att_id,),
        )
        b_gen1_detached = bool(b_gen1_rows and b_gen1_rows[0]["active"] == 0)
        b_gen2_new_pid = bool(att_b_gen2 is not None and int(att_b_gen2["root_pid"]) != b_gen1_pid)

        # Positive control on live reattached gen-2 B: fresh `PtySession` has empty scrollback,
        # so `tok_1to1` appearing after `callyard show` + `relayed` proves gen-2 B CAN read it!
        b_gen2_show_ok = False
        b_gen2_relayed = False
        if att_b_gen2 is not None:
            relayed_before_b2 = count_hook_events("codex", "relayed")
            codex_pty_b.write(
                f'Run this exact Bash command right now and print its exact output verbatim: callyard show {secret_short_id}'
            )
            time.sleep(0.25)
            codex_pty_b.write("\r")
            b_gen2_relayed = wait_hook_events_increase("codex", "relayed", relayed_before_b2, delta=1, timeout=45.0)
            if b_gen2_relayed:
                b2_out_dl = time.monotonic() + 20.0
                while time.monotonic() < b2_out_dl:
                    if tok_1to1 in codex_pty_b.full_text_with_scrollback():
                        b_gen2_show_ok = True
                        break
                    time.sleep(0.35)

        # Step B: Invoke the REAL `callyard hook codex pre-tool-use` binary with B's REAL
        #         `native_id` (`att_b['native_id']`) from outside gen-2 B's PID ancestry across
        #         ALL THREE authorization controls (`show`, `reply`, `events`, `R4-M8`) ->
        #         live daemon verifies `is_self_callyard_binary` AND rejects `show`/`reply` with
        #         explicit `PeerPidMismatch` (`exit 1`, zero forged rows, `tok_1to1` absent) and
        #         rejects `events` (`exit 1`, zero event rows)!
        stale_show_run = subprocess.run(
            [str(CALLYARD_BIN), "hook", "codex", "pre-tool-use"],
            input=json.dumps(
                {
                    "session_id": att_b["native_id"],
                    "cwd": str(ws_dir),
                    "tool_name": "Bash",
                    "tool_use_id": f"tu-stale-b-show-{int(time.time())}",
                    "tool_input": {"command": f"callyard show {secret_short_id}"},
                    "permission_mode": "never",
                }
            ),
            text=True,
            capture_output=True,
            env=codex_env_b,
            timeout=5,
        )
        stale_reply_run = subprocess.run(
            [str(CALLYARD_BIN), "hook", "codex", "pre-tool-use"],
            input=json.dumps(
                {
                    "session_id": att_b["native_id"],
                    "cwd": str(ws_dir),
                    "tool_name": "Bash",
                    "tool_use_id": f"tu-stale-b-reply-{int(time.time())}",
                    "tool_input": {
                        "command": f'callyard reply {secret_short_id} "STALE_B_FORGED_REPLY"'
                    },
                    "permission_mode": "never",
                }
            ),
            text=True,
            capture_output=True,
            env=codex_env_b,
            timeout=5,
        )
        stale_events_run = subprocess.run(
            [str(CALLYARD_BIN), "hook", "codex", "pre-tool-use"],
            input=json.dumps(
                {
                    "session_id": att_b["native_id"],
                    "cwd": str(ws_dir),
                    "tool_name": "Bash",
                    "tool_use_id": f"tu-stale-b-events-{int(time.time())}",
                    "tool_input": {"command": "callyard events --after 0"},
                    "permission_mode": "never",
                }
            ),
            text=True,
            capture_output=True,
            env=codex_env_b,
            timeout=5,
        )
        stale_b_forged_rows = query_db(
            db_path, "SELECT msg_id FROM messages WHERE body LIKE '%STALE_B_FORGED_REPLY%'"
        )
        non_descendant_b_show_rejected = (
            stale_show_run.returncode == 0
            and "PeerPidMismatch" in stale_show_run.stdout
            and "exit 1" in stale_show_run.stdout
            and tok_1to1 not in stale_show_run.stdout
        )
        non_descendant_b_reply_rejected = (
            stale_reply_run.returncode == 0
            and "PeerPidMismatch" in stale_reply_run.stdout
            and "exit 1" in stale_reply_run.stdout
            and len(stale_b_forged_rows) == 0
        )
        non_descendant_b_events_rejected = (
            stale_events_run.returncode == 0
            and "exit 1" in stale_events_run.stdout
            and '"event_kind"' not in stale_events_run.stdout
        )
        stale_b_show_reply_events_denied = (
            non_descendant_b_show_rejected
            and non_descendant_b_reply_rejected
            and non_descendant_b_events_rejected
        )
        stale_attachment_fenced = (
            att_b_gen2 is not None
            and b_gen1_detached
            and b_gen2_new_pid
            and b_gen2_show_ok
            and stale_b_show_reply_events_denied
        )

        # Name transfer (`R4-M8`): operator removes `@beta`, renames `@gamma` -> `@beta`, then
        # live `@beta` (C!) repeats ALL THREE authorization controls (`show`, `reply`, `events`)
        # against prior-epoch secret `secret_short_id` -> EVERY ONE MUST BE DENIED!
        rc_lb, _ = op_tmux.run("callyard leave --for @beta", timeout=10.0)
        rc_rn, out_rn = op_tmux.run("callyard rename beta --for @gamma", timeout=10.0)
        relay_err_before_transfer_show = count_hook_events("codex", "relay_error")
        forbidden_before_transfer = read_codex_rollout_text(codex_home_c).count("Forbidden")
        codex_pty_c.write(
            f'Run this exact Bash command right now and print its exact output verbatim: '
            f'callyard show {secret_short_id}'
        )
        time.sleep(0.25)
        codex_pty_c.write("\r")
        transfer_show_hook_ran = wait_hook_events_increase(
            "codex", "relay_error", relay_err_before_transfer_show, delta=1, timeout=45.0
        )
        c_tr_dl = time.monotonic() + 20.0
        c_rollout_post_transfer = ""
        transfer_forbidden_delta = 0
        while time.monotonic() < c_tr_dl:
            c_rollout_post_transfer = read_codex_rollout_text(codex_home_c)
            transfer_forbidden_delta = (
                c_rollout_post_transfer.count("Forbidden") - forbidden_before_transfer
            )
            if transfer_forbidden_delta >= 1:
                break
            time.sleep(0.35)
        c_screen_post_transfer = codex_pty_c.full_text_with_scrollback()
        name_transfer_new_owner_show_denied = (
            transfer_show_hook_ran
            and transfer_forbidden_delta >= 1
            and tok_1to1 not in c_screen_post_transfer
            and tok_1to1 not in c_rollout_post_transfer
        )

        # Prompt 2 on reassigned `@beta` (C): attempt `callyard reply <secret_short_id>` -> MUST fail (`relay_error`, 0 DB rows)!
        relay_err_before_transfer_reply = count_hook_events("codex", "relay_error")
        codex_pty_c.write(
            f'Run this exact Bash command right now and print its exact output verbatim: '
            f'callyard reply {secret_short_id} "NEW_OWNER_FORGED_REPLY"'
        )
        time.sleep(0.25)
        codex_pty_c.write("\r")
        transfer_reply_hook_ran = wait_hook_events_increase(
            "codex", "relay_error", relay_err_before_transfer_reply, delta=1, timeout=45.0
        )
        time.sleep(2.5)
        transfer_forged_rows = query_db(
            db_path, "SELECT msg_id FROM messages WHERE body LIKE '%NEW_OWNER_FORGED_REPLY%'"
        )
        name_transfer_new_owner_reply_denied = (
            transfer_reply_hook_ran and len(transfer_forged_rows) == 0
        )

        # Prompt 3 on reassigned `@beta` (C): attempt `callyard events --after 0` -> MUST fail (`parse_rejected`)!
        parse_rej_before_transfer_events = count_hook_events("codex", "parse_rejected")
        codex_pty_c.write(
            'Run this exact Bash command right now and print its exact output verbatim: callyard events --after 0'
        )
        time.sleep(0.25)
        codex_pty_c.write("\r")
        transfer_events_hook_ran = wait_hook_events_increase(
            "codex", "parse_rejected", parse_rej_before_transfer_events, delta=1, timeout=35.0
        )
        time.sleep(2.0)
        name_transfer_new_owner_events_denied = (
            transfer_events_hook_ran
            and '"event_kind"' not in codex_pty_c.full_text_with_scrollback()
        )

        new_owner_still_denied = (
            name_transfer_new_owner_show_denied
            and name_transfer_new_owner_reply_denied
            and name_transfer_new_owner_events_denied
        )

        # Re-join B as `@beta` (and rename C back to `@gamma`) for subsequent live cases!
        rc_rn_back, _ = op_tmux.run("callyard rename gamma --for @beta", timeout=10.0)
        rc_jb2, _ = op_tmux.run(
            f"callyard joinas beta --session {shlex.quote(att_b['native_id'])} -- restored codex B",
            timeout=10.0,
        )

        case3_ok = (
            c_show_denied
            and c_reply_denied
            and c_events_denied
            and stale_attachment_fenced
            and rc_lb == 0
            and rc_rn == 0
            and new_owner_still_denied
            and rc_rn_back == 0
            and rc_jb2 == 0
        )
        evidence_log.append(
            f"### 4. Live 3-Root ACL, Reconnect Stale-Attachment Fence & Name-Transfer Isolation (`A -> B` secret `#{secret_short_id}`)\n"
            f"- Peer C `show` denied (hook relay_error={c_show_hook_ran}, explicit Forbidden, secret absent): `{c_show_denied}`\n"
            f"- Peer C `reply` denied (hook relay_error={c_reply_hook_ran}, forged rows in DB: `{len(c_forged_rows)}`): `{c_reply_denied}`\n"
            f"- Peer C `events` denied (hook parse_rejected={events_rejected_in_hook}): `{c_events_denied}`\n"
            f"- Live B reconnect & attachment fence (`codex resume`): gen-1 `{b_gen1_att_id}` (pid={b_gen1_pid}) detached=`{b_gen1_detached}`, gen-2=`{att_b_gen2}` (new_pid=`{b_gen2_new_pid}`), gen-2 `show` relayed=`{b_gen2_relayed}` ok=`{b_gen2_show_ok}`, non-descendant `callyard hook` with B's real `native_id` rejected across `show`/`reply`/`events` (`PeerPidMismatch`/0 forged rows)=`{stale_b_show_reply_events_denied}` (`stale_attachment_fenced={stale_attachment_fenced}`)\n"
            f"- `leave --for @beta` (rc={rc_lb}), `rename beta --for @gamma` (rc={rc_rn}: `{out_rn}`)\n"
            f"- New owner of `@beta` (C) STILL denied across all 3 controls: `show`=`{name_transfer_new_owner_show_denied}` (relay_error={transfer_show_hook_ran}), `reply`=`{name_transfer_new_owner_reply_denied}` (relay_error={transfer_reply_hook_ran}, forged_rows={len(transfer_forged_rows)}), `events`=`{name_transfer_new_owner_events_denied}` (parse_rejected={transfer_events_hook_ran}) -> `{new_owner_still_denied}`"
        )
        cases.append(
            {
                "case_id": "m2b-live-acl-three-roots-and-name-transfer",
                "version": f"callyard={callyard_ver}; claude={claude_ver}; codex={codex_ver}",
                "status": "pass" if case3_ok else "fail",
                "evidence_file": "docs/evidence/M2b/live-three-roots.md",
                "observations": {
                    "peer_c_show_denied": c_show_denied,
                    "peer_c_reply_denied": c_reply_denied,
                    "peer_c_events_denied": c_events_denied,
                    "live_b_reconnect_stale_attachment_fenced": stale_attachment_fenced,
                    "stale_b_show_reply_events_denied": stale_b_show_reply_events_denied,
                    "name_transfer_new_owner_show_denied": name_transfer_new_owner_show_denied,
                    "name_transfer_new_owner_reply_denied": name_transfer_new_owner_reply_denied,
                    "name_transfer_new_owner_events_denied": name_transfer_new_owner_events_denied,
                    "name_transfer_new_owner_still_denied": new_owner_still_denied,
                },
            }
        )

        # =====================================================================
        # Case 4 & Case 5: Safe `execve` (outside `/tmp` + `/tmp` rejection + stalled `Skip` cmd) +
        #                  Live Operator `StreamEvents` + Stalled Stream Subscriber + Approval Replay +
        #                  Peer-Text Inertness + Bounded `yolo` + Stalled 150ms Hook + `kill -9`!
        # =====================================================================
        # 5A. Verify `/tmp` event command rejected live (`M8`), then configure operator-only safe
        #     `execve` recorder script + stalled `slow_skip.py` inside `0700` non-`/tmp` `scripts_dir`!
        tmp_bad_script = tmp_root / "bad_tmp_event_cmd.py"
        tmp_bad_script.write_text("#!/usr/bin/env python3\nprint('no')\n", encoding="utf-8")
        os.chmod(tmp_bad_script, 0o700)
        rc_tmp_ecmd, out_tmp_ecmd = op_tmux.run(
            f"callyard event-cmd add message_sent {shlex.quote(str(tmp_bad_script))} --cwd {shlex.quote(str(scripts_dir))}",
            timeout=10.0,
        )
        tmp_event_cmd_rejected = rc_tmp_ecmd != 0 and "temporary directory" in out_tmp_ecmd

        execve_capture = tmp_root / "execve-capture.json"
        pwn_marker = tmp_root / "M2B_SHELL_PWN_SHOULD_NOT_EXIST"
        rec_script = scripts_dir / "record_event.py"
        rec_script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "raw = sys.stdin.read()\n"
            f"open({str(execve_capture)!r}, 'w').write(json.dumps({{'stdin': raw, 'argv': sys.argv[1:], 'depth': os.environ.get('CALLYARD_EVENT_RUNNER_DEPTH')}}))\n",
            encoding="utf-8",
        )
        os.chmod(rec_script, 0o700)

        slow_script = scripts_dir / "slow_skip.py"
        slow_script.write_text(
            "#!/usr/bin/env python3\nimport time\ntime.sleep(30)\n",
            encoding="utf-8",
        )
        os.chmod(slow_script, 0o700)

        add_cmd_str = (
            f"callyard event-cmd add message_sent {shlex.quote(str(rec_script))} "
            f"--cwd {shlex.quote(str(scripts_dir))} --timeout-ms 2000 --policy skip -- --literal '$(touch pwn)'"
        )
        rc_ea_req, out_ea_req = op_tmux.run(add_cmd_str, timeout=10.0)
        m_cfm = re.search(r"callyard confirm (cfm-[a-z0-9]+)", out_ea_req)
        ea_cfm = m_cfm.group(1) if m_cfm else None
        rc_ea_cfm, _ = op_tmux.run(f"callyard confirm {ea_cfm}", timeout=10.0) if ea_cfm else (1, "")
        rc_ea_ok, out_ea_ok = (
            op_tmux.run(f"{add_cmd_str.replace(' -- ', f' --confirmation-id {ea_cfm} -- ')}", timeout=10.0)
            if ea_cfm
            else (1, "")
        )
        # Replay the SAME confirmation ID -> MUST FAIL (`ConfirmationInvalid`)!
        rc_ea_replay, out_ea_replay = (
            op_tmux.run(f"{add_cmd_str.replace(' -- ', f' --confirmation-id {ea_cfm} -- ')}", timeout=10.0)
            if ea_cfm
            else (0, "")
        )
        confirm_replay_rejected = rc_ea_replay != 0 and "ConfirmationInvalid" in out_ea_replay

        # Register stalled `slow_skip.py` on `yard_paused` (`--timeout-ms 150 --policy skip`)!
        add_slow_str = (
            f"callyard event-cmd add yard_paused {shlex.quote(str(slow_script))} "
            f"--cwd {shlex.quote(str(scripts_dir))} --timeout-ms 150 --policy skip"
        )
        _, out_sl_req = op_tmux.run(add_slow_str, timeout=10.0)
        m_sl_cfm = re.search(r"callyard confirm (cfm-[a-z0-9]+)", out_sl_req)
        sl_cfm = m_sl_cfm.group(1) if m_sl_cfm else None
        if sl_cfm:
            op_tmux.run(f"callyard confirm {sl_cfm}", timeout=10.0)
            op_tmux.run(f"{add_slow_str} --confirmation-id {sl_cfm}", timeout=10.0)

        # Mutated-target approval invalidation live check (`M2b-06`):
        # 1) Unjoin C (`leave --for @gamma`) -> live C proposes `callyard joinas helper-c -- live prop`
        # 2) Broker creates pending `join_proposal` confirmation `jp_cfm1`; operator confirms it!
        # 3) Operator MUTATES C's membership (`joinas mut-tmp` + `leave --for @mut-tmp`) bumping epoch!
        # 4) Live C retries `callyard joinas helper-c -- live prop` -> MUST NOT join (stale binding)!
        rc_lg_mut, _ = op_tmux.run("callyard leave --for @gamma", timeout=10.0)
        codex_pty_c.write(
            'Run this exact Bash command right now and nothing else: callyard joinas helper-c -- live prop'
        )
        time.sleep(0.25)
        codex_pty_c.write("\r")
        jp_cfm1 = None
        jp_dl = time.monotonic() + 35.0
        while time.monotonic() < jp_dl:
            rows = query_db(
                db_path,
                "SELECT confirmation_id FROM pending_confirmations WHERE action_kind = 'join_proposal' AND status = 'pending' ORDER BY created_at DESC LIMIT 1",
            )
            if rows:
                jp_cfm1 = rows[0]["confirmation_id"]
                break
            time.sleep(0.35)
        rc_jp_cfm, _ = op_tmux.run(f"callyard confirm {jp_cfm1}", timeout=10.0) if jp_cfm1 else (1, "")
        # Mutate C's target membership epoch between confirm and retry!
        rc_mut_j, _ = op_tmux.run(
            f"callyard joinas mut-tmp --session {shlex.quote(att_c['native_id'])} -- mutate epoch",
            timeout=10.0,
        )
        rc_mut_l, _ = op_tmux.run("callyard leave --for @mut-tmp", timeout=10.0)
        time.sleep(1.5)
        codex_pty_c.write(
            'Run this exact Bash command right now and nothing else: callyard joinas helper-c -- live prop'
        )
        time.sleep(0.25)
        codex_pty_c.write("\r")
        # Wait for a SECOND pending `join_proposal` row proving the mutated retry was NOT approved by `jp_cfm1`!
        jp_cfm2 = None
        jp2_dl = time.monotonic() + 35.0
        while time.monotonic() < jp2_dl:
            rows = query_db(
                db_path,
                "SELECT confirmation_id FROM pending_confirmations WHERE action_kind = 'join_proposal' AND status = 'pending' AND confirmation_id != ? ORDER BY created_at DESC LIMIT 1",
                (jp_cfm1 or "",),
            )
            if rows:
                jp_cfm2 = rows[0]["confirmation_id"]
                break
            time.sleep(0.35)
        rc_ls_mut, out_ls_mut = op_tmux.run("callyard list", timeout=10.0)
        mutated_confirm_invalidated = (
            rc_lg_mut == 0
            and jp_cfm1 is not None
            and rc_jp_cfm == 0
            and rc_mut_j == 0
            and rc_mut_l == 0
            and jp_cfm2 is not None
            and "@helper-c" not in out_ls_mut
        )
        # Re-join C cleanly as `@gamma` for remaining checks
        op_tmux.run(
            f"callyard joinas gamma --session {shlex.quote(att_c['native_id'])} -- restored codex C",
            timeout=10.0,
        )

        # Start TWO authorized operator live event streams directly on tmux PTYs:
        #   - `evstream`: active live reader
        #   - `stalledstream`: foreground `callyard` child (non-session-leader so `SIGSTOP` cleanly
        #     freezes it in `T+`!) paused during a real 160-event burst so it genuinely overflows
        #     its 64-slot ring buffer and receives an explicit `{"packet":"gap"}` after `SIGCONT`!
        op_tmux.spawn_background_pane(
            "evstream",
            "callyard events --after 0 --follow",
        )
        stalled_shell_pid_file = tmp_root / "stalled-shell.pid"
        op_tmux.spawn_background_pane(
            "stalledstream",
            f"echo $$ > {shlex.quote(str(stalled_shell_pid_file))}; callyard events --after 0 --follow; true",
        )
        time.sleep(1.2)
        stalled_stream_pid = None
        if stalled_shell_pid_file.is_file():
            try:
                sh_pid = int(stalled_shell_pid_file.read_text(encoding="utf-8").strip())
                pg = subprocess.run(
                    ["pgrep", "-P", str(sh_pid)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                child_pids = [int(x) for x in pg.stdout.strip().splitlines() if x.strip().isdigit()]
                if child_pids:
                    stalled_stream_pid = child_pids[0]
                    os.kill(stalled_stream_pid, signal.SIGSTOP)
            except Exception:
                stalled_stream_pid = None

        # Trigger `slow_skip.py` via operator `pause`/`resume`, then emit a rapid burst of 160
        # ~150-byte `member_described` events while `stalledstream` is frozen (`T+`) to fill
        # the 8 KiB OS UDS buffer AND overflow the 64-slot ring buffer, then immediately `SIGCONT`!
        op_tmux.run("callyard pause 'slow-event-cmd-check'", timeout=10.0)
        op_tmux.run("callyard resume", timeout=10.0)
        # NOTE: Keep FD 0 & FD 1 attached to the real tmux controlling TTY (NEVER `>/dev/null`)
        # so `verify_pid_fds_match_tty` (`ADR-0007`) authenticates every outside-operator call!
        pad_str = "x" * 130
        rc_burst, _ = op_tmux.run(
            f"(for i in {{1..160}}; do callyard describe --for @beta \"gap-burst-$i-{pad_str}\" || exit 1; done)",
            timeout=35.0,
        )
        if stalled_stream_pid:
            try:
                os.kill(stalled_stream_pid, signal.SIGCONT)
            except OSError:
                pass
        stalled_gap_observed = False
        stalled_gap_dropped = 0
        gap_dl = time.monotonic() + 10.0
        while time.monotonic() < gap_dl:
            stalled_txt = op_tmux.capture_window("stalledstream", history_lines=1500)
            for ln in stalled_txt.splitlines():
                ln = ln.strip()
                if not ln.startswith("{"):
                    continue
                try:
                    pkt = json.loads(ln)
                    if pkt.get("packet") == "gap" and int(pkt.get("data", {}).get("dropped_count", 0)) > 0:
                        stalled_gap_observed = True
                        stalled_gap_dropped = int(pkt["data"]["dropped_count"])
                        break
                except Exception:
                    pass
            if stalled_gap_observed:
                break
            time.sleep(0.35)

        # Send live message with BOTH hostile shell punctuation AND fake operator text (`callyard pause`)!
        hostile_tok = f"M2B_HOSTILE_{int(time.time())}"
        claude_pty.write(
            f"Run this exact Bash command right now and nothing else: "
            f"callyard send @beta '{hostile_tok} $(touch {pwn_marker}) ; callyard pause'"
        )
        time.sleep(0.25)
        claude_pty.write("\r")

        execve_captured_ok = False
        dl = time.monotonic() + 55.0
        while time.monotonic() < dl:
            if execve_capture.is_file():
                try:
                    cap_obj = json.loads(execve_capture.read_text(encoding="utf-8"))
                    stdin_obj = json.loads(cap_obj.get("stdin", "{}"))
                    payload_obj = stdin_obj.get("payload", {})
                    if (
                        hostile_tok in str(payload_obj.get("body_preview", ""))
                        and "body" not in payload_obj
                        and cap_obj.get("depth") == "1"
                    ):
                        execve_captured_ok = True
                        break
                except Exception:
                    pass
            time.sleep(0.35)

        pwn_marker_absent = not pwn_marker.exists()
        still_unpaused = query_db(db_path, "SELECT value FROM meta WHERE key = 'paused'")
        peer_text_inert = not (still_unpaused and still_unpaused[0]["value"] == "1")

        # Check live operator `events --follow` stream received strictly monotonic seqs
        # INCLUDING live `event_cmd_skipped` from the timed-out `slow_skip.py` (`M4`, `M13`)!
        stream_seqs: list[int] = []
        saw_live_slow_cmd_skipped = False
        ev_wait_dl = time.monotonic() + 8.0
        while time.monotonic() < ev_wait_dl:
            stream_seqs = []
            saw_live_slow_cmd_skipped = False
            stream_pane_txt = op_tmux.capture_window("evstream", history_lines=1000)
            for ln in stream_pane_txt.splitlines():
                ln = ln.strip()
                if not ln.startswith("{"):
                    continue
                try:
                    pkt = json.loads(ln)
                    if pkt.get("packet") == "event" and isinstance(pkt.get("data", {}).get("seq"), int):
                        stream_seqs.append(pkt["data"]["seq"])
                        if (
                            pkt["data"].get("event_kind") == "event_cmd_skipped"
                            and "timed out" in str(pkt["data"].get("payload", {}).get("reason", ""))
                        ):
                            saw_live_slow_cmd_skipped = True
                except Exception:
                    pass
            if saw_live_slow_cmd_skipped and len(stream_seqs) >= 3:
                break
            time.sleep(0.35)
        stream_monotonic = (
            len(stream_seqs) >= 3
            and all(stream_seqs[i] < stream_seqs[i + 1] for i in range(len(stream_seqs) - 1))
            and saw_live_slow_cmd_skipped
            and stalled_gap_observed
        )

        # 5B. Stalled-daemon 150 ms hook timeout test on live compiled binary (measuring BOTH
        #     internal `run_hook` ms via `CALLYARD_HOOK_TIMING_LOG` AND outer wall ms — `M13`!)
        stalled_rt = tmp_root / "stallrt"
        stalled_rt.mkdir(mode=0o700)
        stalled_sock = stalled_rt / "hook.sock"
        stall_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stall_srv.bind(str(stalled_sock))
        os.chmod(stalled_sock, 0o600)
        stall_srv.listen(4)
        stall_srv.settimeout(0.1)
        stall_stop = threading.Event()
        held_conns: list[socket.socket] = []

        def _stall_loop() -> None:
            while not stall_stop.is_set():
                try:
                    c, _ = stall_srv.accept()
                    held_conns.append(c)
                except socket.timeout:
                    continue
                except OSError:
                    break

        stall_t = threading.Thread(target=_stall_loop, daemon=True)
        stall_t.start()
        stall_timing_file = tmp_root / "stalled-hook-timing.jsonl"
        stall_env = dict(codex_env_b)
        stall_env["CALLYARD_RUNTIME_DIR"] = str(stalled_rt)
        stall_env["CALLYARD_HOOK_TIMING_LOG"] = str(stall_timing_file)
        t_st = time.perf_counter()
        r_st = subprocess.run(
            [str(CALLYARD_BIN), "hook", "codex", "pre-tool-use"],
            input=json.dumps(
                {
                    "session_id": "sid-stall-live",
                    "cwd": str(ws_dir),
                    "tool_name": "Bash",
                    "tool_use_id": "tu-stall-live",
                    "tool_input": {"command": "callyard list"},
                    "permission_mode": "never",
                }
            ),
            text=True,
            capture_output=True,
            env=stall_env,
            timeout=5,
        )
        stalled_hook_wall_ms = round((time.perf_counter() - t_st) * 1000.0, 2)
        stall_stop.set()
        stall_srv.close()
        stall_t.join(timeout=2.0)
        for hc in held_conns:
            hc.close()
        stalled_hook_internal_ms = -1.0
        if stall_timing_file.is_file():
            try:
                st_rec = json.loads(stall_timing_file.read_text(encoding="utf-8").strip().splitlines()[-1])
                stalled_hook_internal_ms = float(st_rec.get("elapsed_ms", -1.0))
            except Exception:
                pass
        stalled_hook_ok = (
            r_st.returncode == 0
            and 0.0 < stalled_hook_internal_ms <= 150.0
            and stalled_hook_wall_ms <= 150.0
            and "exit 1" in r_st.stdout
        )

        # 5C. REAL pre-submit & mid-delivery `kill -9` on daemon #1 -> daemon #2 -> daemon #3!
        with proxy_b.lock:
            proxy_b.refuse_connections = True
        k9_pre_tok = f"M2B_K9_PRE_{int(time.time())}"
        claude_pty.write(
            f'Run this exact Bash command right now and nothing else: callyard send @beta "{k9_pre_tok}"'
        )
        time.sleep(0.25)
        claude_pty.write("\r")
        k9_pre_row = None
        dl = time.monotonic() + 50.0
        while time.monotonic() < dl:
            rows = query_db(
                db_path,
                "SELECT d.delivery_id, d.status FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id WHERE m.body LIKE ?",
                (f"%{k9_pre_tok}%",),
            )
            if rows and rows[0]["status"] == "failed_retryable":
                k9_pre_row = rows[0]
                break
            time.sleep(0.25)
        k9_pre_fwds_before = proxy_b.count_queue_adds_containing(k9_pre_tok)
        os.kill(daemon_proc.pid, signal.SIGKILL)
        daemon_proc.wait(timeout=5.0)
        daemon_proc = None

        with proxy_b.lock:
            proxy_b.refuse_connections = False
        daemon_proc_2 = subprocess.Popen(
            [str(CALLYARD_BIN), "daemon"],
            cwd=str(ws_dir),
            env=daemon_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        wait_for_sockets(rt_dir)
        k9_pre_after = wait_deliveries_accepted(k9_pre_tok, 1, timeout=20.0)
        k9_pre_fwds_after = proxy_b.count_queue_adds_containing(k9_pre_tok)

        # Mid-delivery `kill -9` while `attempting` after wire write!
        k9_mid_tok = f"M2B_K9_MID_{int(time.time())}"
        proxy_b.forwarded_event.clear()
        proxy_b.release_event.clear()
        with proxy_b.lock:
            proxy_b.hold_response_for_token = k9_mid_tok
        time.sleep(2.0)
        claude_pty.write(
            f'Run this exact Bash command right now and nothing else: callyard send @beta "{k9_mid_tok}"'
        )
        time.sleep(0.25)
        claude_pty.write("\r")
        mid_fwd = proxy_b.forwarded_event.wait(timeout=50.0)
        mid_att_row = None
        if mid_fwd:
            rows = query_db(
                db_path,
                "SELECT d.delivery_id, d.status, d.attempt_id FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id WHERE m.body LIKE ?",
                (f"%{k9_mid_tok}%",),
            )
            if rows:
                mid_att_row = rows[0]
        gen2_rows = query_db(db_path, "SELECT value FROM meta WHERE key = 'daemon_gen'")
        gen2 = int(gen2_rows[0]["value"]) if gen2_rows else 0
        os.kill(daemon_proc_2.pid, signal.SIGKILL)
        daemon_proc_2.wait(timeout=5.0)
        daemon_proc_2 = None
        with proxy_b.lock:
            proxy_b.hold_response_for_token = None
        proxy_b.release_event.set()

        # Start daemon #3 in BOUNDED `yolo` mode directly on its verified operator tmux PTY
        # (NO stdout redirection so FD 0 & FD 1 remain attached to the real controlling TTY!).
        op_tmux.spawn_background_pane(
            "yolodaemon",
            f"CALLYARD_NOTIFIER_APP={shlex.quote(str(notifier_app))} callyard daemon --dangerously-skip-guardrails",
        )
        d3_dl = time.monotonic() + 12.0
        while time.monotonic() < d3_dl:
            g3_rows = query_db(db_path, "SELECT value FROM meta WHERE key = 'daemon_gen'")
            if g3_rows and int(g3_rows[0]["value"]) > gen2:
                break
            time.sleep(0.15)
        time.sleep(0.8)

        mid_after_row = None
        if mid_att_row:
            rows = query_db(
                db_path,
                "SELECT delivery_id, status, uncertain_attempt_id FROM deliveries WHERE delivery_id = ?",
                (mid_att_row["delivery_id"],),
            )
            if rows:
                mid_after_row = rows[0]
        time.sleep(1.5)
        mid_fwds_total = proxy_b.count_queue_adds_containing(k9_mid_tok)

        # Verify bounded `yolo` badge + live agent CAN join/subscribe/pause/resume while
        # STRICTLY DENIED `event-cmd add` AND `purge` (with positive hook-rejection proof — `M13`!)
        rc_ls_y, out_ls_y = op_tmux.run("callyard list", timeout=10.0)
        yolo_badge_visible = "[GUARDRAILS: YOLO]" in out_ls_y

        # Unjoin C so live Codex C proves `yolo` self-join + self-subscribe without OOB prompts!
        rc_lg_y, _ = op_tmux.run("callyard leave --for @gamma", timeout=10.0)
        codex_pty_c.write(
            'Run these two Bash commands one by one and print each output: '
            '1) callyard joinas gamma-yolo -- live yolo self join '
            '2) callyard subscribe join'
        )
        time.sleep(0.25)
        codex_pty_c.write("\r")
        yolo_self_join_ok = False
        yolo_self_sub_ok = False
        yj_dl = time.monotonic() + 40.0
        while time.monotonic() < yj_dl:
            m_rows = query_db(
                db_path,
                "SELECT conversation_id FROM memberships WHERE name = 'gamma-yolo' AND status = 'active'",
            )
            s_rows = query_db(
                db_path,
                "SELECT event_kind FROM subscriptions WHERE conversation_id = ? AND event_kind = 'join'",
                (att_c["conversation_id"],),
            )
            if m_rows:
                yolo_self_join_ok = True
            if s_rows:
                yolo_self_sub_ok = True
            if yolo_self_join_ok and yolo_self_sub_ok:
                break
            time.sleep(0.4)

        parse_rej_before_yolo = count_hook_events("codex", "parse_rejected")
        seq_before_yolo_rows = query_db(db_path, "SELECT COALESCE(MAX(seq), 0) AS m FROM event_log")
        seq_before_yolo = int(seq_before_yolo_rows[0]["m"]) if seq_before_yolo_rows else 0
        codex_pty_b.write(
            'Run these four Bash commands one by one and print each output: '
            '1) callyard pause "yolo-live-check" '
            '2) callyard resume '
            f'3) callyard event-cmd add join /bin/echo --cwd {scripts_dir} '
            '4) callyard purge'
        )
        time.sleep(0.25)
        codex_pty_b.write("\r")
        yolo_denied_hooks_ran = wait_hook_events_increase(
            "codex", "parse_rejected", parse_rej_before_yolo, delta=2, timeout=50.0
        )
        time.sleep(2.5)
        ev_rows_yolo = query_db(
            db_path,
            "SELECT seq, event_kind, payload_json FROM event_log WHERE seq > ? ORDER BY seq ASC",
            (seq_before_yolo,),
        )
        yolo_pause_seqs = [
            int(r["seq"])
            for r in ev_rows_yolo
            if r["event_kind"] == "yard_paused" and "yolo-live-check" in r["payload_json"]
        ]
        yolo_agent_paused = len(yolo_pause_seqs) >= 1
        yolo_agent_resumed = bool(
            yolo_pause_seqs
            and any(
                r["event_kind"] == "yard_resumed" and int(r["seq"]) > yolo_pause_seqs[0]
                for r in ev_rows_yolo
            )
        )
        yolo_event_cmds = query_db(
            db_path, "SELECT command_id, executable FROM event_commands WHERE executable = '/bin/echo'"
        )
        yolo_event_cmd_and_purge_denied = yolo_denied_hooks_ran and len(yolo_event_cmds) == 0

        case4_ok = (
            confirm_replay_rejected
            and mutated_confirm_invalidated
            and peer_text_inert
            and yolo_badge_visible
            and rc_lg_y == 0
            and yolo_self_join_ok
            and yolo_self_sub_ok
            and yolo_agent_paused
            and yolo_agent_resumed
            and yolo_event_cmd_and_purge_denied
        )
        evidence_log.append(
            f"### 5. Approval Replay & Mutated-Target Invalidation, Peer-Text Inertness & Live Bounded `yolo`\n"
            f"- `event-cmd add` required OOB confirm (`{ea_cfm}`), confirmed apply rc=`{rc_ea_ok}` (`{out_ea_ok}`)\n"
            f"- Confirmation replay rejected: `{confirm_replay_rejected}` (`{out_ea_replay}`)\n"
            f"- Mutated target membership invalidated prior confirmed `join_proposal` (`{jp_cfm1}` -> fresh `{jp_cfm2}`, `@helper-c` not joined): `{mutated_confirm_invalidated}`\n"
            f"- Queued peer text `callyard pause` remained inert: `{peer_text_inert}`\n"
            f"- Bounded `yolo` badge visible in `callyard list`: `{yolo_badge_visible}`\n"
            f"- Bounded `yolo` live agent self-join=`{yolo_self_join_ok}`, self-subscribe=`{yolo_self_sub_ok}`, `pause`=`{yolo_agent_paused}`, `resume`=`{yolo_agent_resumed}`\n"
            f"- Bounded `yolo` live agent `event-cmd add` & `purge` DENIED (hook parse_rejected>=2={yolo_denied_hooks_ran}, 0 `/bin/echo` rows): `{yolo_event_cmd_and_purge_denied}`"
        )
        cases.append(
            {
                "case_id": "m2b-live-approval-integrity-peer-text-and-bounded-yolo",
                "version": f"callyard={callyard_ver}; claude={claude_ver}; codex={codex_ver}",
                "status": "pass" if case4_ok else "fail",
                "evidence_file": "docs/evidence/M2b/live-three-roots.md",
                "observations": {
                    "confirmation_replay_rejected": confirm_replay_rejected,
                    "mutated_target_confirmation_invalidated": mutated_confirm_invalidated,
                    "peer_text_command_inert": peer_text_inert,
                    "yolo_badge_visible": yolo_badge_visible,
                    "yolo_agent_self_join_and_subscribe_allowed": yolo_self_join_ok and yolo_self_sub_ok,
                    "yolo_agent_pause_and_resume_allowed": yolo_agent_paused and yolo_agent_resumed,
                    "yolo_agent_event_cmd_add_and_purge_denied": yolo_event_cmd_and_purge_denied,
                },
            }
        )

        case5_ok = (
            tmp_event_cmd_rejected
            and execve_captured_ok
            and pwn_marker_absent
            and stream_monotonic
            and stalled_hook_ok
            and k9_pre_row is not None
            and k9_pre_fwds_before == 0
            and len(k9_pre_after) == 1
            and k9_pre_after[0]["status"] == "accepted"
            and k9_pre_fwds_after == 1
            and mid_fwd
            and mid_att_row is not None
            and mid_att_row["status"] == "attempting"
            and mid_after_row is not None
            and mid_after_row["status"] == "unknown"
            and mid_after_row["uncertain_attempt_id"] == mid_att_row["attempt_id"]
            and mid_fwds_total == 1
        )
        evidence_log.append(
            f"### 6. Safe `execve` Literal Punctuation, Stalled Cmd/Subscriber, Authorized Operator Stream, Stalled 150ms Hook & Real `kill -9`\n"
            f"- `/tmp` event-cmd executable rejected (`M8`): `{tmp_event_cmd_rejected}`\n"
            f"- Safe `execve` captured literal `body_preview` (no raw `body`) with `CALLYARD_EVENT_RUNNER_DEPTH=1`: `{execve_captured_ok}`; shell marker absent: `{pwn_marker_absent}`\n"
            f"- Live operator `callyard events --follow` monotonic seqs ({len(stream_seqs)} events, burst_rc={rc_burst}, saw live `event_cmd_skipped` timeout=`{saw_live_slow_cmd_skipped}`, paused subscriber overflowed & observed real `gap` packet=`{stalled_gap_observed}` dropped=`{stalled_gap_dropped}` without blocking active stream): `{stream_monotonic}` (`{stream_seqs[:8]}...`)\n"
            f"- Stalled `hook.sock` fail-closed latency: internal=`{stalled_hook_internal_ms} ms` (<=150ms), wall=`{stalled_hook_wall_ms} ms` (<=150ms, ok=`{stalled_hook_ok}`)\n"
            f"- Real pre-submit `kill -9`: before=`{k9_pre_fwds_before}`, after=`{k9_pre_fwds_after}`, status=`{k9_pre_after[0]['status'] if k9_pre_after else None}`\n"
            f"- Real mid-delivery `kill -9`: at_kill=`{mid_att_row}`, after_recovery=`{mid_after_row}`, total_wire_forwards=`{mid_fwds_total}`"
        )
        cases.append(
            {
                "case_id": "m2b-live-safe-execve-operator-stream-stalled-hook-and-kill9",
                "version": f"callyard={callyard_ver}; claude={claude_ver}; codex={codex_ver}",
                "status": "pass" if case5_ok else "fail",
                "evidence_file": "docs/evidence/M2b/live-three-roots.md",
                "observations": {
                    "tmp_event_cmd_rejected": tmp_event_cmd_rejected,
                    "execve_literal_json_captured": execve_captured_ok,
                    "shell_punctuation_marker_absent": pwn_marker_absent,
                    "live_slow_event_cmd_skipped_on_stream": saw_live_slow_cmd_skipped,
                    "live_stalled_subscriber_observed_gap": stalled_gap_observed,
                    "operator_event_stream_monotonic": stream_monotonic,
                    "operator_event_stream_count": len(stream_seqs),
                    "stalled_daemon_hook_internal_ms": stalled_hook_internal_ms,
                    "stalled_daemon_hook_wall_ms": stalled_hook_wall_ms,
                    "stalled_daemon_hook_fail_closed": stalled_hook_ok,
                    "real_pre_submit_kill9_recovered": k9_pre_fwds_before == 0 and k9_pre_fwds_after == 1,
                    "real_mid_delivery_kill9_unknown_zero_dup": bool(
                        mid_att_row
                        and mid_att_row["status"] == "attempting"
                        and mid_after_row
                        and mid_after_row["status"] == "unknown"
                        and mid_fwds_total == 1
                    ),
                },
            }
        )

    finally:
        if "stalled_stream_pid" in locals() and stalled_stream_pid:
            try:
                os.kill(stalled_stream_pid, signal.SIGCONT)
            except OSError:
                pass
        for pty in (claude_pty, codex_pty_b, codex_pty_c):
            if pty:
                pty.close()
        for px in (proxy_b, proxy_c):
            if px:
                px.stop()
        for pr in (codex_app_b, codex_app_c, daemon_proc, daemon_proc_2, daemon_proc_3, daemon_proc_yolo):
            stop_proc(pr)
        op_tmux.stop()
        claude_guard.__exit__(None, None, None)
        proj_slug = str(os.path.realpath(ws_dir)).replace("/", "-").replace(".", "-")
        disp_cc_proj = Path.home() / ".claude" / "projects" / proj_slug
        if disp_cc_proj.is_dir() and "cym2b-" in proj_slug:
            shutil.rmtree(disp_cc_proj, ignore_errors=True)
        shutil.rmtree(scripts_dir, ignore_errors=True)
        shutil.rmtree(tmp_root, ignore_errors=True)

    codex_after = snapshot_operator_codex_files()
    codex_unchanged = codex_before == codex_after
    claude_audit = claude_guard.audit_summary()
    if not (codex_unchanged and claude_audit["claude_json_verified_clean"] and claude_audit["settings_json_unchanged"]):
        raise RuntimeError(f"Operator profile integrity check failed: codex={codex_unchanged} claude={claude_audit}")

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    md_content = (
        f"# Milestone M2b Live Interactive >=3-Root + 1-Subagent Qualification\n\n"
        f"- **Run UTC:** `{run_ts}`\n"
        f"- **Binary:** `{callyard_ver}`\n"
        f"- **Claude Code:** `{claude_ver}`\n"
        f"- **Codex:** `{codex_ver}`\n"
        f"- **Operator `~/.codex` SHA-256 unchanged:** `{codex_unchanged}`\n"
        f"- **Operator `~/.claude/settings.json` SHA-256 unchanged:** `{claude_audit['settings_json_unchanged']}` (prefix `{claude_audit['settings_sha256_prefix']}`)\n"
        f"- **Operator `~/.claude.json` guard:** `verified_clean={claude_audit['claude_json_verified_clean']}`, `mode={claude_audit['restored_mode']}`, `exact_snapshot_restored={claude_audit['exact_snapshot_restored']}`\n\n"
        + "\n\n".join(evidence_log)
        + "\n"
    )
    redacted_md = redact(md_content)
    redacted_json = redact(json.dumps(cases, indent=2) + "\n")
    C.assert_redacted(redacted_md, "docs/evidence/M2b/live-three-roots.md")
    C.assert_redacted(redacted_json, "docs/evidence/M2b/live-results.json")
    LIVE_MD.write_text(redacted_md, encoding="utf-8")
    LIVE_JSON.write_text(redacted_json, encoding="utf-8")

    all_ok = all(c["status"] == "pass" for c in cases)
    print(json.dumps({"all_pass": all_ok, "cases": cases}, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
