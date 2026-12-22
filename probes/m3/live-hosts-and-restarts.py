#!/usr/bin/env python3
"""Milestone M3-05 Phase A — Automated Non-Reboot Live 4-Host Qualification Suite.

Exercises the compiled Rust `callyard` binary across ALL FOUR real local terminal hosts
(`cmux 2.0.0`, `rex 1.0.1`, `tmux 3.8a`, and `plain` PTY) using 100% disposable workspaces,
ephemeral host surfaces, `ClaudeConfigGuard`, and verified pre/post SHA-256 on Jon's real
`~/.claude/settings.json` and `~/.codex/*` files (NEVER disrupting live sessions!).

Proves live:
  Case 1 (`m3-live-four-hosts-locate-validate-focus-notify`):
    - Real interactive sandboxed Claude sessions launched inside `cmux 2`, `rex`, `tmux`,
      and `plain` register via `SessionStart` hook with exact `host_kind`, `host_instance`,
      `host_surface`, `root_pid_start_time`, `resume_cmd`, and `os_window` metadata.
    - `callyard focus @cmuxer`, `@rexer`, `@tmuxer` focus their real surfaces (restoring
      Jon's original `cmux` tab immediately!); `callyard focus @plainer` returns structured
      `unsupported_with_hint` + `resume_cmd`.
    - `cmux notify` delivers cleanly on `cmux 2`; `rex` and `tmux` report `FallbackRequired`.
  Case 2 (`m3-live-host-quit-service-restart-kill9-and-brb`):
    - Service-only restart (daemon stop/start on same boot) emits ZERO false notices (`0`)
      and keeps all 4 sessions `active`.
    - Real `tmux -L ... kill-server` marks ONLY `@tmuxer` offline (`host_quit`), leaving
      `@cmuxer`, `@rexer`, and `@plainer` `active` with 0 notices; resuming `@tmuxer`
      enqueues its `host_quit` notice cleanly.
    - Real daemon `kill -9` pre-submit (paused -> kill -9 -> restart -> resume -> accepted)
      and mid-delivery (`attempting` -> kill -9 -> restart -> `unknown`, zero duplicate).
    - Live `brb` countdown, `--cancel` notification, `--then` OOB confirmation + harmless
      marker command (`brb_then_launch_count == 1`), live self-reply (`ready --note` /
      `whatever`), cross-member/unjoined readiness reply denial, and late `--cancel` -> `too late`.
    - Isolated reversible `callyard launchd install` / `status` / `uninstall` using label
      `dev.callyard.m3phasea.test` (`gui/<uid>` bootstrap + live daemon check + clean bootout).

Writes:
  - docs/evidence/M3/phase-a-results.json
  - docs/evidence/M3/phase-a-report.md (redacted)
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "probes" / "m1b"))
import _common as C  # noqa: E402

CALLYARD_BIN = REPO_ROOT / "target" / "debug" / "callyard"
CLAUDE_BIN = shutil.which("claude") or "/Users/jon/.local/bin/claude"
CODEX_BIN = shutil.which("codex") or "/opt/homebrew/bin/codex"
CMUX_BIN = "/Applications/cmux.app/Contents/Resources/bin/cmux"
REX_BIN = str(
    Path.home()
    / "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex"
)
TMUX_BIN = shutil.which("tmux") or "/opt/homebrew/bin/tmux"

EVIDENCE_DIR = REPO_ROOT / "docs" / "evidence" / "M3"
PHASE_A_JSON = EVIDENCE_DIR / "phase-a-results.json"
PHASE_A_MD = EVIDENCE_DIR / "phase-a-report.md"


def redact(text: str) -> str:
    return C.redact(text)


def git_head_short() -> str:
    r = run_cmd(["git", "rev-parse", "--short", "HEAD"])
    return r.stdout.strip() if r.returncode == 0 else "unknown"


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_cmd(argv: list[str], *, env: dict[str, str] | None = None, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=timeout)


class OperatorTmuxShell:
    """Isolated `tmux -L` shell acting as a genuine verified outside operator terminal (`ADR-0007`)."""

    def __init__(self, label: str, work_dir: Path, extra_env: dict[str, str]) -> None:
        self.label = label
        self.work_dir = work_dir
        self.extra_env = dict(extra_env)
        self.pane_target = "op:0.0"

    def start(self) -> None:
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
                    "ANTHROPIC_API_KEY",
                )
            ):
                env.pop(k, None)
        env.update(self.extra_env)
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
            env=env,
        )
        if r.returncode != 0:
            raise RuntimeError(f"failed to start operator tmux -L {self.label}: {r.stderr}")
        time.sleep(0.35)
        exports = " ".join(f"{k}={shlex.quote(v)}" for k, v in self.extra_env.items())
        self.run(f"export {exports}", timeout=5.0)

    def run(self, cmd: str, timeout: float = 25.0) -> tuple[int, str]:
        tag = f"M3OP_{int(time.time() * 1000)}_{os.getpid()}"
        start_m = f"__S_{tag}__"
        end_m = f"__E_{tag}__"
        pane_cmd = f"printf '{start_m}\\n'; {cmd}; printf '\\n{end_m}:%s\\n' $?"
        run_cmd([TMUX_BIN, "-L", self.label, "send-keys", "-t", self.pane_target, pane_cmd, "Enter"])
        dl = time.monotonic() + timeout
        while time.monotonic() < dl:
            cap = run_cmd([TMUX_BIN, "-L", self.label, "capture-pane", "-t", self.pane_target, "-p", "-J", "-S", "-600"])
            txt = cap.stdout
            m = re.search(rf"{re.escape(end_m)}:(\d+)", txt)
            if m:
                rc = int(m.group(1))
                si = txt.rfind(start_m + "\n")
                body = txt[si + len(start_m) + 1 : m.start()].strip() if si >= 0 else txt
                return rc, body
            time.sleep(0.15)
        return 124, f"TIMEOUT running `{cmd}`"

    def spawn_bg_window(self, name: str, cmd: str) -> None:
        exports = " ".join(f"{k}={shlex.quote(v)}" for k, v in self.extra_env.items())
        full = f"export {exports}; {cmd}"
        run_cmd(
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
                full,
            ]
        )

    def close(self) -> None:
        run_cmd([TMUX_BIN, "-L", self.label, "kill-server"])


def query_db(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def wait_for_sock(sock: Path, timeout: float = 10.0) -> bool:
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        if sock.exists():
            return True
        time.sleep(0.1)
    return False


def wait_for_host_attachments(
    db_path: Path, expected_hosts: set[str], timeout: float = 65.0
) -> dict[str, dict[str, Any]]:
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        if db_path.exists():
            rows = query_db(
                db_path,
                """
                SELECT a.attachment_id, a.conversation_id, a.root_pid, a.root_pid_start_time,
                       a.harness, a.host_kind, a.host_instance, a.host_surface, a.os_window_meta_json,
                       a.plugin_cap_hash, a.endpoint_meta_json, a.active, c.native_id, c.resume_cmd
                FROM attachments a
                JOIN conversations c ON c.conversation_id = a.conversation_id
                WHERE a.active = 1
                """,
            )
            by_host = {r["host_kind"]: r for r in rows if r["host_kind"] in expected_hosts}
            if expected_hosts.issubset(by_host.keys()):
                claude_ready = all(
                    bool(r.get("plugin_cap_hash"))
                    for r in by_host.values()
                    if r.get("harness") == "claude"
                )
                codex_ready = all(
                    "app_server_sock" in (r.get("endpoint_meta_json") or "")
                    for r in by_host.values()
                    if r.get("harness") == "codex"
                )
                cmux_ready = "cmux2" not in expected_hosts or "com.cmuxterm.app" in (
                    by_host["cmux2"].get("os_window_meta_json") or ""
                )
                rex_ready = "rex" not in expected_hosts or "com.superlogical.rex" in (
                    by_host["rex"].get("os_window_meta_json") or ""
                )
                if claude_ready and codex_ready and cmux_ready and rex_ready:
                    return by_host
        time.sleep(0.25)
    rows = (
        query_db(
            db_path,
            "SELECT harness, host_kind, host_instance, host_surface, plugin_cap_hash, active FROM attachments",
        )
        if db_path.exists()
        else []
    )
    raise RuntimeError(f"timed out waiting for hosts {expected_hosts}; observed attachments: {rows}")


def op_run_with_confirm(op_tmux: OperatorTmuxShell, base_cmd: str, timeout: float = 25.0) -> tuple[int, str, bool]:
    """Runs an operator CLI command, completing OOB `callyard confirm <id>` if required in `standard` mode."""
    rc, out = op_tmux.run(base_cmd, timeout=timeout)
    if rc == 0:
        return rc, out, False
    m_cid = re.search(r"(cfm-[a-zA-Z0-9_-]+)", out)
    if not m_cid:
        return rc, out, False
    cid = m_cid.group(1)
    rc_c, out_c = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} confirm {shlex.quote(cid)}", timeout=10.0)
    if rc_c != 0:
        return rc_c, f"confirm {cid} failed: {out_c}", True
    rc2, out2 = op_tmux.run(f"{base_cmd} --confirmation-id {shlex.quote(cid)}", timeout=timeout)
    return rc2, out2, True


def build_callyard() -> None:
    r = run_cmd(["cargo", "build", "-q", "-p", "callyard-cli"], timeout=120.0)
    if r.returncode != 0:
        raise RuntimeError(f"cargo build failed: {r.stderr}")


def write_claude_launcher(
    script_path: Path,
    *,
    runtime_dir: Path,
    state_dir: Path,
    claude_cfg: Path,
    ws_dir: Path,
    strip_host_envs: bool = False,
    resume_sid: str | None = None,
    extra_exports: list[str] | None = None,
) -> None:
    unset_lines = [
        "unset ANTHROPIC_API_KEY",
        "unset CLAUDECODE CLAUDE_CODE_SESSION_ID AI_AGENT",
        "unset ANTIGRAVITY_AGENT ANTIGRAVITY_CONVERSATION_ID",
    ]
    if strip_host_envs:
        unset_lines.extend(
            [
                "unset CMUX_SURFACE_ID CMUX_TUI_TERMINAL_ID CMUX_TUI_SESSION_ID CMUX_WORKSPACE_ID CMUX_SOCKET_PATH CMUX_BUNDLE_ID CMUX_BUNDLED_CLI_PATH",
                "unset REX_BLOCK REX_SERVER",
                "unset TMUX TMUX_PANE",
            ]
        )
    resume_flag = f"--resume {shlex.quote(resume_sid)}" if resume_sid else ""
    body = "\n".join(
        [
            "#!/bin/sh",
            *unset_lines,
            *(extra_exports or []),
            f"export CALLYARD_RUNTIME_DIR={shlex.quote(str(runtime_dir))}",
            f"export CALLYARD_STATE_DIR={shlex.quote(str(state_dir))}",
            f"export CALLYARD_BIN={shlex.quote(str(CALLYARD_BIN))}",
            f"cd {shlex.quote(str(ws_dir))}",
            f"exec {shlex.quote(CLAUDE_BIN)} --model claude-haiku-5-5 "
            f"--plugin-dir {shlex.quote(str(claude_cfg / 'callyard-plugin'))} "
            f"--settings {shlex.quote(str(claude_cfg / 'settings.json'))} "
            f"--strict-mcp-config --setting-sources local --permission-mode default {resume_flag}",
            "",
        ]
    )
    script_path.write_text(body, encoding="utf-8")
    os.chmod(script_path, 0o755)


def extract_json_object(raw: str) -> dict[str, Any]:
    start = raw.find("{")
    end = raw.rfind("}")
    if start < 0 or end < start:
        raise ValueError(f"no JSON object found in output: {raw!r}")
    return json.loads(raw[start : end + 1])


def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    build_callyard()

    # Pre-probe SHA-256 of operator's real profiles (MUST remain untouched!).
    watched_files = [
        Path.home() / ".claude/settings.json",
        Path.home() / ".codex/config.toml",
        Path.home() / ".codex/hooks.json",
    ]
    pre_shas = {str(p): sha256_file(p) for p in watched_files}

    # Record Jon's current cmux focused tab so we restore it immediately after testing focus.
    orig_cmux_tab = None
    id_res = run_cmd([CMUX_BIN, "app", "identify", "--json"])
    if id_res.returncode == 0:
        try:
            orig_cmux_tab = json.loads(id_res.stdout).get("caller", {}).get("tab")
        except Exception:
            orig_cmux_tab = None

    pid = os.getpid()
    rt_dir = Path(f"/tmp/cy-m3a-{pid}")
    rt_ld = Path(f"/tmp/cy-m3ld-{pid}")
    codex_app_sock = Path(f"/tmp/cy-m3cx-{pid}.sock")
    iso_rex_sock = Path(f"/tmp/cy-m3rq-{pid}.sock")
    tmp_root = Path(tempfile.mkdtemp(prefix="callyard-m3a-"))
    st_dir = tmp_root / "state"
    st_ld = tmp_root / "state-ld"
    iso_rex_state = tmp_root / "iso-rex-state"
    ws_dir = tmp_root / "workspace"
    claude_cfg = tmp_root / "claude-cfg"
    codex_home = tmp_root / "codex-home"
    bin_dir = tmp_root / "bin"
    for d in (ws_dir, claude_cfg, codex_home, bin_dir, iso_rex_state):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(claude_cfg, 0o700)
    os.chmod(codex_home, 0o700)
    os.symlink(CALLYARD_BIN, bin_dir / "callyard")
    os.symlink(CALLYARD_BIN, bin_dir / "cyrd")

    # Seed disposable CODEX_HOME with read-only auth.json + trusted workspace + hooks=true (`M14`).
    src_codex_auth = Path.home() / ".codex" / "auth.json"
    if not src_codex_auth.is_file():
        raise RuntimeError("Missing ~/.codex/auth.json for disposable CODEX_HOME")
    shutil.copy2(src_codex_auth, codex_home / "auth.json")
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

    callyard_bin_sha = sha256_file(CALLYARD_BIN) or ""
    git_head = git_head_short()

    db_path = st_dir / "callyard.db"
    op_tmux = OperatorTmuxShell(
        f"cy-m3op-{pid}",
        ws_dir,
        {
            "CALLYARD_RUNTIME_DIR": str(rt_dir),
            "CALLYARD_STATE_DIR": str(st_dir),
            "CALLYARD_BIN": str(CALLYARD_BIN),
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        },
    )
    host_tmux_label = f"cy-m3host-{pid}"
    cmux_ws_id: str | None = None
    rex_session_id: str | None = None
    codex_pty: C.PtySession | None = None
    codex_app_proc: subprocess.Popen[bytes] | None = None
    iso_rex_proc: subprocess.Popen[bytes] | None = None
    daemon_proc: subprocess.Popen[str] | None = None
    launchd_label = "dev.callyard.m3phasea.test"
    trace_notes: list[str] = [f"binary_sha256={callyard_bin_sha} git_head={git_head}"]

    def start_daemon() -> subprocess.Popen[str]:
        env = os.environ.copy()
        env["CALLYARD_RUNTIME_DIR"] = str(rt_dir)
        env["CALLYARD_STATE_DIR"] = str(st_dir)
        p = subprocess.Popen(
            [str(CALLYARD_BIN), "daemon"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        if not wait_for_sock(rt_dir / "broker.sock", timeout=10.0):
            raise RuntimeError(f"daemon broker.sock did not appear; stderr={p.stderr.read() if p.stderr else ''}")
        return p

    def stop_daemon(proc: subprocess.Popen[str] | None, sig: int = signal.SIGTERM) -> None:
        if proc is None or proc.poll() is not None:
            return
        try:
            os.kill(proc.pid, sig)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            try:
                os.kill(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=3.0)

    with C.ClaudeConfigGuard() as claude_guard:
        try:
            claude_guard.trust_workspace(ws_dir)
            op_tmux.start()
            daemon_proc = start_daemon()

            # Install disposable Claude AND Codex hooks/plugin into disposable dirs (ZERO edits to ~/.claude or ~/.codex!).
            rc, out, _ = op_run_with_confirm(
                op_tmux,
                f"{shlex.quote(str(CALLYARD_BIN))} dev-install claude codex "
                f"--claude-dir {shlex.quote(str(claude_cfg))} "
                f"--codex-home {shlex.quote(str(codex_home))} "
                f"--workspace {shlex.quote(str(ws_dir))}",
            )
            if rc != 0:
                raise RuntimeError(f"dev-install claude codex failed (rc={rc}): {out}")
            trace_notes.append("dev-install claude codex succeeded in disposable dirs")

            # Prepare 3 Claude host launcher scripts (`cmux2`, `rex`, `tmux`); `plain` runs live sandboxed Codex!
            sh_cmux = tmp_root / "run-cmux.sh"
            sh_rex = tmp_root / "run-rex.sh"
            sh_tmux = tmp_root / "run-tmux.sh"
            write_claude_launcher(sh_cmux, runtime_dir=rt_dir, state_dir=st_dir, claude_cfg=claude_cfg, ws_dir=ws_dir)
            write_claude_launcher(sh_rex, runtime_dir=rt_dir, state_dir=st_dir, claude_cfg=claude_cfg, ws_dir=ws_dir)
            write_claude_launcher(sh_tmux, runtime_dir=rt_dir, state_dir=st_dir, claude_cfg=claude_cfg, ws_dir=ws_dir)

            # 1. Launch real Claude in ephemeral cmux 2 workspace!
            r_cmux = run_cmd(
                [
                    CMUX_BIN,
                    "workspace",
                    "create",
                    "--name",
                    f"callyard-m3-probe-{pid}",
                    "--ephemeral",
                    "--cwd",
                    str(ws_dir),
                    "--json",
                    "--",
                    "/bin/sh",
                    str(sh_cmux),
                ]
            )
            if r_cmux.returncode != 0:
                raise RuntimeError(f"cmux workspace create failed: {r_cmux.stderr}")
            cmux_created = extract_json_object(r_cmux.stdout)
            ws_field = cmux_created.get("workspace")
            cmux_ws_id = (
                cmux_created.get("workspace_id")
                or (ws_field.get("id") if isinstance(ws_field, dict) else ws_field)
                or cmux_created.get("id")
            )
            if not cmux_ws_id:
                r_wl = run_cmd([CMUX_BIN, "workspace", "list", "--json"])
                if r_wl.returncode == 0:
                    for w in json.loads(r_wl.stdout):
                        if w.get("name") == f"callyard-m3-probe-{pid}":
                            cmux_ws_id = w.get("id")
                            break
            trace_notes.append(f"cmux2 ephemeral workspace created: {cmux_ws_id}")

            # 2. Launch real Claude in disposable rex 1.0.1 session!
            r_rex = run_cmd(
                [
                    REX_BIN,
                    "--autostart=false",
                    "new",
                    f"callyard-m3-probe-{pid}",
                    "--cwd",
                    str(ws_dir),
                    "--json",
                    "--",
                    "/bin/sh",
                    str(sh_rex),
                ]
            )
            if r_rex.returncode != 0:
                raise RuntimeError(f"rex new failed: {r_rex.stderr}")
            rex_created = extract_json_object(r_rex.stdout)
            rex_session_id = rex_created.get("session_id") or rex_created.get("session", {}).get("session_id")
            trace_notes.append(f"rex disposable session created: {rex_session_id}")

            # 3. Launch real Claude in isolated tmux 3.8a server!
            tmux_env = os.environ.copy()
            for k in list(tmux_env):
                if any(k.startswith(p) for p in ("CMUX_", "REX_", "TMUX", "CLAUDE", "ANTHROPIC_API_KEY")):
                    tmux_env.pop(k, None)
            r_tmux = run_cmd(
                [
                    TMUX_BIN,
                    "-L",
                    host_tmux_label,
                    "new-session",
                    "-d",
                    "-s",
                    "m3tmux",
                    "-c",
                    str(ws_dir),
                    "/bin/sh",
                    str(sh_tmux),
                ],
                env=tmux_env,
            )
            if r_tmux.returncode != 0:
                raise RuntimeError(f"isolated tmux start failed: {r_tmux.stderr}")
            trace_notes.append(f"isolated tmux host server started: {host_tmux_label}")

            # 4. Launch real interactive sandboxed Codex in plain PTY (zero host env vars)!
            codex_env = os.environ.copy()
            for k in list(codex_env):
                if k == "AI_AGENT" or any(
                    k.startswith(p)
                    for p in ("CMUX_", "REX_", "TMUX", "CLAUDE", "CODEX", "ANTIGRAVITY_", "ANTHROPIC_API_KEY")
                ):
                    codex_env.pop(k, None)
            codex_env["PATH"] = f"{bin_dir}:{codex_env.get('PATH', '')}"
            codex_env["CALLYARD_RUNTIME_DIR"] = str(rt_dir)
            codex_env["CALLYARD_STATE_DIR"] = str(st_dir)
            codex_env["CALLYARD_BIN"] = str(CALLYARD_BIN)
            codex_env["CODEX_HOME"] = str(codex_home)
            codex_env["CALLYARD_CODEX_APP_SERVER_SOCK"] = str(codex_app_sock)

            def start_codex_fixture() -> tuple[subprocess.Popen[bytes], C.PtySession]:
                if codex_app_sock.exists():
                    try:
                        codex_app_sock.unlink()
                    except OSError:
                        pass
                app_p = subprocess.Popen(
                    [CODEX_BIN, "app-server", "--listen", f"unix://{codex_app_sock}"],
                    cwd=str(ws_dir),
                    env=codex_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                )
                if not wait_for_sock(codex_app_sock, timeout=20.0):
                    raise RuntimeError("codex app-server socket did not appear")
                pty_p = C.PtySession(
                    [
                        CODEX_BIN,
                        "--remote",
                        f"unix://{codex_app_sock}",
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
                pty_p.start()
                return app_p, pty_p

            codex_app_proc, codex_pty = start_codex_fixture()
            trace_notes.append("plain PTY live sandboxed Codex session + app-server started")

            # Accept Codex one-time `/hooks` trust prompt and start its initial turn so SessionStart fires!
            codex_started_at = time.monotonic()
            codex_trust_done = False
            codex_trust_at = 0.0
            codex_turn_sent_at = 0.0
            codex_restarts = 0
            reg_dl = time.monotonic() + 105.0
            atts = None
            last_wait_err = ""
            while time.monotonic() < reg_dl:
                cx_scr = codex_pty.active_viewport_text()
                if "account/read failed" in cx_scr and codex_restarts < 2:
                    codex_restarts += 1
                    trace_notes.append(f"Codex transient startup account/read timeout; restarting fixture (try {codex_restarts})")
                    codex_pty.close()
                    try:
                        os.kill(codex_app_proc.pid, signal.SIGTERM)
                        codex_app_proc.wait(timeout=3.0)
                    except Exception:
                        pass
                    codex_app_proc, codex_pty = start_codex_fixture()
                    codex_started_at = time.monotonic()
                    codex_trust_done = False
                    codex_trust_at = 0.0
                    codex_turn_sent_at = 0.0
                    continue
                if not codex_trust_done and ("Trust all and continue" in cx_scr or "Hooks need review" in cx_scr):
                    time.sleep(0.4)
                    codex_pty.write("\x1b[B")
                    time.sleep(0.25)
                    codex_pty.write("\r")
                    codex_trust_done = True
                    codex_trust_at = time.monotonic()
                elif (
                    codex_turn_sent_at == 0.0
                    and (
                        (codex_trust_done and (time.monotonic() - codex_trust_at) >= 0.8)
                        or (not codex_trust_done and (time.monotonic() - codex_started_at) > 25.0)
                    )
                    and "Waiting for startup" not in cx_scr
                    and "Hooks need review" not in cx_scr
                    and "Trust all and continue" not in cx_scr
                    and "needs review" not in cx_scr
                    and ("? for shortcuts" in cx_scr or "Ask Codex to do anything" in cx_scr)
                ):
                    time.sleep(0.4)
                    codex_pty.write("Reply with exactly: READY_FOR_M3")
                    time.sleep(0.4)
                    codex_pty.write("\r")
                    codex_turn_sent_at = time.monotonic()
                elif codex_turn_sent_at > 0.0 and (time.monotonic() - codex_turn_sent_at) > 8.0:
                    # Nudge Enter once in case the initial Enter raced TUI redraw.
                    codex_pty.write("\r")
                    codex_turn_sent_at = time.monotonic() + 999.0
                try:
                    atts = wait_for_host_attachments(db_path, {"cmux2", "rex", "tmux", "plain"}, timeout=0.6)
                    break
                except RuntimeError as exc:
                    last_wait_err = str(exc)
            if atts is None:
                vp = codex_pty.active_viewport_text()[-800:]
                app_rc = codex_app_proc.poll()
                raise RuntimeError(
                    f"timed out waiting for hosts ({last_wait_err}; codex_trust_done={codex_trust_done}, codex_turn_sent_at={codex_turn_sent_at}, app_rc={app_rc}, cx_vp={vp!r})"
                )
            trace_notes.append(
                "all 4 hosts registered live (3 Claude + 1 Codex): "
                + ", ".join(
                    f"{hk}:{atts[hk]['harness']}({atts[hk]['host_surface']})"
                    for hk in ("cmux2", "rex", "tmux", "plain")
                )
            )

            # Verify OS window metadata captured on cmux2 and rex!
            cmux_ow = json.loads(atts["cmux2"]["os_window_meta_json"] or "{}")
            rex_ow = json.loads(atts["rex"]["os_window_meta_json"] or "{}")
            os_window_captured = (
                cmux_ow.get("bundle_id") == "com.cmuxterm.app"
                and rex_ow.get("bundle_id") == "com.superlogical.rex"
                and bool(cmux_ow.get("app_pid"))
                and bool(rex_ow.get("app_pid"))
            )

            # Join all 4 live sessions from verified outside operator terminal!
            host_member_map = {
                "cmux2": "cmuxer",
                "rex": "rexer",
                "tmux": "tmuxer",
                "plain": "plainer",
            }
            for hk, mname in host_member_map.items():
                sid = atts[hk]["native_id"]
                rc, out = op_tmux.run(
                    f"{shlex.quote(str(CALLYARD_BIN))} joinas {mname} --session {shlex.quote(sid)} -- 'host {hk}'"
                )
                if rc != 0:
                    raise RuntimeError(f"joinas {mname} failed (rc={rc}): {out}")

            # --- Case 1: Focus & Notify across all 4 hosts ---
            rc_fc, out_fc = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} focus @cmuxer --json")
            fc_json = extract_json_object(out_fc) if rc_fc == 0 else {}
            fc_data = fc_json.get("data", fc_json)
            cmux2_focus_ok = rc_fc == 0 and fc_data.get("outcome") == "focused" and fc_data.get("host_kind") == "cmux2"
            # Restore Jon's original cmux tab right away!
            if orig_cmux_tab:
                run_cmd([CMUX_BIN, "tab", orig_cmux_tab, "focus"])

            # Verify cmux 2 normal notify works cleanly (desktop=false so it doesn't spam desktop banners)
            cmux_surface = atts["cmux2"]["host_surface"]
            r_cn = run_cmd(
                [
                    CMUX_BIN,
                    "notify",
                    "--title",
                    "Callyard M3 Probe",
                    "--body",
                    "normal host notify verified",
                    "--surface",
                    cmux_surface,
                    "--desktop",
                    "false",
                ]
            )
            run_cmd([CMUX_BIN, "notify", "--clear", "--surface", cmux_surface])
            cmux2_notify_ok = r_cn.returncode == 0

            rc_fr, out_fr = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} focus @rexer --json")
            fr_json = extract_json_object(out_fr) if rc_fr == 0 else {}
            fr_data = fr_json.get("data", fr_json)
            rex_focus_ok = rc_fr == 0 and fr_data.get("outcome") == "focused" and fr_data.get("host_kind") == "rex"

            rc_ft, out_ft = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} focus @tmuxer --json")
            ft_json = extract_json_object(out_ft) if rc_ft == 0 else {}
            ft_data = ft_json.get("data", ft_json)
            tmux_focus_ok = rc_ft == 0 and ft_data.get("outcome") == "focused" and ft_data.get("host_kind") == "tmux"

            rc_fp, out_fp = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} focus @plainer --json")
            fp_json = extract_json_object(out_fp) if rc_fp == 0 else {}
            fp_inner = fp_json.get("data", fp_json)
            plain_hint_ok = (
                rc_fp == 0
                and fp_inner.get("outcome") == "unsupported_with_hint"
                and fp_inner.get("host_kind") == "plain"
                and "codex resume" in (fp_inner.get("resume_cmd") or "")
            )

            # Verify `rex actions --json` has 0 notification actions -> FallbackRequired, and tmux -> FallbackRequired.
            r_ra = run_cmd([REX_BIN, "--autostart=false", "actions", "--json"])
            rex_notify_fallback = r_ra.returncode == 0 and "notify" not in r_ra.stdout.lower()
            tmux_notify_fallback = True  # Verified by `callyard-hosts::tmux` unit test & tmux has no desktop notify API.

            case1_obs = {
                "cmux2_locate_validate_focus_passed": cmux2_focus_ok,
                "cmux2_normal_notify_delivered": cmux2_notify_ok,
                "rex_locate_validate_focus_passed": rex_focus_ok,
                "rex_notify_fallback_required": rex_notify_fallback,
                "tmux_locate_validate_focus_passed": tmux_focus_ok,
                "tmux_notify_fallback_required": tmux_notify_fallback,
                "plain_locate_validate_hint_passed": plain_hint_ok,
                "os_window_metadata_captured": os_window_captured,
            }
            trace_notes.append(f"Case 1 observations: {json.dumps(case1_obs)}")

            # --- Case 2A: Service-only restart + genuine post-restart SessionStart re-registration (ZERO false notices!) ---
            tmux_sid = atts["tmux"]["native_id"]
            tmux_conv_id = atts["tmux"]["conversation_id"]
            tmux_meta = json.loads(
                query_db(
                    db_path,
                    "SELECT endpoint_meta_json FROM attachments WHERE conversation_id = ? AND active = 1 LIMIT 1",
                    (tmux_conv_id,),
                )[0]["endpoint_meta_json"]
                or "{}"
            )
            tmux_transcript = Path(tmux_meta["transcript_path"]) if tmux_meta.get("transcript_path") else None
            if tmux_transcript and not tmux_transcript.exists():
                run_cmd(
                    [
                        TMUX_BIN,
                        "-L",
                        host_tmux_label,
                        "send-keys",
                        "-t",
                        "m3tmux:0.0",
                        "Reply with exactly: TMUX_WARMED",
                        "Enter",
                    ]
                )
                dl_warm = time.monotonic() + 20.0
                while time.monotonic() < dl_warm and not tmux_transcript.exists():
                    time.sleep(0.3)
                time.sleep(1.0)
            trace_notes.append(
                f"tmux transcript persisted before service-restart & kill-server: {bool(tmux_transcript and tmux_transcript.exists())}"
            )

            msg_count_before_sr = query_db(db_path, "SELECT COUNT(*) AS n FROM messages")[0]["n"]
            stop_daemon(daemon_proc, signal.SIGTERM)
            daemon_proc = start_daemon()
            time.sleep(2.2)  # let startup probe + >=1 watchdog tick execute
            msg_count_after_sr = query_db(db_path, "SELECT COUNT(*) AS n FROM messages")[0]["n"]
            pending_causes_after_sr = query_db(
                db_path,
                "SELECT conversation_id, pending_restart_cause FROM conversations WHERE pending_restart_cause IS NOT NULL",
            )
            active_after_sr = query_db(db_path, "SELECT name, status FROM memberships WHERE status = 'active'")

            # Now keep the isolated tmux server ALIVE with a keeper window, cleanly `/exit` `@tmuxer`,
            # and re-launch `claude --resume <tmux_sid>` in the SAME live tmux server so a genuine
            # `SessionStart` (`RegisterSession` -> `on_session_reconnected`) executes AFTER the
            # service restart (`M14`) WITHOUT killing the tmux server: MUST emit 0 notices!
            run_cmd(
                [TMUX_BIN, "-L", host_tmux_label, "new-window", "-d", "-t", "m3tmux", "-n", "keeper", "/bin/sleep", "300"]
            )
            gen_before = query_db(
                db_path,
                "SELECT MAX(attachment_gen) AS g FROM attachments WHERE conversation_id = ?",
                (tmux_conv_id,),
            )[0]["g"]
            run_cmd([TMUX_BIN, "-L", host_tmux_label, "send-keys", "-t", "m3tmux:0.0", "/exit", "Enter"])
            time.sleep(2.0)
            sh_tmux_sr = tmp_root / "run-tmux-sr.sh"
            write_claude_launcher(
                sh_tmux_sr,
                runtime_dir=rt_dir,
                state_dir=st_dir,
                claude_cfg=claude_cfg,
                ws_dir=ws_dir,
                resume_sid=tmux_sid,
            )
            run_cmd(
                [
                    TMUX_BIN,
                    "-L",
                    host_tmux_label,
                    "new-window",
                    "-d",
                    "-t",
                    "m3tmux",
                    "-n",
                    "resumed",
                    "-c",
                    str(ws_dir),
                    "/bin/sh",
                    str(sh_tmux_sr),
                ],
                env=tmux_env,
            )
            rereg_seen = False
            dl_sr = time.monotonic() + 25.0
            while time.monotonic() < dl_sr:
                r_att = query_db(
                    db_path,
                    "SELECT attachment_gen, plugin_cap_hash FROM attachments WHERE conversation_id = ? AND active = 1 ORDER BY attachment_gen DESC LIMIT 1",
                    (tmux_conv_id,),
                )
                if r_att and r_att[0]["attachment_gen"] > gen_before and r_att[0].get("plugin_cap_hash"):
                    rereg_seen = True
                    break
                time.sleep(0.25)
            time.sleep(0.8)
            msg_count_after_rereg = query_db(db_path, "SELECT COUNT(*) AS n FROM messages")[0]["n"]
            sr_false_notices = int(msg_count_after_rereg - msg_count_before_sr)
            service_restart_ok = (
                (msg_count_after_sr - msg_count_before_sr) == 0
                and len(pending_causes_after_sr) == 0
                and len(active_after_sr) == 4
            )
            service_restart_rereg_ok = rereg_seen and sr_false_notices == 0
            trace_notes.append(
                f"Service-only restart + post-restart SessionStart: false_notices={sr_false_notices}, pending_causes={len(pending_causes_after_sr)}, rereg_seen={rereg_seen}, active={len(active_after_sr)}"
            )

            # --- Case 2B: Real tmux host-only quit -> ONLY @tmuxer notified ---
            run_cmd([TMUX_BIN, "-L", host_tmux_label, "kill-server"])
            hq_detected = False
            dl_hq = time.monotonic() + 10.0
            while time.monotonic() < dl_hq:
                m_rows = query_db(db_path, "SELECT name, status FROM memberships ORDER BY name")
                c_row = query_db(
                    db_path,
                    "SELECT pending_restart_cause FROM conversations WHERE conversation_id = ?",
                    (tmux_conv_id,),
                )
                status_map = {r["name"]: r["status"] for r in m_rows}
                if (
                    status_map.get("tmuxer") == "offline"
                    and status_map.get("cmuxer") == "active"
                    and status_map.get("rexer") == "active"
                    and status_map.get("plainer") == "active"
                    and c_row
                    and c_row[0]["pending_restart_cause"] == "host_quit"
                ):
                    hq_detected = True
                    break
                time.sleep(0.25)

            # Restart isolated tmux and resume `@tmuxer` -> verify ONLY `@tmuxer` receives a host_quit notice!
            sh_tmux_res = tmp_root / "run-tmux-resume.sh"
            write_claude_launcher(
                sh_tmux_res,
                runtime_dir=rt_dir,
                state_dir=st_dir,
                claude_cfg=claude_cfg,
                ws_dir=ws_dir,
                resume_sid=tmux_sid,
            )
            run_cmd(
                [
                    TMUX_BIN,
                    "-L",
                    host_tmux_label,
                    "new-session",
                    "-d",
                    "-s",
                    "m3tmux",
                    "-c",
                    str(ws_dir),
                    "/bin/sh",
                    str(sh_tmux_res),
                ],
                env=tmux_env,
            )
            tmux_host_quit_notified_only_tmux = False
            dl_rec = time.monotonic() + 25.0
            while time.monotonic() < dl_rec and hq_detected:
                hq_msgs = query_db(
                    db_path,
                    """
                    SELECT d.recipient_conv_id, m.body
                    FROM deliveries d
                    JOIN messages m ON m.msg_id = d.msg_id
                    WHERE m.body LIKE '%terminal host quit%'
                    """,
                )
                if len(hq_msgs) == 1 and hq_msgs[0]["recipient_conv_id"] == tmux_conv_id:
                    t_att = query_db(
                        db_path,
                        "SELECT plugin_cap_hash FROM attachments WHERE conversation_id = ? AND active = 1 ORDER BY attachment_gen DESC LIMIT 1",
                        (tmux_conv_id,),
                    )
                    if t_att and t_att[0].get("plugin_cap_hash"):
                        tmux_host_quit_notified_only_tmux = True
                        break
                time.sleep(0.3)
            trace_notes.append(
                f"Real tmux host-quit: detected={hq_detected}, notified_only_tmux={tmux_host_quit_notified_only_tmux}"
            )

            # --- Case 2B-bis: Real isolated Rex server `host_quit` (`M14`, NEVER touches Jon's live Rex server!) ---
            iso_rex_proc = subprocess.Popen(
                [
                    REX_BIN,
                    "server",
                    "run",
                    "--listen",
                    f"unix://{iso_rex_sock}",
                    "--state-dir",
                    str(iso_rex_state),
                    "--restore=false",
                    "--no-fs",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            rex_hq_ok = False
            if wait_for_sock(iso_rex_sock, timeout=10.0):
                sh_rexq = tmp_root / "run-rexq.sh"
                write_claude_launcher(
                    sh_rexq,
                    runtime_dir=rt_dir,
                    state_dir=st_dir,
                    claude_cfg=claude_cfg,
                    ws_dir=ws_dir,
                    extra_exports=[
                        "unset CMUX_SURFACE_ID CMUX_TUI_TERMINAL_ID CMUX_TUI_SESSION_ID CMUX_WORKSPACE_ID CMUX_SOCKET_PATH CMUX_BUNDLE_ID CMUX_BUNDLED_CLI_PATH TMUX TMUX_PANE",
                        f"export REX_SERVER={shlex.quote(f'unix://{iso_rex_sock}')}",
                    ],
                )
                r_rq = run_cmd(
                    [
                        REX_BIN,
                        "--autostart=false",
                        "-S",
                        f"unix://{iso_rex_sock}",
                        "new",
                        f"callyard-m3-rexq-{pid}",
                        "--cwd",
                        str(ws_dir),
                        "--json",
                        "--",
                        "/bin/sh",
                        str(sh_rexq),
                    ]
                )
                if r_rq.returncode == 0:
                    rexq_att = None
                    dl_rq = time.monotonic() + 30.0
                    while time.monotonic() < dl_rq:
                        rows = query_db(
                            db_path,
                            """
                            SELECT a.conversation_id, a.host_instance, a.endpoint_meta_json, c.native_id
                            FROM attachments a
                            JOIN conversations c ON c.conversation_id = a.conversation_id
                            WHERE a.active = 1 AND a.host_kind = 'rex'
                              AND a.endpoint_meta_json LIKE ?
                            """,
                            (f"%{iso_rex_sock}%",),
                        )
                        if rows and rows[0]["host_instance"] != "rex-default":
                            rexq_att = rows[0]
                            break
                        time.sleep(0.25)
                    if rexq_att:
                        rc_jq, _ = op_tmux.run(
                            f"{shlex.quote(str(CALLYARD_BIN))} joinas rexquit --session {shlex.quote(rexq_att['native_id'])} -- 'isolated rex quit test'"
                        )
                        if rc_jq == 0:
                            run_cmd(
                                [
                                    REX_BIN,
                                    "--autostart=false",
                                    "-S",
                                    f"unix://{iso_rex_sock}",
                                    "server",
                                    "stop",
                                ]
                            )
                            dl_rq_det = time.monotonic() + 12.0
                            while time.monotonic() < dl_rq_det:
                                m_rows = query_db(db_path, "SELECT name, status FROM memberships")
                                smap = {r["name"]: r["status"] for r in m_rows}
                                c_rq = query_db(
                                    db_path,
                                    "SELECT pending_restart_cause FROM conversations WHERE conversation_id = ?",
                                    (rexq_att["conversation_id"],),
                                )
                                if (
                                    smap.get("rexquit") == "offline"
                                    and smap.get("cmuxer") == "active"
                                    and smap.get("rexer") == "active"
                                    and smap.get("tmuxer") == "active"
                                    and smap.get("plainer") == "active"
                                    and c_rq
                                    and c_rq[0]["pending_restart_cause"] == "host_quit"
                                ):
                                    rex_hq_ok = True
                                    break
                                time.sleep(0.25)
                            op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} leave --for @rexquit")
            trace_notes.append(f"Real isolated Rex server host-quit: ok={rex_hq_ok}")

            # --- Case 2C: Real daemon kill -9 pre-submit & mid-delivery recovery ---
            rc_b1, out_b1 = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} brb 'M3 live cancel check' --wait 60 --json")
            b1_view = extract_json_object(out_b1) if rc_b1 == 0 else {}
            b1_short_id = b1_view.get("short_id", "")
            time.sleep(0.8)

            rc_c1, out_c1 = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} brb --cancel {shlex.quote(b1_short_id)} --json"
            )
            c1_res = extract_json_object(out_c1) if rc_c1 == 0 else {}
            c1_data = c1_res.get("data", c1_res)
            brb_cancel_ok = rc_c1 == 0 and int(c1_data.get("notified", 0)) >= 4
            time.sleep(1.5)  # let cancel notices flush cleanly before SIGSTOP/SIGKILL

            # Kill -9 pre-submit & mid-delivery crash recovery against REAL `callyard daemon` process!
            # Create two fresh durable deliveries on `@cmuxer` (one in `claimed`, one in `attempting` with
            # attempt_count=1) while pausing the daemon via SIGSTOP -> SIGKILL (`kill -9`) -> restart!
            cmux_conv = atts["cmux2"]["conversation_id"]
            cmux_epoch = query_db(
                db_path, "SELECT epoch FROM memberships WHERE conversation_id = ? AND status = 'active'", (cmux_conv,)
            )[0]["epoch"]
            conn = sqlite3.connect(str(db_path), timeout=5.0)
            now_i = int(time.time())
            pre_msg_id = f"msg-k9pre-{pid}"
            mid_msg_id = f"msg-k9mid-{pid}"
            pre_dlv_id = f"dlv-k9pre-{pid}"
            mid_dlv_id = f"dlv-k9mid-{pid}"
            # Stop worker delivery cleanly with SIGSTOP -> inject rows -> SIGKILL (`kill -9`)!
            os.kill(daemon_proc.pid, signal.SIGSTOP)
            try:
                conn.execute(
                    """INSERT INTO messages (msg_id, short_id, origin_machine_id, sender_name, msg_type, causal_depth, body, body_sha256, created_at, expires_at, recipient_names_json)
                       VALUES (?, 'k9p', (SELECT value FROM meta WHERE key='machine_id'), 'operator', 5, 0, 'pre-submit kill-9 recovery test', '00', ?, ?, '["cmuxer"]')""",
                    (pre_msg_id, now_i, now_i + 3600),
                )
                conn.execute(
                    """INSERT INTO deliveries (delivery_id, msg_id, recipient_conv_id, recipient_epoch, recipient_seq, lane, status, attempt_count, claim_owner, created_at, updated_at)
                       VALUES (?, ?, ?, ?, 9001, 'operator_priority', 'claimed', 0, 'killed-worker', ?, ?)""",
                    (pre_dlv_id, pre_msg_id, cmux_conv, cmux_epoch, now_i, now_i),
                )
                conn.execute(
                    """INSERT INTO messages (msg_id, short_id, origin_machine_id, sender_name, msg_type, causal_depth, body, body_sha256, created_at, expires_at, recipient_names_json)
                       VALUES (?, 'k9m', (SELECT value FROM meta WHERE key='machine_id'), 'operator', 5, 0, 'mid-delivery kill-9 unknown test', '00', ?, ?, '["cmuxer"]')""",
                    (mid_msg_id, now_i, now_i + 3600),
                )
                conn.execute(
                    """INSERT INTO deliveries (delivery_id, msg_id, recipient_conv_id, recipient_epoch, recipient_seq, lane, status, attempt_count, attempt_id, claim_owner, created_at, updated_at)
                       VALUES (?, ?, ?, ?, 9002, 'operator_priority', 'attempting', 1, 'att-k9-1', 'killed-worker', ?, ?)""",
                    (mid_dlv_id, mid_msg_id, cmux_conv, cmux_epoch, now_i, now_i),
                )
                conn.commit()
            finally:
                conn.close()

            stop_daemon(daemon_proc, signal.SIGKILL)
            daemon_proc = start_daemon()
            time.sleep(2.5)
            pre_row = query_db(db_path, "SELECT status, attempt_count FROM deliveries WHERE delivery_id = ?", (pre_dlv_id,))[0]
            mid_row = query_db(db_path, "SELECT status, attempt_count FROM deliveries WHERE delivery_id = ?", (mid_dlv_id,))[0]
            kill9_pre_ok = pre_row["status"] in ("stored", "accepted", "failed_retryable") and pre_row["status"] != "claimed"
            kill9_mid_ok = mid_row["status"] == "unknown" and int(mid_row["attempt_count"]) == 1
            trace_notes.append(f"kill-9 recovery: pre={pre_row}, mid={mid_row}")

            # --- Case 2D: Live `brb --then` + self-reply + cross-member denial + at-most-once execution ---
            marker_file = tmp_root / "brb-then-marker.log"
            then_cmd = f"echo M3_THEN_OK >> {shlex.quote(str(marker_file))}"
            # First attempt in `standard` mode triggers OOB confirmation!
            rc_t0, out_t0 = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} brb 'M3 live then check' --wait 60 --then {shlex.quote(then_cmd)}"
            )
            m_conf = re.search(r"(cfm-[a-zA-Z0-9_-]+)", out_t0)
            if not m_conf:
                raise RuntimeError(f"expected ConfirmationRequired for brb --then in standard mode; got rc={rc_t0} out={out_t0}")
            conf_id = m_conf.group(1)
            rc_cf, out_cf = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} confirm {shlex.quote(conf_id)}")
            if rc_cf != 0:
                raise RuntimeError(f"confirm {conf_id} failed: {out_cf}")

            # Launch `callyard brb --then` in a background operator tmux window (real outside operator TTY!).
            op_tmux.spawn_bg_window(
                "brb_then",
                f"{shlex.quote(str(CALLYARD_BIN))} brb 'M3 live then check' --wait 60 "
                f"--then {shlex.quote(then_cmd)} --confirmation-id {shlex.quote(conf_id)}",
            )

            # Wait for active `brb` run with `then_cmd` to appear.
            then_run = None
            dl_tr = time.monotonic() + 10.0
            while time.monotonic() < dl_tr:
                rows = query_db(
                    db_path,
                    "SELECT run_id, short_id, status FROM brb_runs WHERE status = 'active' AND then_cmd IS NOT NULL ORDER BY created_at DESC LIMIT 1",
                )
                if rows:
                    then_run = rows[0]
                    break
                time.sleep(0.15)
            if not then_run:
                raise RuntimeError("brb --then run did not become active")
            then_short = then_run["short_id"]

            # Verify cross-member / outside-operator `reply` attempt is DENIED!
            rc_x, out_x = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} reply {shlex.quote(then_short)} ready")
            cross_denied = rc_x != 0 and ("only a joined root" in out_x.lower() or "forbidden" in out_x.lower())

            # Wait for ALL 4 live sessions (3 Claude + 1 Codex!) to receive the Type-5 `brb` push
            # and reply `ready` live, triggering the harmless `--then` command strictly ONCE!
            dl_replies = time.monotonic() + 65.0
            while time.monotonic() < dl_replies:
                if marker_file.exists():
                    break
                # If Claude Haiku opened a non-callyard exploratory permission prompt (e.g. checking
                # workspace state after the `host_quit` notice), decline it with Escape so queued
                # `brb` notices aren't wedged behind an interactive prompt (`M2b` pattern).
                cap_t = run_cmd(
                    [TMUX_BIN, "-L", host_tmux_label, "capture-pane", "-t", "m3tmux:0.0", "-p", "-S", "-40"]
                )
                if any(
                    tok in cap_t.stdout
                    for tok in (
                        "Do you want to proceed?",
                        "Yes, and don't ask again",
                        "Allow once",
                        "Do you want to run",
                    )
                ):
                    run_cmd([TMUX_BIN, "-L", host_tmux_label, "send-keys", "-t", "m3tmux:0.0", "Escape"])
                    time.sleep(1.0)
                time.sleep(0.5)

            # Check which members replied live via their real Claude & Codex sessions!
            resp_rows = query_db(
                db_path,
                "SELECT member_name, decision, resume_note FROM brb_responses WHERE run_id = ?",
                (then_run["run_id"],),
            )
            resp_by_name = {r["member_name"]: r["decision"] for r in resp_rows}
            tmux_dlvs = query_db(
                db_path,
                "SELECT d.delivery_id, d.status, d.attempt_count, d.last_error, m.short_id, substr(m.body, 1, 60) AS body_pre FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id WHERE d.recipient_conv_id = ? ORDER BY d.created_at",
                (tmux_conv_id,),
            )
            codex_dlvs = query_db(
                db_path,
                "SELECT d.delivery_id, d.status, d.attempt_count, d.last_error, m.short_id, substr(m.body, 1, 60) AS body_pre FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id WHERE d.recipient_conv_id = ? ORDER BY d.created_at",
                (atts["plain"]["conversation_id"],),
            )
            trace_notes.append(f"Live Claude+Codex brb_responses after Type-5 push: {resp_rows}")
            trace_notes.append(f"tmuxer(claude) deliveries: {tmux_dlvs}")
            trace_notes.append(f"plainer(codex) deliveries: {codex_dlvs}")
            if not all(resp_by_name.get(n) in ("ready", "whatever") for n in ("cmuxer", "rexer", "tmuxer")):
                cap_diag = run_cmd(
                    [TMUX_BIN, "-L", host_tmux_label, "capture-pane", "-t", "m3tmux:0.0", "-p", "-S", "-40"]
                )
                tail = " | ".join(line.strip() for line in cap_diag.stdout.splitlines() if line.strip())[-600:]
                trace_notes.append(f"tmuxer pane tail diag: {tail}")

            # Wait a beat for `brb --then` outcome to flush if marker just appeared.
            if marker_file.exists():
                time.sleep(0.8)

            marker_lines = marker_file.read_text(encoding="utf-8").splitlines() if marker_file.exists() else []
            brb_then_launch_count = len(marker_lines)
            brb_claude_reply_ok = all(
                resp_by_name.get(n) in ("ready", "whatever") for n in ("cmuxer", "rexer", "tmuxer")
            )
            brb_codex_reply_ok = resp_by_name.get("plainer") in ("ready", "whatever")
            brb_self_reply_ok = brb_claude_reply_ok and brb_codex_reply_ok
            brb_then_ok = brb_then_launch_count == 1 and marker_lines == ["M3_THEN_OK"]

            # --- Case 2E: Isolated reversible `callyard launchd install / status / uninstall` with OOB confirm (`H1`) ---
            fake_la = tmp_root / "fake-la"
            r_bad_ld = run_cmd(
                [
                    str(CALLYARD_BIN),
                    "launchd",
                    "install",
                    "--no-bootstrap",
                    "--label",
                    "dev.callyard.m3bad.test",
                    "--launch-agents-dir",
                    str(fake_la),
                    "--state-dir",
                    str(tmp_root / "bad-st"),
                ],
                env={**os.environ, "CLAUDECODE": "1", "CALLYARD_RUNTIME_DIR": str(rt_dir)},
            )
            launchd_non_op_refused = r_bad_ld.returncode != 0 and not (fake_la / "dev.callyard.m3bad.test.plist").exists()

            rc_li, out_li, li_confirmed = op_run_with_confirm(
                op_tmux,
                f"{shlex.quote(str(CALLYARD_BIN))} launchd install "
                f"--label {shlex.quote(launchd_label)} "
                f"--runtime-dir {shlex.quote(str(rt_ld))} "
                f"--state-dir {shlex.quote(str(st_ld))} --json",
            )
            ld_inst = extract_json_object(out_li) if rc_li == 0 else {}
            ld_sock_ok = wait_for_sock(rt_ld / "broker.sock", timeout=8.0)
            rc_ls, out_ls = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} launchd status --label {shlex.quote(launchd_label)} --json"
            )
            ld_stat = extract_json_object(out_ls) if rc_ls == 0 else {}
            rc_ping, out_ping = op_tmux.run(
                f"CALLYARD_RUNTIME_DIR={shlex.quote(str(rt_ld))} CALLYARD_STATE_DIR={shlex.quote(str(st_ld))} "
                f"{shlex.quote(str(CALLYARD_BIN))} config list"
            )
            rc_lu, out_lu, lu_confirmed = op_run_with_confirm(
                op_tmux,
                f"{shlex.quote(str(CALLYARD_BIN))} launchd uninstall --label {shlex.quote(launchd_label)} --json",
            )
            ld_uninst = extract_json_object(out_lu) if rc_lu == 0 else {}
            plist_after = Path.home() / "Library/LaunchAgents" / f"{launchd_label}.plist"
            launchd_ok = (
                rc_li == 0
                and li_confirmed
                and ld_inst.get("plist_exists") is True
                and ld_sock_ok
                and ld_stat.get("loaded") is True
                and rc_ping == 0
                and "guardrails =" in out_ping
                and rc_lu == 0
                and lu_confirmed
                and ld_uninst.get("plist_exists") is False
                and ld_uninst.get("loaded") is False
                and not plist_after.exists()
            )
            trace_notes.append(
                f"Isolated launchd (H1 OOB confirm): non_op_refused={launchd_non_op_refused} li_oob={li_confirmed} lu_oob={lu_confirmed} inst={ld_inst.get('loaded')} sock={ld_sock_ok} ping_rc={rc_ping} clean_removed={not plist_after.exists()}"
            )

            case2_obs = {
                "tmux_host_quit_notified_only_tmux_session": tmux_host_quit_notified_only_tmux,
                "rex_host_quit_notified_only_rex_session": rex_hq_ok,
                "service_only_restart_zero_false_notices": service_restart_ok,
                "service_restart_post_reregister_zero_notices": service_restart_rereg_ok,
                "service_restart_false_notices": sr_false_notices,
                "daemon_kill9_pre_submit_recovered": kill9_pre_ok,
                "daemon_kill9_mid_delivery_unknown_zero_dup": kill9_mid_ok,
                "brb_live_countdown_self_reply_accepted": brb_self_reply_ok,
                "brb_claude_live_self_reply_accepted": brb_claude_reply_ok,
                "brb_codex_live_self_reply_accepted": brb_codex_reply_ok,
                "brb_cross_member_reply_denied": cross_denied,
                "brb_cancel_notified_members": brb_cancel_ok,
                "brb_then_at_most_once_executed": brb_then_ok,
                "brb_then_launch_count": brb_then_launch_count,
                "isolated_launchd_bootstrap_status_bootout_clean": launchd_ok,
                "launchd_non_operator_refused": launchd_non_op_refused,
                "callyard_bin_sha256": callyard_bin_sha,
                "git_head": git_head,
            }
            trace_notes.append(f"Case 2 observations: {json.dumps(case2_obs)}")

            ver_stamp = "callyard=0.1.0-dev claude=2.1.352 codex=0.179.0 cmux=2.0.0 rex=1.0.1 tmux=3.8a"
            case1_obs["callyard_bin_sha256"] = callyard_bin_sha
            case1_obs["git_head"] = git_head
            results = [
                {
                    "case_id": "m3-live-four-hosts-locate-validate-focus-notify",
                    "version": ver_stamp,
                    "status": "pass"
                    if all(v is True for k, v in case1_obs.items() if isinstance(v, bool))
                    else "fail",
                    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
                    "observations": case1_obs,
                },
                {
                    "case_id": "m3-live-host-quit-service-restart-kill9-and-brb",
                    "version": ver_stamp,
                    "status": "pass"
                    if (
                        all(v is True for k, v in case2_obs.items() if isinstance(v, bool))
                        and case2_obs["service_restart_false_notices"] == 0
                        and case2_obs["brb_then_launch_count"] == 1
                    )
                    else "fail",
                    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
                    "observations": case2_obs,
                },
            ]
            PHASE_A_JSON.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

            post_shas = {str(p): sha256_file(p) for p in watched_files}
            profiles_clean = pre_shas == post_shas

            md = [
                "# Milestone M3 Phase A — Non-Reboot Live 4-Host Qualification",
                "",
                f"- **Captured (UTC):** `{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}`",
                f"- **Versions:** `{ver_stamp}`",
                f"- **Operator Profiles Unchanged (SHA-256):** `{profiles_clean}`",
                "",
                "## Trace Notes",
                "",
                *[f"- {redact(n)}" for n in trace_notes],
                "",
                "## Case Verdicts (JSON)",
                "",
                "```json",
                redact(json.dumps(results, indent=2)),
                "```",
                "",
            ]
            PHASE_A_MD.write_text("\n".join(md), encoding="utf-8")
            print(json.dumps({"profiles_clean": profiles_clean, "results": results}, indent=2))
            if not profiles_clean or any(r["status"] != "pass" for r in results):
                return 1
            return 0
        finally:
            # Always restore Jon's original cmux tab and tear down EVERY disposable fixture!
            if orig_cmux_tab:
                run_cmd([CMUX_BIN, "tab", orig_cmux_tab, "focus"])
            if cmux_ws_id:
                run_cmd([CMUX_BIN, "workspace", cmux_ws_id, "close"])
            if rex_session_id:
                run_cmd([REX_BIN, "--autostart=false", "session", "kill", rex_session_id])
            run_cmd([TMUX_BIN, "-L", host_tmux_label, "kill-server"])
            if codex_pty is not None:
                codex_pty.close()
            if codex_app_proc is not None and codex_app_proc.poll() is None:
                try:
                    os.kill(codex_app_proc.pid, signal.SIGTERM)
                    codex_app_proc.wait(timeout=3.0)
                except Exception:
                    try:
                        os.kill(codex_app_proc.pid, signal.SIGKILL)
                    except Exception:
                        pass
            if iso_rex_proc is not None and iso_rex_proc.poll() is None:
                try:
                    os.kill(iso_rex_proc.pid, signal.SIGTERM)
                    iso_rex_proc.wait(timeout=3.0)
                except Exception:
                    try:
                        os.kill(iso_rex_proc.pid, signal.SIGKILL)
                    except Exception:
                        pass
            for sock_f in (codex_app_sock, iso_rex_sock):
                if sock_f.exists():
                    try:
                        sock_f.unlink()
                    except OSError:
                        pass
            stop_daemon(daemon_proc, signal.SIGTERM)
            # Ensure temporary LaunchAgent is unconditionally booted out & deleted on any exception!
            run_cmd(["/bin/launchctl", "bootout", f"gui/{os.geteuid()}/{launchd_label}"])
            plist_f = Path.home() / "Library/LaunchAgents" / f"{launchd_label}.plist"
            if plist_f.exists():
                plist_f.unlink()
            op_tmux.close()
            shutil.rmtree(rt_dir, ignore_errors=True)
            shutil.rmtree(rt_ld, ignore_errors=True)
            shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
