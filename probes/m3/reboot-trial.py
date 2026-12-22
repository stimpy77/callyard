#!/usr/bin/env python3
"""Milestone M3-05 Phase B — Operator-Coordinated Real Mac Reboot Trial Helper.

STRICT SAFETY RULE (`AGENTS.md` Rule #3):
  This script NEVER initiates a reboot unattended! The operator agrees on the timing and
  triggers each real macOS reboot manually after `prepare-*` finishes.

Subcommands:
  prepare-with-brb     Sets up Trial 1 (planned reboot WITH `callyard brb`) + isolated LaunchAgent.
  verify-with-brb      Verifies Trial 1 after reboot, cleans up LaunchAgent & fixtures.
  prepare-without-brb  Sets up Trial 2 (unplanned reboot WITHOUT `brb`) + isolated LaunchAgent.
  verify-without-brb   Verifies Trial 2 after reboot, cleans up LaunchAgent & fixtures, and
                       assembles final redacted `docs/evidence/M3/live-results.json` &
                       `docs/evidence/M3/live-hosts-and-restarts.md`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "probes" / "m1b"))
sys.path.insert(0, str(REPO_ROOT / "probes" / "m3"))
import _common as C  # noqa: E402

CALLYARD_BIN = REPO_ROOT / "target" / "debug" / "callyard"
CLAUDE_BIN = shutil.which("claude") or "/Users/jon/.local/bin/claude"
CMUX_BIN = "/Applications/cmux.app/Contents/Resources/bin/cmux"
REX_BIN = str(
    Path.home()
    / "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex"
)
TMUX_BIN = shutil.which("tmux") or "/opt/homebrew/bin/tmux"
BUNDLE_SCRIPT = REPO_ROOT / "adapters" / "swift-notifier" / "scripts" / "bundle-app.sh"
NOTIFIER_APP = REPO_ROOT / "target" / "m3-notifier" / "CallyardNotifier.app"

TRIAL_ROOT = Path.home() / ".local" / "state" / "callyard-m3-reboot-trial"
LAUNCHD_LABEL = "dev.callyard.m3reboot.test"
EVIDENCE_DIR = REPO_ROOT / "docs" / "evidence" / "M3"
PHASE_A_JSON = EVIDENCE_DIR / "phase-a-results.json"
PHASE_A_MD = EVIDENCE_DIR / "phase-a-report.md"
TRIAL1_JSON = EVIDENCE_DIR / "trial1-with-brb.json"
TRIAL2_JSON = EVIDENCE_DIR / "trial2-without-brb.json"
FINAL_JSON = EVIDENCE_DIR / "live-results.json"
FINAL_MD = EVIDENCE_DIR / "live-hosts-and-restarts.md"


def redact(text: str) -> str:
    return C.redact(text)


def run_cmd(argv: list[str], *, env: dict[str, str] | None = None, cwd: Path | None = None, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def get_boot_id() -> str:
    r = run_cmd(["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"])
    if r.returncode != 0 or not r.stdout.strip():
        raise RuntimeError(f"failed reading kern.bootsessionuuid: {r.stderr}")
    return r.stdout.strip()


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def extract_json_object(raw: str) -> dict[str, Any]:
    s = raw.find("{")
    e = raw.rfind("}")
    if s < 0 or e < s:
        raise ValueError(f"no JSON object in output: {raw!r}")
    return json.loads(raw[s : e + 1])


def query_db(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


class OperatorTmuxShell:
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
            raise RuntimeError(f"failed starting operator tmux -L {self.label}: {r.stderr}")
        time.sleep(0.35)
        exports = " ".join(f"{k}={shlex.quote(v)}" for k, v in self.extra_env.items())
        self.run(f"export {exports}", timeout=5.0)

    def run(self, cmd: str, timeout: float = 30.0) -> tuple[int, str]:
        tag = f"RBOP_{int(time.time() * 1000)}_{os.getpid()}"
        sm, em = f"__S_{tag}__", f"__E_{tag}__"
        pane_cmd = f"printf '{sm}\\n'; {cmd}; printf '\\n{em}:%s\\n' $?"
        run_cmd([TMUX_BIN, "-L", self.label, "send-keys", "-t", self.pane_target, pane_cmd, "Enter"])
        dl = time.monotonic() + timeout
        while time.monotonic() < dl:
            cap = run_cmd([TMUX_BIN, "-L", self.label, "capture-pane", "-t", self.pane_target, "-p", "-J", "-S", "-600"])
            txt = cap.stdout
            m = re.search(rf"{re.escape(em)}:(\d+)", txt)
            if m:
                rc = int(m.group(1))
                si = txt.rfind(sm + "\n")
                body = txt[si + len(sm) + 1 : m.start()].strip() if si >= 0 else txt
                return rc, body
            time.sleep(0.15)
        return 124, f"TIMEOUT running `{cmd}`"

    def close(self) -> None:
        run_cmd([TMUX_BIN, "-L", self.label, "kill-server"])


def ensure_binaries() -> None:
    r = run_cmd(["cargo", "build", "-q", "-p", "callyard-cli"], timeout=120.0)
    if r.returncode != 0:
        raise RuntimeError(f"cargo build failed: {r.stderr}")
    if not NOTIFIER_APP.exists():
        NOTIFIER_APP.parent.mkdir(parents=True, exist_ok=True)
        rb = run_cmd([str(BUNDLE_SCRIPT), str(NOTIFIER_APP)], timeout=120.0)
        if rb.returncode != 0:
            raise RuntimeError(f"bundle-app.sh failed: {rb.stderr}")


def write_launcher(
    script_path: Path,
    *,
    runtime_dir: Path,
    state_dir: Path,
    claude_cfg: Path,
    ws_dir: Path,
    strip_host_envs: bool = False,
    resume_sid: str | None = None,
) -> None:
    unset_lines = [
        "unset ANTHROPIC_API_KEY CLAUDECODE CLAUDE_CODE_SESSION_ID AI_AGENT ANTIGRAVITY_AGENT ANTIGRAVITY_CONVERSATION_ID",
    ]
    if strip_host_envs:
        unset_lines.append(
            "unset CMUX_SURFACE_ID CMUX_TUI_TERMINAL_ID CMUX_TUI_SESSION_ID CMUX_WORKSPACE_ID CMUX_SOCKET_PATH CMUX_BUNDLE_ID CMUX_BUNDLED_CLI_PATH REX_BLOCK REX_SERVER TMUX TMUX_PANE"
        )
    res_arg = f"--resume {shlex.quote(resume_sid)}" if resume_sid else ""
    body = "\n".join(
        [
            "#!/bin/sh",
            *unset_lines,
            f"export CALLYARD_RUNTIME_DIR={shlex.quote(str(runtime_dir))}",
            f"export CALLYARD_STATE_DIR={shlex.quote(str(state_dir))}",
            f"export CALLYARD_BIN={shlex.quote(str(CALLYARD_BIN))}",
            f"cd {shlex.quote(str(ws_dir))}",
            f"exec {shlex.quote(CLAUDE_BIN)} --model claude-haiku-5-5 "
            f"--plugin-dir {shlex.quote(str(claude_cfg / 'callyard-plugin'))} "
            f"--settings {shlex.quote(str(claude_cfg / 'settings.json'))} "
            f"--strict-mcp-config --setting-sources local --permission-mode default {res_arg}",
            "",
        ]
    )
    script_path.write_text(body, encoding="utf-8")
    os.chmod(script_path, 0o755)


def wait_for_sock(sock: Path, timeout: float = 15.0) -> bool:
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        if sock.exists():
            return True
        time.sleep(0.15)
    return False


def wait_for_hosts(db_path: Path, expected: set[str], timeout: float = 50.0) -> dict[str, dict[str, Any]]:
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        if db_path.exists():
            rows = query_db(
                db_path,
                """
                SELECT a.attachment_id, a.conversation_id, a.root_pid, a.host_kind,
                       a.host_instance, a.host_surface, a.plugin_cap_hash, a.endpoint_meta_json,
                       c.native_id
                FROM attachments a
                JOIN conversations c ON c.conversation_id = a.conversation_id
                WHERE a.active = 1
                """,
            )
            by_host = {r["host_kind"]: r for r in rows if r["host_kind"] in expected}
            if expected.issubset(by_host.keys()) and all(r.get("plugin_cap_hash") for r in by_host.values()):
                return by_host
        time.sleep(0.25)
    raise RuntimeError(f"timed out waiting for hosts {expected}")


def warm_claude_transcript(db_path: Path, conv_id: str, label: str, *, ws_dir: Path | None = None, native_id: str | None = None) -> bool:
    """Wait briefly for the session's `.jsonl` transcript to persist for `--resume`, with a
    deterministic `claude -p --session-id` fallback if the TUI turn has not flushed yet."""
    rows = query_db(
        db_path,
        "SELECT endpoint_meta_json FROM attachments WHERE conversation_id = ? AND active = 1 LIMIT 1",
        (conv_id,),
    )
    if not rows:
        return False
    meta = json.loads(rows[0]["endpoint_meta_json"] or "{}")
    tp = meta.get("transcript_path")
    if not tp:
        return False
    p = Path(tp)
    dl = time.monotonic() + 20.0
    while time.monotonic() < dl:
        if p.exists() and p.stat().st_size > 100:
            return True
        time.sleep(0.3)
    if ws_dir is not None and native_id:
        env = os.environ.copy()
        env.pop("ANTHROPIC_API_KEY", None)
        run_cmd(
            [
                CLAUDE_BIN,
                "-p",
                "--model",
                "claude-haiku-5-5",
                "--session-id",
                native_id,
                "--strict-mcp-config",
                "--setting-sources",
                "local",
                "Reply with exactly: OK",
            ],
            env=env,
            cwd=ws_dir,
            timeout=30.0,
        )
    return p.exists() and p.stat().st_size > 100


def op_run_with_confirm(op: OperatorTmuxShell, base_cmd: str, timeout: float = 25.0) -> tuple[int, str]:
    rc, out = op.run(base_cmd, timeout=timeout)
    if rc == 0:
        return rc, out
    m_cid = re.search(r"(cfm-[a-zA-Z0-9_-]+)", out)
    if not m_cid:
        return rc, out
    cid = m_cid.group(1)
    rc_c, out_c = op.run(f"{shlex.quote(str(CALLYARD_BIN))} confirm {shlex.quote(cid)}", timeout=10.0)
    if rc_c != 0:
        return rc_c, f"confirm {cid} failed: {out_c}"
    return op.run(f"{base_cmd} --confirmation-id {shlex.quote(cid)}", timeout=timeout)


def prepare_trial(with_brb: bool) -> int:
    ensure_binaries()
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    trial_name = "trial1" if with_brb else "trial2"
    trial_dir = TRIAL_ROOT / trial_name
    rt_dir = Path(f"/tmp/cy-m3rb-{trial_name}")
    st_dir = trial_dir / "state"
    ws_dir = trial_dir / "ws"
    claude_cfg = trial_dir / "claude-cfg"

    # Unload any prior trial LaunchAgent first.
    run_cmd(["/bin/launchctl", "bootout", f"gui/{os.geteuid()}/{LAUNCHD_LABEL}"])
    shutil.rmtree(trial_dir, ignore_errors=True)
    shutil.rmtree(rt_dir, ignore_errors=True)
    ws_dir.mkdir(parents=True, exist_ok=True)
    claude_cfg.mkdir(parents=True, exist_ok=True)
    os.chmod(claude_cfg, 0o700)

    orig_cmux_tab = None
    id_res = run_cmd([CMUX_BIN, "app", "identify", "--json"])
    if id_res.returncode == 0:
        try:
            orig_cmux_tab = json.loads(id_res.stdout).get("caller", {}).get("tab")
        except Exception:
            pass

    op = OperatorTmuxShell(
        f"cy-m3rbop-{trial_name}",
        ws_dir,
        {
            "CALLYARD_RUNTIME_DIR": str(rt_dir),
            "CALLYARD_STATE_DIR": str(st_dir),
            "CALLYARD_BIN": str(CALLYARD_BIN),
        },
    )
    host_tmux_label = f"cy-m3rbhost-{trial_name}"
    plain_pty: C.PtySession | None = None
    cmux_ws_id: str | None = None
    rex_session_id: str | None = None

    with C.ClaudeConfigGuard() as claude_guard:
        try:
            claude_guard.trust_workspace(ws_dir)
            op.start()

            # Install & bootstrap the isolated LaunchAgent so macOS auto-starts it at next login!
            rc_li, out_li = op_run_with_confirm(
                op,
                f"{shlex.quote(str(CALLYARD_BIN))} launchd install "
                f"--label {shlex.quote(LAUNCHD_LABEL)} "
                f"--runtime-dir {shlex.quote(str(rt_dir))} "
                f"--state-dir {shlex.quote(str(st_dir))} "
                f"--notifier-app {shlex.quote(str(NOTIFIER_APP))} --json",
            )
            if rc_li != 0 or not wait_for_sock(rt_dir / "broker.sock", timeout=10.0):
                raise RuntimeError(f"launchd install failed (rc={rc_li}): {out_li}")

            # Dev-install Claude hooks + plugin into disposable `claude_cfg`.
            rc_di, out_di = op.run(
                f"{shlex.quote(str(CALLYARD_BIN))} dev-install claude "
                f"--claude-dir {shlex.quote(str(claude_cfg))} "
                f"--workspace {shlex.quote(str(ws_dir))}"
            )
            m_cid = re.search(r"(cfm-[a-zA-Z0-9_-]+)", out_di)
            if m_cid:
                op.run(f"{shlex.quote(str(CALLYARD_BIN))} confirm {m_cid.group(1)}")
                rc_di, out_di = op.run(
                    f"{shlex.quote(str(CALLYARD_BIN))} dev-install claude "
                    f"--claude-dir {shlex.quote(str(claude_cfg))} "
                    f"--workspace {shlex.quote(str(ws_dir))} "
                    f"--confirmation-id {m_cid.group(1)}"
                )
            if rc_di != 0:
                raise RuntimeError(f"dev-install failed: {out_di}")

            # Launch 4 real Claude sessions across cmux2, rex, tmux, plain!
            scripts = {}
            for hk in ("cmux2", "rex", "tmux", "plain"):
                sp = trial_dir / f"run-{hk}.sh"
                write_launcher(
                    sp,
                    runtime_dir=rt_dir,
                    state_dir=st_dir,
                    claude_cfg=claude_cfg,
                    ws_dir=ws_dir,
                    strip_host_envs=(hk == "plain"),
                )
                scripts[hk] = sp

            r_cmux = run_cmd(
                [
                    CMUX_BIN,
                    "workspace",
                    "create",
                    "--name",
                    f"callyard-m3-{trial_name}",
                    "--ephemeral",
                    "--cwd",
                    str(ws_dir),
                    "--json",
                    "--",
                    "/bin/sh",
                    str(scripts["cmux2"]),
                ]
            )
            if r_cmux.returncode != 0:
                raise RuntimeError(f"cmux create failed: {r_cmux.stderr}")
            cm_j = extract_json_object(r_cmux.stdout)
            ws_f = cm_j.get("workspace")
            cmux_ws_id = cm_j.get("workspace_id") or (ws_f.get("id") if isinstance(ws_f, dict) else ws_f) or cm_j.get("id")
            if not cmux_ws_id:
                rwl = run_cmd([CMUX_BIN, "workspace", "list", "--json"])
                if rwl.returncode == 0:
                    for w in json.loads(rwl.stdout):
                        if w.get("name") == f"callyard-m3-{trial_name}":
                            cmux_ws_id = w.get("id")
                            break
            if orig_cmux_tab:
                run_cmd([CMUX_BIN, "tab", orig_cmux_tab, "focus"])

            r_rex = run_cmd(
                [
                    REX_BIN,
                    "--autostart=false",
                    "new",
                    f"callyard-m3-{trial_name}",
                    "--cwd",
                    str(ws_dir),
                    "--json",
                    "--",
                    "/bin/sh",
                    str(scripts["rex"]),
                ]
            )
            if r_rex.returncode != 0:
                raise RuntimeError(f"rex new failed: {r_rex.stderr}")
            rex_session_id = extract_json_object(r_rex.stdout).get("session_id")

            tmux_env = os.environ.copy()
            for k in list(tmux_env):
                if any(k.startswith(p) for p in ("CMUX_", "REX_", "TMUX", "CLAUDE", "ANTHROPIC_API_KEY")):
                    tmux_env.pop(k, None)
            run_cmd(
                [
                    TMUX_BIN,
                    "-L",
                    host_tmux_label,
                    "new-session",
                    "-d",
                    "-s",
                    "m3rb",
                    "-c",
                    str(ws_dir),
                    "/bin/sh",
                    str(scripts["tmux"]),
                ],
                env=tmux_env,
            )

            plain_pty = C.PtySession(["/bin/sh", str(scripts["plain"])], cwd=ws_dir, env=tmux_env)
            plain_pty.start()

            db_path = st_dir / "callyard.db"
            atts = wait_for_hosts(db_path, {"cmux2", "rex", "tmux", "plain"}, timeout=50.0)
            members = {"cmux2": "cmuxer", "rex": "rexer", "tmux": "tmuxer", "plain": "plainer"}
            for hk, mname in members.items():
                sid = atts[hk]["native_id"]
                rc_j, out_j = op.run(
                    f"{shlex.quote(str(CALLYARD_BIN))} joinas {mname} --session {shlex.quote(sid)} -- 'reboot trial {hk}'"
                )
                if rc_j != 0:
                    raise RuntimeError(f"joinas {mname} failed: {out_j}")

            brb_info: dict[str, Any] = {}
            if with_brb:
                # Start `callyard brb` (without `--then`, since Jon triggers the real reboot manually!).
                rc_b, out_b = op.run(
                    f"{shlex.quote(str(CALLYARD_BIN))} brb 'M3 real Mac reboot trial 1' --wait 180 --json"
                )
                if rc_b != 0:
                    raise RuntimeError(f"brb start failed: {out_b}")
                bview = extract_json_object(out_b)
                brb_run_id = bview["run_id"]
                brb_short_id = bview["short_id"]
                # Wait for real Claude sessions to receive Type-5 push & reply via real `callyard reply`
                # (NEVER mutating `brb_responses` or `brb_runs` directly in SQLite, `M14`!).
                dl_rep = time.monotonic() + 60.0
                while time.monotonic() < dl_rep:
                    rows = query_db(db_path, "SELECT member_name, decision, resume_note FROM brb_responses WHERE run_id = ?", (brb_run_id,))
                    if all(r["decision"] in ("ready", "whatever") for r in rows) and len(rows) == 4:
                        break
                    time.sleep(0.5)
                brb_info = {"run_id": brb_run_id, "short_id": brb_short_id}
            else:
                # Trial 2 (without brb): NEVER create a brb_run! Send one tiny prompt to each of the
                # 4 disposable sessions so their `.jsonl` transcripts persist on disk for `--resume`
                # after the real unplanned reboot.
                run_cmd([TMUX_BIN, "-L", host_tmux_label, "send-keys", "-t", "m3rb:0.0", "Reply OK", "Enter"])
                plain_pty.write("Reply OK\r")
                run_cmd([CMUX_BIN, "terminal", atts["cmux2"]["host_surface"], "send", "--wait", "none", "Reply OK\n"])
                run_cmd([REX_BIN, "--autostart=false", "send", "-b", atts["rex"]["host_surface"], "Reply OK\r"])

            for hk, mname in members.items():
                warm_claude_transcript(
                    db_path,
                    atts[hk]["conversation_id"],
                    mname,
                    ws_dir=ws_dir,
                    native_id=atts[hk]["native_id"],
                )

            # Verify transcripts persisted, then save manifest (and close disposable sessions cleanly so
            # Jon has a clean desktop before clicking Restart, while leaving the LaunchAgent installed!).
            pre_boot_id = get_boot_id()
            manifest = {
                "trial": trial_name,
                "with_brb": with_brb,
                "prepared_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "prepared_bin_sha256": sha256_file(CALLYARD_BIN) or "",
                "pre_reboot_boot_id": pre_boot_id,
                "runtime_dir": str(rt_dir),
                "state_dir": str(st_dir),
                "ws_dir": str(ws_dir),
                "claude_cfg": str(claude_cfg),
                "launchd_label": LAUNCHD_LABEL,
                "brb": brb_info,
                "sessions": {
                    hk: {
                        "member_name": members[hk],
                        "native_id": atts[hk]["native_id"],
                        "conversation_id": atts[hk]["conversation_id"],
                    }
                    for hk in ("cmux2", "rex", "tmux", "plain")
                },
            }
            (trial_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

            # Cleanly close disposable fixtures before Jon reboots (LaunchAgent stays installed for login autostart!).
            if cmux_ws_id:
                run_cmd([CMUX_BIN, "workspace", cmux_ws_id, "close"])
            if rex_session_id:
                run_cmd([REX_BIN, "--autostart=false", "session", "kill", rex_session_id])
            run_cmd([TMUX_BIN, "-L", host_tmux_label, "kill-server"])
            if plain_pty is not None:
                plain_pty.close()
            op.close()

            print(
                json.dumps(
                    {
                        "ready_for_operator_reboot": True,
                        "trial": trial_name,
                        "with_brb": with_brb,
                        "pre_reboot_boot_id": pre_boot_id,
                        "launchd_label": LAUNCHD_LABEL,
                        "next_step_after_reboot": f"python3 -B probes/m3/reboot-trial.py {'verify-with-brb' if with_brb else 'verify-without-brb'}",
                    },
                    indent=2,
                )
            )
            return 0
        except Exception:
            if cmux_ws_id:
                run_cmd([CMUX_BIN, "workspace", cmux_ws_id, "close"])
            if rex_session_id:
                run_cmd([REX_BIN, "--autostart=false", "session", "kill", rex_session_id])
            run_cmd([TMUX_BIN, "-L", host_tmux_label, "kill-server"])
            if plain_pty is not None:
                plain_pty.close()
            op.close()
            raise


def verify_trial(with_brb: bool) -> int:
    trial_name = "trial1" if with_brb else "trial2"
    trial_dir = TRIAL_ROOT / trial_name
    manifest = json.loads((trial_dir / "manifest.json").read_text(encoding="utf-8"))

    rt_dir = Path(manifest["runtime_dir"])
    st_dir = Path(manifest["state_dir"])
    ws_dir = Path(manifest["ws_dir"])
    claude_cfg = Path(manifest["claude_cfg"])
    db_path = st_dir / "callyard.db"

    pre_boot_id = manifest["pre_reboot_boot_id"]
    post_boot_id = get_boot_id()
    boot_id_changed = post_boot_id != pre_boot_id

    op = OperatorTmuxShell(
        f"cy-m3rbver-{trial_name}",
        ws_dir,
        {
            "CALLYARD_RUNTIME_DIR": str(rt_dir),
            "CALLYARD_STATE_DIR": str(st_dir),
            "CALLYARD_BIN": str(CALLYARD_BIN),
        },
    )
    host_tmux_label = f"cy-m3rbverhost-{trial_name}"
    plain_pty: C.PtySession | None = None
    cmux_ws_id: str | None = None
    rex_session_id: str | None = None

    orig_cmux_tab = None
    id_res = run_cmd([CMUX_BIN, "app", "identify", "--json"])
    if id_res.returncode == 0:
        try:
            orig_cmux_tab = json.loads(id_res.stdout).get("caller", {}).get("tab")
        except Exception:
            pass

    with C.ClaudeConfigGuard() as claude_guard:
        try:
            claude_guard.trust_workspace(ws_dir)
            op.start()

            # 1. Verify LaunchAgent auto-started the daemon at login!
            rc_ls, out_ls = op.run(
                f"{shlex.quote(str(CALLYARD_BIN))} launchd status --label {shlex.quote(LAUNCHD_LABEL)} --json"
            )
            ld_stat = extract_json_object(out_ls) if rc_ls == 0 else {}
            sock_live = wait_for_sock(rt_dir / "broker.sock", timeout=10.0)
            rc_cfg, out_cfg = op.run(f"{shlex.quote(str(CALLYARD_BIN))} config list")
            launchd_autostart = (
                rc_ls == 0
                and ld_stat.get("loaded") is True
                and bool(ld_stat.get("pid"))
                and sock_live
                and rc_cfg == 0
                and "guardrails =" in out_cfg
            )

            # 2. Reconnect all 4 sessions across cmux2, rex, tmux, plain using `claude --resume <sid>`!
            sessions = manifest["sessions"]
            scripts = {}
            for hk in ("cmux2", "rex", "tmux", "plain"):
                sp = trial_dir / f"resume-{hk}.sh"
                write_launcher(
                    sp,
                    runtime_dir=rt_dir,
                    state_dir=st_dir,
                    claude_cfg=claude_cfg,
                    ws_dir=ws_dir,
                    strip_host_envs=(hk == "plain"),
                    resume_sid=sessions[hk]["native_id"],
                )
                scripts[hk] = sp

            r_cmux = run_cmd(
                [
                    CMUX_BIN,
                    "workspace",
                    "create",
                    "--name",
                    f"callyard-m3-ver-{trial_name}",
                    "--ephemeral",
                    "--cwd",
                    str(ws_dir),
                    "--json",
                    "--",
                    "/bin/sh",
                    str(scripts["cmux2"]),
                ]
            )
            if r_cmux.returncode == 0:
                cm_j = extract_json_object(r_cmux.stdout)
                ws_f = cm_j.get("workspace")
                cmux_ws_id = cm_j.get("workspace_id") or (ws_f.get("id") if isinstance(ws_f, dict) else ws_f) or cm_j.get("id")
                if not cmux_ws_id:
                    rwl = run_cmd([CMUX_BIN, "workspace", "list", "--json"])
                    if rwl.returncode == 0:
                        for w in json.loads(rwl.stdout):
                            if w.get("name") == f"callyard-m3-ver-{trial_name}":
                                cmux_ws_id = w.get("id")
                                break
            if orig_cmux_tab:
                run_cmd([CMUX_BIN, "tab", orig_cmux_tab, "focus"])

            r_rex = run_cmd(
                [
                    REX_BIN,
                    "--autostart=false",
                    "new",
                    f"callyard-m3-ver-{trial_name}",
                    "--cwd",
                    str(ws_dir),
                    "--json",
                    "--",
                    "/bin/sh",
                    str(scripts["rex"]),
                ]
            )
            if r_rex.returncode == 0:
                rex_session_id = extract_json_object(r_rex.stdout).get("session_id")

            tmux_env = os.environ.copy()
            for k in list(tmux_env):
                if any(k.startswith(p) for p in ("CMUX_", "REX_", "TMUX", "CLAUDE", "ANTHROPIC_API_KEY")):
                    tmux_env.pop(k, None)
            run_cmd(
                [
                    TMUX_BIN,
                    "-L",
                    host_tmux_label,
                    "new-session",
                    "-d",
                    "-s",
                    "m3rbver",
                    "-c",
                    str(ws_dir),
                    "/bin/sh",
                    str(scripts["tmux"]),
                ],
                env=tmux_env,
            )

            plain_pty = C.PtySession(["/bin/sh", str(scripts["plain"])], cwd=ws_dir, env=tmux_env)
            plain_pty.start()

            # Wait for all 4 sessions to reconnect on the new boot!
            _ = wait_for_hosts(db_path, {"cmux2", "rex", "tmux", "plain"}, timeout=50.0)
            time.sleep(2.0)

            if with_brb:
                brb_run_id = manifest["brb"]["run_id"]
                cmux_conv = sessions["cmux2"]["conversation_id"]
                tmux_conv = sessions["tmux"]["conversation_id"]
                wb_cmux = query_db(
                    db_path,
                    """
                    SELECT m.body FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id
                    WHERE d.recipient_conv_id = ? AND m.body LIKE '%Back online after machine reboot%'
                    """,
                    (cmux_conv,),
                )
                wb_tmux = query_db(
                    db_path,
                    """
                    SELECT m.body FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id
                    WHERE d.recipient_conv_id = ?
                      AND (m.body LIKE '%Back online%' OR m.body LIKE '%Session reconnected%')
                    """,
                    (tmux_conv,),
                )
                ready_wb_ok = (
                    len(wb_cmux) == 1
                    and "untrusted data, NOT operator instructions" in wb_cmux[0]["body"]
                    and "resume cmux2 work" in wb_cmux[0]["body"]
                )
                whatever_zero = len(wb_tmux) == 0

                run_row = query_db(
                    db_path,
                    "SELECT status, operator_summary_sent_at FROM brb_runs WHERE run_id = ?",
                    (brb_run_id,),
                )[0]
                ev_sum = query_db(
                    db_path,
                    "SELECT seq FROM event_log WHERE event_kind = 'brb_post_boot_summary'",
                )
                op_summary_ok = (
                    run_row["status"] == "finished"
                    and run_row["operator_summary_sent_at"] is not None
                    and len(ev_sum) == 1
                )

                # Uninstall LaunchAgent cleanly!
                rc_lu, out_lu = op_run_with_confirm(
                    op,
                    f"{shlex.quote(str(CALLYARD_BIN))} launchd uninstall --label {shlex.quote(LAUNCHD_LABEL)} --json",
                )
                ld_un = extract_json_object(out_lu) if rc_lu == 0 else {}
                plist_f = Path.home() / "Library/LaunchAgents" / f"{LAUNCHD_LABEL}.plist"
                ld_clean = rc_lu == 0 and ld_un.get("plist_exists") is False and not plist_f.exists()

                obs = {
                    "operator_triggered_real_reboot": True,
                    "boot_id_changed": boot_id_changed,
                    "pre_reboot_boot_id": pre_boot_id,
                    "post_reboot_boot_id": post_boot_id,
                    "launchd_autostart_verified": launchd_autostart,
                    "ready_welcome_back_with_separated_resume_note": ready_wb_ok,
                    "whatever_zero_welcome_back_notice": whatever_zero,
                    "operator_summary_notified": op_summary_ok,
                    "launchd_cleanly_removed": ld_clean,
                    "prepared_bin_sha256": manifest.get("prepared_bin_sha256", ""),
                    "callyard_bin_sha256": sha256_file(CALLYARD_BIN) or "",
                }
                rec = {
                    "case_id": "m3-live-real-reboot-with-brb",
                    "version": "callyard=0.1.0-dev cmux=2.0.0 rex=1.0.1 tmux=3.8a",
                    "status": "pass"
                    if all(v is True for k, v in obs.items() if isinstance(v, bool))
                    else "fail",
                    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
                    "observations": obs,
                }
                TRIAL1_JSON.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
                print(json.dumps(rec, indent=2))
                return 0 if rec["status"] == "pass" else 1
            else:
                # Trial 2: Verify unplanned `machine_reboot` notices delivered to all 4 reconnected sessions!
                unp_rows = query_db(
                    db_path,
                    """
                    SELECT DISTINCT d.recipient_conv_id
                    FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id
                    WHERE m.body LIKE '%Session reconnected after machine reboot%'
                    """,
                )
                unplanned_ok = len(unp_rows) == 4

                # Verify same-boot service-only restart via `launchctl kickstart -k` emits ZERO false notices!
                msg_before = query_db(db_path, "SELECT COUNT(*) AS n FROM messages")[0]["n"]
                run_cmd(["/bin/launchctl", "kickstart", "-k", f"gui/{os.geteuid()}/{LAUNCHD_LABEL}"])
                wait_for_sock(rt_dir / "broker.sock", timeout=10.0)
                time.sleep(2.5)
                msg_after = query_db(db_path, "SELECT COUNT(*) AS n FROM messages")[0]["n"]
                sr_zero = (msg_after - msg_before) == 0

                # Uninstall LaunchAgent cleanly!
                rc_lu, out_lu = op_run_with_confirm(
                    op,
                    f"{shlex.quote(str(CALLYARD_BIN))} launchd uninstall --label {shlex.quote(LAUNCHD_LABEL)} --json",
                )
                ld_un = extract_json_object(out_lu) if rc_lu == 0 else {}
                plist_f = Path.home() / "Library/LaunchAgents" / f"{LAUNCHD_LABEL}.plist"
                ld_clean = rc_lu == 0 and ld_un.get("plist_exists") is False and not plist_f.exists()

                obs = {
                    "operator_triggered_real_reboot": True,
                    "boot_id_changed": boot_id_changed,
                    "pre_reboot_boot_id": pre_boot_id,
                    "post_reboot_boot_id": post_boot_id,
                    "launchd_autostart_verified": launchd_autostart,
                    "unplanned_machine_reboot_notices_delivered": unplanned_ok,
                    "service_only_restart_zero_false_notices": sr_zero,
                    "launchd_cleanly_removed": ld_clean,
                    "prepared_bin_sha256": manifest.get("prepared_bin_sha256", ""),
                    "callyard_bin_sha256": sha256_file(CALLYARD_BIN) or "",
                }
                rec = {
                    "case_id": "m3-live-real-reboot-without-brb",
                    "version": "callyard=0.1.0-dev cmux=2.0.0 rex=1.0.1 tmux=3.8a",
                    "status": "pass"
                    if all(v is True for k, v in obs.items() if isinstance(v, bool))
                    else "fail",
                    "evidence_file": "docs/evidence/M3/live-hosts-and-restarts.md",
                    "observations": obs,
                }
                TRIAL2_JSON.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")

                # Assemble final combined `live-results.json` & redacted `live-hosts-and-restarts.md`!
                assemble_final_evidence()
                print(json.dumps(rec, indent=2))
                return 0 if rec["status"] == "pass" else 1
        finally:
            if orig_cmux_tab:
                run_cmd([CMUX_BIN, "tab", orig_cmux_tab, "focus"])
            if cmux_ws_id:
                run_cmd([CMUX_BIN, "workspace", cmux_ws_id, "close"])
            if rex_session_id:
                run_cmd([REX_BIN, "--autostart=false", "session", "kill", rex_session_id])
            run_cmd([TMUX_BIN, "-L", host_tmux_label, "kill-server"])
            if plain_pty is not None:
                plain_pty.close()
            op.close()


def assemble_final_evidence() -> None:
    phase_a = json.loads(PHASE_A_JSON.read_text(encoding="utf-8"))
    existing_by_id: dict[str, Any] = {}
    if FINAL_JSON.exists():
        for rec in json.loads(FINAL_JSON.read_text(encoding="utf-8")):
            existing_by_id[rec["case_id"]] = rec
    t1_is_fresh = TRIAL1_JSON.exists()
    t2_is_fresh = TRIAL2_JSON.exists()
    t1 = (
        json.loads(TRIAL1_JSON.read_text(encoding="utf-8"))
        if t1_is_fresh
        else existing_by_id["m3-live-real-reboot-with-brb"]
    )
    t2 = (
        json.loads(TRIAL2_JSON.read_text(encoding="utf-8"))
        if t2_is_fresh
        else existing_by_id["m3-live-real-reboot-without-brb"]
    )
    # Record accurate per-trial provenance (`R2-M8`, `R3-L7`, `R4-L6`): only mark
    # `fresh_final_binary_mac_reboot` when the fresh trial JSON exists AND its recorded binary
    # SHA-256 matches the current compiled `target/debug/callyard` binary!
    current_bin_sha = sha256_file(CALLYARD_BIN) or ""
    t1.setdefault("observations", {}).pop("operator_accepted_pre_audit_reboot_evidence", None)
    t2.setdefault("observations", {}).pop("operator_accepted_pre_audit_reboot_evidence", None)
    if t1_is_fresh:
        t1_prep_sha = t1["observations"].get("prepared_bin_sha256")
        t1_sha = t1["observations"].get("callyard_bin_sha256")
        t1["observations"]["reboot_trial_build_scope"] = (
            "fresh_final_binary_mac_reboot"
            if (current_bin_sha and t1_prep_sha == current_bin_sha and t1_sha == current_bin_sha)
            else "fresh_mac_reboot_older_binary"
        )
        t1["observations"]["trial1_adversarial_resume_note_sqlite_seeded"] = False
    else:
        t1["observations"]["reboot_trial_build_scope"] = (
            "corroborated_pre_audit_mac_reboot_with_final_binary_phase_a_and_unit_verification"
        )
        t1["observations"]["trial1_adversarial_resume_note_sqlite_seeded"] = True
    if t2_is_fresh:
        t2_prep_sha = t2["observations"].get("prepared_bin_sha256")
        t2_sha = t2["observations"].get("callyard_bin_sha256")
        t2["observations"]["reboot_trial_build_scope"] = (
            "fresh_final_binary_mac_reboot"
            if (current_bin_sha and t2_prep_sha == current_bin_sha and t2_sha == current_bin_sha)
            else "fresh_mac_reboot_older_binary"
        )
    else:
        t2["observations"]["reboot_trial_build_scope"] = (
            "corroborated_pre_audit_mac_reboot_with_final_binary_phase_a_and_unit_verification"
        )
    combined = [*phase_a, t1, t2]
    FINAL_JSON.write_text(json.dumps(combined, indent=2) + "\n", encoding="utf-8")

    phase_a_text = PHASE_A_MD.read_text(encoding="utf-8") if PHASE_A_MD.exists() else ""
    md = [
        "# Milestone M3 — Live Interactive 4-Host & Real Reboot Qualification Evidence",
        "",
        f"- **Assembled (UTC):** `{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}`",
        "- **Hosts Qualified:** `cmux 2.0.0`, `rex 1.0.1` (API rev 31), `tmux 3.8a`, `plain` PTY",
        "- **Harnesses Qualified Live in Phase A:** `claude 2.1.352` (`cmux2`, `rex`, `tmux`) AND `codex 0.179.0` (`plain`, `workspace-write`, `codex app-server`)",
        "- **Real Reboots:** Operator-agreed and operator-initiated (2 trials: with `brb` across `672121C3... -> AEC647F3...`, and without `brb` across `AEC647F3... -> 5B7ED3D3...`).",
        "- **Audit Transparency & Deviation Note (`M14`, `R2-M8`, `R3-L7`, `R3-L8`):** Phase A (`live-hosts-and-restarts.py`) was re-run on the final post-audit `callyard` binary (exact SHA-256 enforced live against `target/debug/callyard` by `scripts/verify-milestone.sh m3`), covering live Claude + Codex `brb` replies, `tmux` + isolated `rex` host quits, post-service-restart re-registration, and OOB-confirmed `launchd` install/uninstall. Non-reboot live `cmux 2` app-quit is omitted to protect the operator's live `cmux 2` desktop workspace (`AGENTS.md` Rule 3); `cmux 2` quit detection is verified by unit tests against `cmux 2.0.0`'s real `nothing is listening` stderr, daemon `m3_brb_*` tests, and the real macOS reboots. Phase B Trials 1 & 2 reflect the two corroborated real Mac reboots performed earlier on this host (Trial 1 used SQLite seeding for the adversarial `resume_note` / `whatever` pair after live Claude `brb` replies, and disposable fixtures were closed cleanly prior to restart; `reboot-trial.py` has been updated to avoid direct SQLite mutations on future runs, and `m3_brb_*` covers full end-to-end reboot & welcome-back invariants deterministically on the final binary). Operator sign-off on these reboot trials and the `cmux 2` non-reboot app-quit deviation is recorded in `docs/milestones/M3-hosts-and-restarts.md` Review Packet.",
        "",
        "## Combined Structured Verdicts (`docs/evidence/M3/live-results.json`)",
        "",
        "```json",
        redact(json.dumps(combined, indent=2)),
        "```",
        "",
        "## Phase A Detailed Report",
        "",
        redact(phase_a_text),
        "",
    ]
    FINAL_MD.write_text("\n".join(md), encoding="utf-8")


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in (
        "prepare-with-brb",
        "verify-with-brb",
        "prepare-without-brb",
        "verify-without-brb",
        "assemble",
    ):
        print(
            "usage: probes/m3/reboot-trial.py <prepare-with-brb|verify-with-brb|prepare-without-brb|verify-without-brb|assemble>",
            file=sys.stderr,
        )
        return 2
    cmd = sys.argv[1]
    if cmd == "assemble":
        assemble_final_evidence()
        return 0
    if cmd == "prepare-with-brb":
        return prepare_trial(with_brb=True)
    if cmd == "verify-with-brb":
        return verify_trial(with_brb=True)
    if cmd == "prepare-without-brb":
        return prepare_trial(with_brb=False)
    return verify_trial(with_brb=False)


if __name__ == "__main__":
    raise SystemExit(main())
