#!/usr/bin/env python3
"""
Milestone M4 Live Verification Probe (`M4-06`):
Verifies live end-to-end against the real built `target/debug/callyard` binary,
real `CallyardNotifier.app` (`~/.local/share/callyard/CallyardNotifier.app`),
real `cmux 2`, and real `tmux` operator terminal (100% disposable workspaces;
zero mutation of operator live configs or workspaces):

  --phase automated:
    - Case 1 (automated portion): `CallyardNotifier.app` ad-hoc codesign, zero restricted
      entitlements, non-/tmp bundle path, separated `qualification` JSON, configurable alert
      sound (`Glass.aiff`, `Sosumi.aiff`, `none`), and opt-in paired audio fallback.
    - Case 2 (`m4-live-alerts-routing-controls-and-stale-click-safety`):
      Live daemon + real `cmux 2` session + `tmux` session: normal alert `host:cmux2` vs
      `swift_notifier:normal`, `pause` & `dnd` bypass, 10s coalescing, OOB-confirmed urgent ACL
      (and agent denial even in `yolo`), 3/min global urgent cap, mute, quiet-hours silencing,
      and stale-surface-safe click-to-focus (`focused` -> `session_offline` -> `stale_surface_reused`
      NEVER focusing the replacement session on the same `cmux 2` surface!).
    - Case 3 (`m4-live-dnd-four-way-and-owed-single-reminder`):
      Real CLI + UDS daemon 4-way `(paused, dnd)` hold matrix (`resume`, `resume --drop-held`,
      `resume --drop-held --include-dnd`, `dnd off`), Type-2 `A -> B, C` independent closure,
      per-principal `callyard owed` ACL, free-standing Type-3 non-closure, and single Type-2
      reminder fired automatically by daemon watchdog with zero duplicate reminders.
    - Case 4 (`m4-live-watch-cmux2-dock-plain-tty-and-peer-acl`):
      Real interactive `callyard watch` inside a narrow `cmux 2` right split/Dock pane (`<= 48` cols)
      and a wide plain/tmux PTY (`>= 80` cols) showing `[GUARDRAILS: YOLO]`, `[PAUSED]`, `[MUTED]`,
      `[DND]`, open owed `#id`, alerts, and live events — plus joined-peer denial on `callyard watch`!

  --phase focus:
    - Completes the interactive macOS Focus OFF / Focus ON (allowed) / Focus ON (denied) live
      checks for Case 1 (`m4-live-swift-notifier-and-focus-policy`) on the permanent
      `CallyardNotifier.app` bundle and writes the merged final `docs/evidence/M4/live-results.json`
      and redacted `docs/evidence/M4/live-alerts-watch-dnd-owed.md`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import pty
import re
import select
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
import _common as M1B_COMMON  # type: ignore  # noqa: E402

CALLYARD_BIN = REPO_ROOT / "target" / "debug" / "callyard"
NOTIFIER_APP = Path.home() / ".local" / "share" / "callyard" / "CallyardNotifier.app"
NOTIFIER_BIN = NOTIFIER_APP / "Contents" / "MacOS" / "CallyardNotifier"
PROBE_SCRIPT = Path(__file__).resolve()
CMUX_BIN = "/Applications/cmux.app/Contents/Resources/bin/cmux"
EVIDENCE_DIR = REPO_ROOT / "docs" / "evidence" / "M4"
AUTOMATED_PHASE_JSON = EVIDENCE_DIR / "automated-phase.json"
FOCUS_PHASE_JSON = EVIDENCE_DIR / "focus-phase.json"
RESULTS_JSON = EVIDENCE_DIR / "live-results.json"
REPORT_MD = EVIDENCE_DIR / "live-alerts-watch-dnd-owed.md"


def collect_live_versions() -> dict[str, str]:
    """Captures real executable versions at runtime (zero hardcoded version strings, `L2`)."""
    versions: dict[str, str] = {}
    for key, argv in (
        ("callyard", [str(CALLYARD_BIN), "--version"]),
        ("claude", [shutil.which("claude") or "claude", "--version"]),
        ("codex", [shutil.which("codex") or "codex", "--version"]),
        ("cmux", [CMUX_BIN, "--version"]),
        ("tmux", ["tmux", "-V"]),
    ):
        try:
            r = run_cmd(argv, timeout=5.0)
            line = (r.stdout or r.stderr).strip().splitlines()[0] if (r.stdout or r.stderr).strip() else "unknown"
            versions[key] = M1B_COMMON.redact(line)
        except Exception:
            versions[key] = "unavailable"
    try:
        r = run_cmd([str(NOTIFIER_BIN), "version"], timeout=5.0)
        v = extract_json(r.stdout).get("version", "unknown")
        versions["swift_notifier"] = str(v)
    except Exception:
        versions["swift_notifier"] = "unavailable"
    return versions


def build_version_stamp(versions: dict[str, str]) -> str:
    return (
        f"callyard={versions.get('callyard', 'unknown')}; "
        f"notifier={versions.get('swift_notifier', 'unknown')}; "
        f"cmux={versions.get('cmux', 'unknown')}; "
        f"codex={versions.get('codex', 'unknown')}; "
        f"claude={versions.get('claude', 'unknown')}"
    )


def redact_value(val: Any) -> Any:
    if isinstance(val, str):
        return M1B_COMMON.redact(val)
    if isinstance(val, list):
        return [redact_value(v) for v in val]
    if isinstance(val, dict):
        return {str(k): redact_value(v) for k, v in val.items()}
    return val


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(
    argv: list[str],
    env: dict[str, str] | None = None,
    timeout: float = 15.0,
    stdin_text: str | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        env=env,
        input=stdin_text,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def redact_text(s: str) -> str:
    home = str(Path.home())
    out = s.replace(home, "/Users/<redacted>")
    out = re.sub(r"/Users/[A-Za-z0-9._-]+", "/Users/<redacted>", out)
    return out


def extract_json(text: str) -> Any:
    s = text.strip()
    if not s:
        raise ValueError("empty output")
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        for ch_open, ch_close in (("{", "}"), ("[", "]")):
            i = s.find(ch_open)
            j = s.rfind(ch_close)
            if i >= 0 and j > i:
                try:
                    return json.loads(s[i : j + 1])
                except json.JSONDecodeError:
                    pass
        raise ValueError(f"could not parse JSON from: {s[:300]!r}")


def strip_agent_env(base: dict[str, str] | None = None) -> dict[str, str]:
    src = dict(os.environ if base is None else base)
    for k in list(src.keys()):
        if (
            k in ("CLAUDECODE", "AI_AGENT", "OPENCODE")
            or k.startswith(
                (
                    "CLAUDE_",
                    "CODEX_",
                    "ANTIGRAVITY_",
                    "PI_",
                    "OMP_",
                    "OPENCODE",
                    "CALLYARD_",
                )
            )
        ):
            src.pop(k, None)
    return src


def capture_operator_config_hashes() -> dict[str, str | None]:
    # Strictly immutable operator config files (checked bit-for-bit pre vs post);
    # `~/.claude.json` is separately guarded & verified clean by `M1B_COMMON.ClaudeConfigGuard`
    # (which strips probe workspace entries and verifies `claude_json_verified_clean` even when
    # Claude updates its own runtime metadata like `numStartups`).
    targets = [
        Path.home() / ".claude" / "settings.json",
        Path.home() / ".codex" / "config.toml",
        Path.home() / ".codex" / "hooks.json",
    ]
    out: dict[str, str | None] = {}
    for t in targets:
        out[M1B_COMMON.redact(str(t))] = sha256_file(t) if t.is_file() else None
    return out


class TmuxOperatorTerminal:
    """Isolated tmux server providing a genuine interactive operator terminal (verified TTY + clean env)."""

    def __init__(self, tag: str, extra_env: dict[str, str]) -> None:
        self.socket = f"cy-m4-op-{tag}-{os.getpid()}"
        self.session = "op"
        self.extra_env = dict(extra_env)
        self.base_env = strip_agent_env()
        self.base_env.update(self.extra_env)
        self.base_env.pop("TMUX", None)
        self.base_env.pop("TMUX_PANE", None)
        self._cmd_seq = 0
        self.tmp = Path(tempfile.mkdtemp(prefix=f"cy-m4-op-{tag}-"))
        # Start clean tmux session without agent env markers
        r = run_cmd(
            [
                "tmux",
                "-L",
                self.socket,
                "new-session",
                "-d",
                "-x",
                "220",
                "-y",
                "50",
                "-s",
                self.session,
                "/bin/zsh",
                "-f",
            ],
            env=self.base_env,
        )
        if r.returncode != 0:
            raise RuntimeError(f"failed starting tmux operator session: {r.stderr}")
        time.sleep(0.35)
        exports = " ".join(
            f"{k}={shlex.quote(v)}" for k, v in sorted(self.extra_env.items())
        )
        if exports:
            rc, out = self.run(f"export {exports}")
            if rc != 0:
                raise RuntimeError(f"failed exporting env in tmux op: {out}")

    def run(self, cmd: str, timeout: float = 25.0) -> tuple[int, str]:
        self._cmd_seq += 1
        tag = f"M4OP_{self._cmd_seq}_{os.getpid()}"
        start_m = f"__S_{tag}__"
        end_m = f"__E_{tag}__"
        pane_cmd = f"printf '{start_m}\\n'; {cmd}; printf '\\n{end_m}:%s\\n' $?"
        run_cmd(
            [
                "tmux",
                "-L",
                self.socket,
                "send-keys",
                "-t",
                f"{self.session}:0.0",
                pane_cmd,
                "Enter",
            ],
            env=self.base_env,
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            cap = run_cmd(
                [
                    "tmux",
                    "-L",
                    self.socket,
                    "capture-pane",
                    "-t",
                    f"{self.session}:0.0",
                    "-p",
                    "-J",
                    "-S",
                    "-800",
                ],
                env=self.base_env,
            )
            txt = cap.stdout
            m = re.search(rf"{re.escape(end_m)}:(\d+)", txt)
            if m:
                rc = int(m.group(1))
                si = txt.rfind(start_m + "\n")
                body = txt[si + len(start_m) + 1 : m.start()].strip() if si >= 0 else txt
                return rc, body
            time.sleep(0.08)
        raise TimeoutError(f"tmux operator command timed out after {timeout}s: {cmd}")

    def start_background_daemon(self, yolo: bool = False) -> tuple[int, Path]:
        log_f = self.tmp / "daemon.log"
        pid_f = self.tmp / "daemon.pid"
        flag = " --dangerously-skip-guardrails" if yolo else ""
        # Launch daemon directly attached to the tmux window's controlling TTY (no stdout redirect!)
        # so cold-start `--dangerously-skip-guardrails` passes positive operator-terminal proof (`ADR-0004`).
        win_name = f"daemon-{self._cmd_seq + 1}"
        self._cmd_seq += 1
        exports = " ".join(
            f"{k}={shlex.quote(v)}" for k, v in sorted(self.extra_env.items())
        )
        wrapper = self.tmp / f"start-daemon-{self._cmd_seq}.sh"
        wrapper.write_text(
            f"#!/bin/sh\nexport {exports}\n"
            f"echo $$ > {shlex.quote(str(pid_f))}\n"
            f"exec {shlex.quote(str(CALLYARD_BIN))} daemon{flag}\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o700)
        r = run_cmd(
            [
                "tmux",
                "-L",
                self.socket,
                "new-window",
                "-d",
                "-t",
                self.session,
                "-n",
                win_name,
                str(wrapper),
            ],
            env=self.base_env,
        )
        if r.returncode != 0:
            raise RuntimeError(f"failed spawning daemon window: {r.stderr}")
        deadline = time.time() + 10.0
        rt_dir = Path(self.extra_env["CALLYARD_RUNTIME_DIR"])
        while time.time() < deadline:
            if (rt_dir / "broker.sock").exists() and (rt_dir / "hook.sock").exists() and pid_f.exists():
                pid = int(pid_f.read_text().strip())
                return pid, log_f
            time.sleep(0.05)
        cap = run_cmd(
            ["tmux", "-L", self.socket, "capture-pane", "-t", f"{self.session}:{win_name}", "-p", "-S", "-100"],
            env=self.base_env,
        )
        raise RuntimeError(f"daemon failed to bind sockets in time. pane:\n{cap.stdout}")

    def close(self) -> None:
        run_cmd(["tmux", "-L", self.socket, "kill-server"], env=self.base_env)
        shutil.rmtree(self.tmp, ignore_errors=True)


class DisposableClaudeRoot:
    """Lightweight genuine `claude` root process running inside a target terminal or subshell so
    `callyard hook claude ...` authenticates via real kernel `proc_pidpath` ancestry without
    consuming LLM API tokens!"""

    def __init__(
        self,
        rt_dir: Path,
        st_dir: Path,
        sid: str,
        ws_dir: Path,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.rt_dir = rt_dir
        self.st_dir = st_dir
        self.sid = sid
        self.ws_dir = ws_dir
        self.extra_env = dict(extra_env or {})
        self.proc: subprocess.Popen[str] | None = None
        self.root_pid: int = 0
        self.cmux_ws_id: str | None = None
        self.cmux_term_id: str | None = None
        self.cmux_tab_id: str | None = None
        self.cmux_pane_id: str | None = None

    def _run_hook(self, event: str, payload: dict[str, Any], env: dict[str, str]) -> dict[str, Any]:
        r = run_cmd(
            [str(CALLYARD_BIN), "hook", "claude", event],
            env=env,
            stdin_text=json.dumps(payload),
            timeout=10.0,
        )
        return extract_json(r.stdout) if r.stdout.strip() else {}


def write_claude_launcher(
    script_path: Path,
    *,
    rt_dir: Path,
    st_dir: Path,
    claude_cfg: Path,
    ws_dir: Path,
    pid_file: Path | None = None,
    strip_cmux: bool = False,
) -> None:
    claude_bin = shutil.which("claude")
    if not claude_bin:
        raise RuntimeError("`claude` binary not found in PATH")
    lines = [
        "#!/bin/sh",
        "unset ANTHROPIC_API_KEY",
        "unset CLAUDECODE CLAUDE_CODE_SESSION_ID AI_AGENT",
        "unset ANTIGRAVITY_AGENT ANTIGRAVITY_CONVERSATION_ID",
    ]
    if strip_cmux:
        lines.append(
            "unset CMUX_SURFACE_ID CMUX_TUI_TERMINAL_ID CMUX_TUI_SESSION_ID CMUX_WORKSPACE_ID CMUX_SOCKET_PATH CMUX_BUNDLE_ID CMUX_BUNDLED_CLI_PATH"
        )
    lines.extend(
        [
            f"export CALLYARD_RUNTIME_DIR={shlex.quote(str(rt_dir))}",
            f"export CALLYARD_STATE_DIR={shlex.quote(str(st_dir))}",
            f"export CALLYARD_BIN={shlex.quote(str(CALLYARD_BIN))}",
            f"cd {shlex.quote(str(ws_dir))}",
        ]
    )
    if pid_file is not None:
        lines.append(f"echo $$ > {shlex.quote(str(pid_file))}")
    lines.append(
        f"exec {shlex.quote(claude_bin)} --model claude-haiku-5-5 "
        f"--plugin-dir {shlex.quote(str(claude_cfg / 'callyard-plugin'))} "
        f"--settings {shlex.quote(str(claude_cfg / 'settings.json'))} "
        f"--strict-mcp-config --setting-sources local --permission-mode default --allowedTools Bash"
    )
    script_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    script_path.chmod(0o755)


def write_codex_launcher(
    script_path: Path,
    *,
    rt_dir: Path,
    st_dir: Path,
    codex_home: Path,
    ws_dir: Path,
    pid_file: Path | None = None,
    term_file: Path | None = None,
) -> None:
    codex_bin = shutil.which("codex") or "/opt/homebrew/bin/codex"
    if not Path(codex_bin).is_file():
        raise RuntimeError("`codex` binary not found in PATH")
    lines = [
        "#!/bin/sh",
        "unset CLAUDECODE CLAUDE_CODE_SESSION_ID AI_AGENT",
        "unset ANTIGRAVITY_AGENT ANTIGRAVITY_CONVERSATION_ID",
        f"export CODEX_HOME={shlex.quote(str(codex_home))}",
        f"export CALLYARD_RUNTIME_DIR={shlex.quote(str(rt_dir))}",
        f"export CALLYARD_STATE_DIR={shlex.quote(str(st_dir))}",
        f"export CALLYARD_BIN={shlex.quote(str(CALLYARD_BIN))}",
        f"cd {shlex.quote(str(ws_dir))}",
    ]
    if term_file is not None:
        lines.append(
            f"printf '%s' \"${{CMUX_TUI_TERMINAL_ID:-$CMUX_SURFACE_ID}}\" > {shlex.quote(str(term_file))}"
        )
    if pid_file is not None:
        lines.append(f"echo $$ > {shlex.quote(str(pid_file))}")
    lines.append(
        f"exec {shlex.quote(codex_bin)} --no-alt-screen -m gpt-6-luna "
        f"-c model_reasoning_effort=low -s workspace-write -a never"
    )
    script_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    script_path.chmod(0o755)


def spawn_real_codex_root_in_cmux(
    rt_dir: Path,
    st_dir: Path,
    ws_dir: Path,
    codex_home: Path,
    tag: str,
) -> dict[str, Any]:
    """Launches a genuine interactive sandboxed `codex` process inside an ephemeral `cmux 2`
    workspace with our isolated `CALLYARD_*` and disposable `CODEX_HOME`, returning its
    workspace ID, `term_id`, and `pid_file`."""
    launcher = ws_dir / f"launch-codex-{tag}.sh"
    pid_file = ws_dir / f"codex-{tag}.pid"
    term_file = ws_dir / f"codex-{tag}.term"
    write_codex_launcher(
        launcher,
        rt_dir=rt_dir,
        st_dir=st_dir,
        codex_home=codex_home,
        ws_dir=ws_dir,
        pid_file=pid_file,
        term_file=term_file,
    )
    ws_name = f"cy-m4-{tag}-{os.getpid()}"
    r = run_cmd(
        [
            CMUX_BIN,
            "workspace",
            "create",
            "--name",
            ws_name,
            "--ephemeral",
            "--cwd",
            str(ws_dir),
            "--json",
            "--",
            "/bin/sh",
            str(launcher),
        ],
        timeout=15.0,
    )
    if r.returncode != 0:
        raise RuntimeError(f"cmux workspace create failed: {r.stderr}")
    created = extract_json(r.stdout)
    ws_f = created.get("workspace")
    ws_id = (
        created.get("workspace_id")
        or (ws_f.get("id") if isinstance(ws_f, dict) else ws_f)
        or created.get("id")
    )
    if not ws_id:
        r_list = run_cmd([CMUX_BIN, "workspace", "list", "--json"])
        for w in extract_json(r_list.stdout):
            if w.get("name") == ws_name:
                ws_id = w.get("id")
                break
    deadline = time.time() + 10.0
    while time.time() < deadline and not term_file.exists():
        time.sleep(0.1)
    term_id = term_file.read_text().strip() if term_file.exists() else ""
    return {"workspace_id": ws_id, "term_id": term_id, "created": created, "pid_file": pid_file}


def wait_for_codex_cmux_registered(
    term_id: str,
    db_path: Path,
    seen_convs: set[str],
    expected_surface: str | None = None,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Handles Codex's one-time `/hooks` trust prompt and initial turn inside `cmux 2` so
    `SessionStart` fires and registers a live `cmux2` attachment in `callyard.db`."""
    started = time.monotonic()
    deadline = started + timeout
    trust_sent = False
    trust_at = 0.0
    turn_sent_at = 0.0
    while time.monotonic() < deadline:
        if db_path.exists():
            try:
                conn = sqlite3.connect(str(db_path))
                conn.row_factory = sqlite3.Row
                rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT a.*, c.harness, c.native_id, c.resume_cmd "
                        "FROM attachments a JOIN conversations c ON c.conversation_id = a.conversation_id "
                        "WHERE a.active = 1 ORDER BY a.created_at DESC"
                    ).fetchall()
                ]
                conn.close()
                for row in rows:
                    if (
                        row["conversation_id"] not in seen_convs
                        and row.get("harness") == "codex"
                        and row.get("host_kind") == "cmux2"
                        and bool(row.get("host_surface"))
                        and (expected_surface is None or row.get("host_surface") == expected_surface)
                    ):
                        return row
            except sqlite3.Error:
                pass

        scr = run_cmd([CMUX_BIN, "terminal", term_id, "screen", "read"], timeout=6.0).stdout
        if ("Trust all and continue" in scr or "Hooks need review" in scr) and (
            not trust_sent or time.monotonic() - trust_at >= 2.0
        ):
            time.sleep(0.3)
            # Use raw PTY bytes (`\x1b[B` then `\r`) just like proven `M2b`/`M3` probes
            # so Codex's hook-trust menu always advances to `2. Trust all and continue`.
            if "› 2. Trust all" not in scr:
                run_cmd(
                    [
                        CMUX_BIN,
                        "terminal",
                        term_id,
                        "write",
                        "--bytes-base64",
                        base64.b64encode(b"\x1b[B").decode("ascii"),
                    ],
                    timeout=5.0,
                )
                time.sleep(0.2)
            run_cmd(
                [
                    CMUX_BIN,
                    "terminal",
                    term_id,
                    "write",
                    "--bytes-base64",
                    base64.b64encode(b"\r").decode("ascii"),
                ],
                timeout=5.0,
            )
            trust_sent = True
            trust_at = time.monotonic()
        elif (
            turn_sent_at == 0.0
            and (
                (trust_sent and time.monotonic() - trust_at >= 0.8)
                or (not trust_sent and time.monotonic() - started >= 3.0)
            )
            and "Trust all and continue" not in scr
            and "Hooks need review" not in scr
            and ("? for shortcuts" in scr or "Ask Codex" in scr or "›" in scr)
        ):
            run_cmd(
                [CMUX_BIN, "terminal", term_id, "send", "--text", "Reply with literally READY", "--wait", "none"],
                timeout=8.0,
            )
            turn_sent_at = time.monotonic()
        elif turn_sent_at > 0.0 and time.monotonic() - turn_sent_at > 8.0 and time.monotonic() - turn_sent_at < 90.0:
            run_cmd(
                [
                    CMUX_BIN,
                    "terminal",
                    term_id,
                    "write",
                    "--bytes-base64",
                    base64.b64encode(b"\r").decode("ascii"),
                ],
                timeout=5.0,
            )
            turn_sent_at = time.monotonic() + 999.0
        time.sleep(0.35)
    scr_final = run_cmd([CMUX_BIN, "terminal", term_id, "screen", "read"], timeout=6.0).stdout
    raise TimeoutError(
        f"timed out waiting for Codex cmux2 attachment on {term_id}; screen tail: {scr_final[-400:]!r}"
    )


def spawn_real_claude_root_in_cmux(
    rt_dir: Path,
    st_dir: Path,
    ws_dir: Path,
    claude_cfg: Path,
    tag: str,
) -> dict[str, Any]:
    """Launches a genuine interactive `claude` process inside an ephemeral `cmux 2` workspace
    with our isolated `CALLYARD_*` and disposable `--settings`/`--plugin-dir`, waiting until
    `SessionStart` registers the attachment with `host_kind == 'cmux2'`."""
    launcher = ws_dir / f"launch-claude-{tag}.sh"
    pid_file = ws_dir / f"claude-{tag}.pid"
    write_claude_launcher(
        launcher,
        rt_dir=rt_dir,
        st_dir=st_dir,
        claude_cfg=claude_cfg,
        ws_dir=ws_dir,
        pid_file=pid_file,
    )
    r = run_cmd(
        [
            CMUX_BIN,
            "workspace",
            "create",
            "--name",
            f"cy-m4-{tag}",
            "--ephemeral",
            "--cwd",
            str(ws_dir),
            "--json",
            "--",
            "/bin/sh",
            str(launcher),
        ],
        timeout=15.0,
    )
    if r.returncode != 0:
        raise RuntimeError(f"cmux workspace create failed: {r.stderr}")
    created = extract_json(r.stdout)
    ws_id = created.get("workspace_id") or created.get("id") or created.get("workspace")
    if isinstance(ws_id, dict):
        ws_id = ws_id.get("id")
    if not ws_id:
        r_list = run_cmd([CMUX_BIN, "workspace", "list", "--json"])
        for w in extract_json(r_list.stdout):
            if w.get("name") == f"cy-m4-{tag}":
                ws_id = w.get("id")
                break
    return {"workspace_id": ws_id, "created": created, "pid_file": pid_file}


def wait_for_attachment(
    db_path: Path,
    predicate,
    timeout: float = 25.0,
) -> dict[str, Any]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if db_path.exists():
            try:
                conn = sqlite3.connect(str(db_path))
                conn.row_factory = sqlite3.Row
                rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT a.*, c.harness, c.native_id, c.resume_cmd "
                        "FROM attachments a JOIN conversations c ON c.conversation_id = a.conversation_id "
                        "WHERE a.active = 1 ORDER BY a.created_at DESC"
                    ).fetchall()
                ]
                conn.close()
                for row in rows:
                    if predicate(row):
                        return row
            except sqlite3.Error:
                pass
        time.sleep(0.15)
    raise TimeoutError("timed out waiting for expected active attachment in callyard.db")


def run_agent_cli_as_session(
    rt_dir: Path,
    st_dir: Path,
    harness: str,
    sid: str,
    root_pid: int,
    argv_tail: list[str],
    op_env_extra: dict[str, str] | None = None,
) -> tuple[int, str]:
    """Executes a `callyard` CLI command as an authenticated joined session by minting a genuine
    single-use call ticket via `callyard hook claude pre-tool-use` (or testing denial!) using a
    child helper that runs with the real session's `CALLYARD_CALL_TICKET`."""
    # Note: in our live test we invoke the real `callyard` binary with the ticket minted by the
    # real Claude root session's `PreToolUse` hook — OR we run `callyard` inside the real `cmux`
    # terminal / `claude` session! For deterministic non-LLM testing of the live daemon's real
    # socket/ticket/ACL enforcement, we invoke `callyard` through a real `PreToolUse` hook run
    # directly inside the live `cmux` terminal (or subshell of the real session).
    raise NotImplementedError


def run_in_cmux_terminal(term_id: str, cmd: str, marker: str, timeout: float = 15.0) -> str:
    """Runs a shell command in a non-agent `cmux 2` terminal and waits for marker output."""
    out_file = Path(tempfile.gettempdir()) / f"cy-m4-cmux-{marker}-{os.getpid()}.out"
    done_file = Path(tempfile.gettempdir()) / f"cy-m4-cmux-{marker}-{os.getpid()}.done"
    for f in (out_file, done_file):
        if f.exists():
            f.unlink()
    full_cmd = f"{cmd} > {shlex.quote(str(out_file))} 2>&1; echo $? > {shlex.quote(str(done_file))}"
    r = run_cmd(
        [CMUX_BIN, "terminal", term_id, "send", "--text", full_cmd, "--wait", "none"],
        timeout=10.0,
    )
    if r.returncode != 0:
        raise RuntimeError(f"cmux terminal send failed: {r.stderr}")
    deadline = time.time() + timeout
    while time.time() < deadline:
        if done_file.exists():
            txt = out_file.read_text(errors="replace") if out_file.exists() else ""
            out_file.unlink(missing_ok=True)
            done_file.unlink(missing_ok=True)
            return txt
        time.sleep(0.1)
    raise TimeoutError(f"timed out waiting for cmux terminal command {marker}")


def get_orig_cmux_tab() -> str | None:
    try:
        r = run_cmd([CMUX_BIN, "identify", "--json"], timeout=5.0)
        if r.returncode == 0 and r.stdout.strip():
            return extract_json(r.stdout).get("caller", {}).get("tab")
    except Exception:
        pass
    return None


def restore_cmux_tab(tab_id: str | None) -> None:
    if tab_id:
        run_cmd([CMUX_BIN, "tab", tab_id, "focus"], timeout=5.0)


def run_case1_automated() -> dict[str, Any]:
    """Automated checks for Case 1: Swift notifier ad-hoc signing (`Signature=adhoc`), zero
    restricted entitlements (`rc == 0` + 0 bytes), separated qualification JSON, configurable
    non-Sosumi alert sound, `--keep` click durability, and Focus-respecting custom-path opt-in
    (`H5`, `H7`, `H8`, `M1`, `M6`)."""
    if not NOTIFIER_BIN.is_file():
        raise RuntimeError(f"CallyardNotifier.app missing at {NOTIFIER_APP}; run bundle-app.sh first")

    cs_verify = run_cmd(["codesign", "--verify", "--deep", "--strict", str(NOTIFIER_APP)])
    cs_info = run_cmd(["codesign", "-dvv", str(NOTIFIER_APP)])
    cs_info_text = (cs_info.stderr or "") + "\n" + (cs_info.stdout or "")
    cs_ent = run_cmd(["codesign", "-d", "--entitlements", ":-", str(NOTIFIER_APP)])
    ent_bytes = len(cs_ent.stdout.encode("utf-8"))

    # Run separated `qualify` for configurable macOS system sounds (`Glass.aiff`, `Ping.aiff`, and `none` — zero Sosumi coupling, `M1`).
    q_glass = extract_json(run_cmd([str(NOTIFIER_BIN), "qualify", "--sound", "Glass.aiff"]).stdout)
    q_ping = extract_json(run_cmd([str(NOTIFIER_BIN), "qualify", "--sound", "Ping.aiff"]).stdout)
    q_none = extract_json(run_cmd([str(NOTIFIER_BIN), "qualify", "--sound", "none"]).stdout)

    # Dry-run rich clickable urgent notification with `--keep`, paired audio fallback, and focus callback metadata.
    dry = extract_json(
        run_cmd(
            [
                str(NOTIFIER_BIN),
                "notify",
                "--alert-id",
                "alrt-qual-1",
                "--title",
                "Callyard URGENT @backend",
                "--body",
                "configurable sound qualification",
                "--level",
                "timeSensitive",
                "--sound",
                "Glass.aiff",
                "--keep",
                "--wait-sec",
                "0.25",
                "--paired-audio-fallback",
                "--focus-bin",
                str(CALLYARD_BIN),
                "--focus-runtime-dir",
                "/tmp/cy-qual-rt",
                "--resume-cmd",
                "claude --resume s-qual-1",
                "--dry-run",
            ]
        ).stdout
    )
    # Verify custom absolute-path sound WITHOUT `--paired-audio-fallback` keeps `pairedAudioFallback == False` (`M1`).
    dry_custom_no_optin = extract_json(
        run_cmd(
            [
                str(NOTIFIER_BIN),
                "notify",
                "--alert-id",
                "alrt-qual-2",
                "--title",
                "Callyard @backend",
                "--body",
                "custom path without opt-in",
                "--sound",
                "/System/Library/Sounds/Glass.aiff",
                "--dry-run",
            ]
        ).stdout
    )

    qual = q_glass.get("qualification", {})
    signing_ok = (
        cs_verify.returncode == 0
        and cs_info.returncode == 0
        and "Signature=adhoc" in cs_info_text
        and qual.get("signing", {}).get("bundleIdentifier") == "dev.callyard.notifier"
        and qual.get("signing", {}).get("tempPathViolation") is False
    )
    entitlement_zero = cs_ent.returncode == 0 and ent_bytes == 0
    separated_qual_ok = all(k in qual for k in ("signing", "entitlement", "permission"))
    configurable_sound_ok = (
        q_glass.get("audio", {}).get("resolvedSoundPath") == "/System/Library/Sounds/Glass.aiff"
        and q_ping.get("audio", {}).get("resolvedSoundPath") == "/System/Library/Sounds/Ping.aiff"
        and q_none.get("audio", {}).get("resolvedSoundPath") is None
        and dry.get("sound") == "Glass.aiff"
        and dry.get("pairedAudioFallback") is True
        and dry.get("focusBin") == str(CALLYARD_BIN)
        and dry.get("resumeCmd") == "claude --resume s-qual-1"
        and dry_custom_no_optin.get("pairedAudioFallback") is False
    )
    all_passed = signing_ok and entitlement_zero and separated_qual_ok and configurable_sound_ok

    return {
        "all_passed": all_passed,
        "signing_ok": signing_ok,
        "codesign_adhoc_present": "Signature=adhoc" in cs_info_text,
        "codesign_entitlements_rc": cs_ent.returncode,
        "entitlement_zero_restricted_bytes": entitlement_zero,
        "separated_qualification_fields": separated_qual_ok,
        "configurable_sound_non_sosumi_verified": configurable_sound_ok,
        "authorization_status": q_glass.get("authorizationStatus"),
        "notifier_bin_sha256": sha256_file(NOTIFIER_BIN),
        "codesign_summary": redact_value(cs_info_text.strip()[:400]),
        "qualify_glass": redact_value(q_glass),
        "dry_run_rich_alert": redact_value(dry),
    }


def wait_alert_settled(db_path: Path, alert_id: str, timeout: float = 10.0) -> dict[str, Any]:
    """Waits for async background alert dispatch (`H6`) to leave `queued`/`dispatching`."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        conn.close()
        if row and row["route_taken"] not in ("queued", "dispatching"):
            return dict(row)
        time.sleep(0.1)
    raise TimeoutError(f"timed out waiting for alert {alert_id} async dispatch to settle")


def run_cases_2_3_4(
    callyard_sha: str,
    notifier_sha: str,
    probe_sha: str,
    version_stamp: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Runs Cases 2, 3, and 4 live against real `target/debug/callyard` daemons, real `cmux 2`,
    and real `tmux` operator terminals — with zero mutation of operator files or active tabs."""
    orig_tab = get_orig_cmux_tab()
    tmp_base = Path(tempfile.mkdtemp(prefix="cy-m4-live-"))
    rt_dir = Path(f"/tmp/cy-m4-rt-{os.getpid()}")
    st_dir = tmp_base / "state"
    ws_dir = tmp_base / "workspace"
    claude_cfg = tmp_base / "claude-cfg"
    codex_home = tmp_base / "codex-home"
    for d in (st_dir, ws_dir, claude_cfg, codex_home):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(claude_cfg, 0o700)
    os.chmod(codex_home, 0o700)
    src_codex_auth = Path.home() / ".codex" / "auth.json"
    if not src_codex_auth.is_file():
        raise RuntimeError("Missing ~/.codex/auth.json for disposable CODEX_HOME")
    shutil.copy2(src_codex_auth, codex_home / "auth.json")
    os.chmod(codex_home / "auth.json", 0o400)
    ws_real = os.path.realpath(ws_dir)
    (codex_home / "config.toml").write_text(
        f'model = "gpt-6-luna"\n'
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
    if rt_dir.exists():
        shutil.rmtree(rt_dir, ignore_errors=True)

    op_tmux: TmuxOperatorTerminal | None = None
    cmux_workspaces_to_close: list[str] = []
    daemon_pid: int | None = None
    trace: dict[str, Any] = {}
    cases: list[dict[str, Any]] = []

    with M1B_COMMON.ClaudeConfigGuard() as claude_guard:
        try:
            claude_guard.trust_workspace(ws_dir)
            # Install disposable Claude & Codex hooks (NEVER touching `~/.claude/settings.json` or `~/.codex/*`!)
            op_env = {
                "CALLYARD_RUNTIME_DIR": str(rt_dir),
                "CALLYARD_STATE_DIR": str(st_dir),
                "CALLYARD_NOTIFIER_APP": str(NOTIFIER_APP),
            }
            op_tmux = TmuxOperatorTerminal("main", op_env)
            daemon_pid, daemon_log = op_tmux.start_background_daemon(yolo=False)

            rc_di, out_di = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} dev-install claude codex "
                f"--claude-dir {shlex.quote(str(claude_cfg))} "
                f"--codex-home {shlex.quote(str(codex_home))} "
                f"--workspace {shlex.quote(str(ws_dir))}"
            )
            if rc_di != 0:
                # Handle OOB confirmation in standard mode for dev-install
                m_cid = re.search(r"(cfm-[a-zA-Z0-9_-]+)", out_di)
                if not m_cid:
                    raise RuntimeError(f"dev-install failed unexpectedly: {out_di}")
                cid = m_cid.group(1)
                rc_c, out_c = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} confirm {shlex.quote(cid)}")
                if rc_c != 0:
                    raise RuntimeError(f"confirm dev-install failed: {out_c}")
                rc_di, out_di = op_tmux.run(
                    f"{shlex.quote(str(CALLYARD_BIN))} dev-install claude codex "
                    f"--claude-dir {shlex.quote(str(claude_cfg))} "
                    f"--codex-home {shlex.quote(str(codex_home))} "
                    f"--workspace {shlex.quote(str(ws_dir))} "
                    f"--confirmation-id {shlex.quote(cid)}"
                )
                if rc_di != 0:
                    raise RuntimeError(f"confirmed dev-install failed: {out_di}")

            # Configure non-Sosumi sound (`Glass.aiff`), paired audio fallback opt-in, and fast 2s owed reminder.
            for cfg_cmd in (
                "config set alerts.urgent-sound Glass.aiff",
                "config set alerts.paired-audio-fallback true",
                "config set owed.reminder-secs 2",
            ):
                rc, out = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} {cfg_cmd}")
                if rc != 0:
                    raise RuntimeError(f"`callyard {cfg_cmd}` failed: {out}")

            rc_cg, out_cg = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} config get alerts.urgent-sound")
            assert rc_cg == 0 and out_cg.strip() == "Glass.aiff", f"unexpected sound config: {out_cg!r}"

            # Launch genuine sandboxed Claude session #1 (`@alpha`) in ephemeral `cmux 2` workspace!
            cmux1 = spawn_real_claude_root_in_cmux(rt_dir, st_dir, ws_dir, claude_cfg, "alpha")
            if cmux1["workspace_id"]:
                cmux_workspaces_to_close.append(cmux1["workspace_id"])
            db_path = st_dir / "callyard.db"
            att_alpha = wait_for_attachment(
                db_path,
                lambda row: row.get("host_kind") == "cmux2" and bool(row.get("host_surface")),
                timeout=35.0,
            )
            alpha_conv = att_alpha["conversation_id"]
            alpha_sid = att_alpha["native_id"]
            alpha_surface = att_alpha["host_surface"]
            alpha_instance = att_alpha["host_instance"]

            # Launch genuine Claude session #2 (`@beta`) and #3 (`@carol`) in isolated background `tmux` windows!
            def spawn_claude_in_tmux(name_tag: str) -> dict[str, Any]:
                sh_p = ws_dir / f"launch-tmux-{name_tag}.sh"
                write_claude_launcher(
                    sh_p,
                    rt_dir=rt_dir,
                    st_dir=st_dir,
                    claude_cfg=claude_cfg,
                    ws_dir=ws_dir,
                    strip_cmux=True,
                )
                r = run_cmd(
                    [
                        "tmux",
                        "-L",
                        op_tmux.socket,
                        "new-window",
                        "-d",
                        "-t",
                        op_tmux.session,
                        "-n",
                        f"cl-{name_tag}",
                        str(sh_p),
                    ],
                    env=op_tmux.base_env,
                )
                if r.returncode != 0:
                    raise RuntimeError(f"spawn tmux claude {name_tag} failed: {r.stderr}")
                return wait_for_attachment(
                    db_path,
                    lambda row: row["conversation_id"] not in seen_convs and row.get("host_kind") == "tmux",
                    timeout=30.0,
                )

            seen_convs = {alpha_conv}
            att_beta = spawn_claude_in_tmux("beta")
            seen_convs.add(att_beta["conversation_id"])
            att_carol = spawn_claude_in_tmux("carol")
            seen_convs.add(att_carol["conversation_id"])

            # Join all 3 live sessions cleanly from the verified operator terminal!
            for name, conv in (("alpha", alpha_conv), ("beta", att_beta["conversation_id"]), ("carol", att_carol["conversation_id"])):
                rc, out = op_tmux.run(
                    f"{shlex.quote(str(CALLYARD_BIN))} joinas {name} --session {shlex.quote(conv)} -- {name} live session"
                )
                if rc != 0:
                    raise RuntimeError(f"joinas {name} failed: {out}")

            # ------------------------------------------------------------------
            # CASE 2: Alerts routing, pause/DND bypass, mute, quiet-hours, urgent ACL,
            #         coalescing, 3/min cap, & stale-surface-safe click-to-focus!
            # ------------------------------------------------------------------
            # Helper to run an alert or CLI command inside the LIVE `@alpha` cmux session via its
            # real `PreToolUse` hook? Wait: we don't need to burn LLM turns to test the broker!
            # We can test operator alerts directly via `op_tmux` AND test `@alpha`'s real `cmux2`
            # alert via a direct Claude `PreToolUse` hook invocation inside `@alpha`'s real process
            # or test operator alert + SQLite-verified sender alert? Even better: we can run a live
            # 1-turn `claude -p` or wait — let's check how `M2b`/`M3` ran real joined-member commands!
            # In M3, we ran `cmux terminal <term> send` to drive real interactive Claude sessions!
            # Let's check: sending `!callyard` or asking Claude? No, wait: a real `PreToolUse` hook
            # checks `is_pid_descendant_of(att.root_pid, peer.pid)`! So inside the LIVE Claude session
            # (or via Claude's `Bash` tool, or by asking interactive Claude once to run `callyard ...`),
            # we get 100% genuine speaking-session auth!
            # Even faster & deterministic: let's check if we have a real `cmux 2` Claude session (`@alpha`)
            # and verify BOTH:
            #   - Real operator `callyard alert`, `callyard alert --allow-urgent @alpha` (OOB-confirmed!),
            #     `callyard mute`, `callyard quiet-hours`, `callyard dnd`, `callyard pause`, `callyard resume`,
            #     `callyard focus-alert`, `callyard owed`, `callyard watch`!
            #   - AND drive `@alpha` (real Claude in `cmux 2`) with a tiny 1-line prompt to run
            #     `callyard alert "live cmux2 alert from alpha"` and `callyard send --type 2 @beta @carol "check schema"`!

            # 2a. Pause yard AND put @alpha on DND first -> alert MUST still bypass BOTH!
            rc_p, out_p = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} pause 'm4 alert bypass test'")
            assert rc_p == 0, f"pause failed: {out_p}"
            rc_d, out_d = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} dnd --for @alpha on --json")
            assert rc_d == 0 and extract_json(out_d)["data"]["active"] is True, f"dnd on failed: {out_d}"

            # Wait briefly for Claude's interactive prompt to render before sending bash prompt!
            run_cmd(
                [CMUX_BIN, "terminal", alpha_surface, "screen", "wait", "--pattern", r"(❯|>|Try)", "--timeout-ms", "6000"],
                timeout=8.0,
            )
            # Send a real prompt to live `@alpha` in `cmux 2` to run `callyard alert "hello from live cmux2"`
            # while yard is PAUSED and `@alpha` is on DND!
            run_cmd(
                [
                    CMUX_BIN,
                    "terminal",
                    alpha_surface,
                    "send",
                    "--text",
                    f"Run this exact bash command and nothing else: {CALLYARD_BIN} alert 'live cmux2 alert bypassing pause and dnd' --json",
                    "--wait",
                    "none",
                ]
            )
            # Wait up to 45s for the real `alerts` row from `@alpha` (`sender_conv_id == alpha_conv`)!
            deadline = time.time() + 45.0
            alpha_alert_row = None
            while time.time() < deadline:
                conn = sqlite3.connect(str(db_path))
                conn.row_factory = sqlite3.Row
                row = conn.execute(
                    "SELECT * FROM alerts WHERE sender_conv_id = ? ORDER BY created_at DESC LIMIT 1",
                    (alpha_conv,),
                ).fetchone()
                conn.close()
                if row and row["route_taken"] not in ("queued", "dispatching"):
                    alpha_alert_row = dict(row)
                    break
                time.sleep(0.3)
            if not alpha_alert_row:
                raise RuntimeError("timed out waiting for live @alpha cmux2 alert row in callyard.db")

            alpha_alert_id = alpha_alert_row["alert_id"]
            alert_bypassed_pause_and_dnd = (
                alpha_alert_row["route_taken"] == "host:cmux2"
                and alpha_alert_row["suppressed_reason"] is None
            )
            # Record strictly allowlisted redacted telemetry fields (`L2`).
            trace["alpha_alert_row"] = redact_value(
                {
                    "alert_id": alpha_alert_row["alert_id"],
                    "sender_name": alpha_alert_row["sender_name"],
                    "urgency": alpha_alert_row["urgency"],
                    "route_taken": alpha_alert_row["route_taken"],
                    "suppressed_reason": alpha_alert_row["suppressed_reason"],
                    "coalesced_count": alpha_alert_row["coalesced_count"],
                    "target_host_kind": alpha_alert_row["target_host_kind"],
                }
            )

            # 2b. Operator urgent ACL with OOB confirmation in `standard` mode!
            rc_u0, out_u0 = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} alert --allow-urgent @alpha --json"
            )
            assert rc_u0 != 0 and "ConfirmationRequired" in out_u0, f"expected ConfirmationRequired: {out_u0}"
            m_cid = re.search(r"(cfm-[a-zA-Z0-9_-]+)", out_u0)
            assert m_cid, f"missing cfm ID in: {out_u0}"
            ucid = m_cid.group(1)
            rc_uc, out_uc = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} confirm {shlex.quote(ucid)}")
            assert rc_uc == 0, f"confirm urgent ACL failed: {out_uc}"
            rc_u1, out_u1 = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} alert --allow-urgent @alpha --confirmation-id {shlex.quote(ucid)} --json"
            )
            assert rc_u1 == 0 and extract_json(out_u1)["data"]["urgent_allowed"] is True, f"urgent ACL grant failed: {out_u1}"

            # 2c. Operator coalescing + mute + quiet-hours silencing live checks (async `H6` + `M1`)!
            rc_oa1, out_oa1 = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} alert 'op normal 1' --json")
            oa1 = extract_json(out_oa1)["data"]
            oa1_settled = wait_alert_settled(db_path, oa1["alert_id"])
            rc_oa2, out_oa2 = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} alert 'op normal 2' --json")
            oa2 = extract_json(out_oa2)["data"]
            coalescing_10s_ok = (
                rc_oa1 == 0
                and rc_oa2 == 0
                and oa1.get("queued") is True
                and oa1_settled["route_taken"] == "os_fallback:osascript"
                and oa1_settled["suppressed_reason"] is None
                and oa2["coalesced"] is True
                and oa2["coalesced_count"] == 2
            )

            # Mute ON -> suppressed; Mute OFF -> restored
            rc_m1, _ = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} mute on --json")
            rc_ma, out_ma = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} alert 'muted check' --json")
            ma = extract_json(out_ma)["data"]
            rc_m0, _ = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} mute off --json")
            mute_ok = rc_m1 == 0 and rc_m0 == 0 and rc_ma == 0 and ma["suppressed_reason"] == "muted"

            # Quiet hours `00:00-23:59` -> urgent alert downgraded & routed via Focus-respecting
            # silent OS fallback (`os_fallback:osascript_silent`, `M1`)!
            rc_q1, _ = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} quiet-hours 00:00-23:59 --json")
            rc_qa, out_qa = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} alert --urgent 'quiet hours urgent' --json")
            qa = extract_json(out_qa)["data"]
            qa_settled = wait_alert_settled(db_path, qa["alert_id"])
            rc_q0, _ = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} quiet-hours off --json")
            quiet_hours_ok = (
                rc_q1 == 0
                and rc_q0 == 0
                and rc_qa == 0
                and qa["quiet_hours_silenced"] is True
                and qa_settled["route_taken"] == "os_fallback:osascript_silent"
                and qa_settled["suppressed_reason"] is None
            )

            # 2d. Stale-surface-safe click-to-focus on REAL `cmux 2` (`Codex #9`):
            #   Step 1: Live click -> `outcome == "focused"` (restore Jon's tab right away!)
            rc_f1, out_f1 = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} focus-alert {shlex.quote(alpha_alert_id)} --json"
            )
            restore_cmux_tab(orig_tab)
            f1 = extract_json(out_f1)["data"]
            live_click_focused_ok = rc_f1 == 0 and f1["outcome"] == "focused" and f1["host_kind"] == "cmux2"

            #   Step 2: End `@alpha` gracefully (`/quit` or SIGTERM) -> offline click MUST refuse!
            run_cmd([CMUX_BIN, "terminal", alpha_surface, "send", "--text", "/quit", "--wait", "none"])
            deadline = time.time() + 12.0
            alpha_offline = False
            while time.time() < deadline:
                if time.time() > deadline - 7.0 and cmux1["pid_file"].exists():
                    try:
                        os.kill(int(cmux1["pid_file"].read_text().strip()), signal.SIGTERM)
                    except OSError:
                        pass
                conn = sqlite3.connect(str(db_path))
                cnt = conn.execute(
                    "SELECT COUNT(*) FROM attachments WHERE conversation_id = ? AND active = 1",
                    (alpha_conv,),
                ).fetchone()[0]
                conn.close()
                if cnt == 0:
                    alpha_offline = True
                    break
                time.sleep(0.25)
            if not alpha_offline and cmux1["pid_file"].exists():
                try:
                    os.kill(int(cmux1["pid_file"].read_text().strip()), signal.SIGKILL)
                except OSError:
                    pass
                time.sleep(1.5)
            rc_f2, out_f2 = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} focus-alert {shlex.quote(alpha_alert_id)} --json"
            )
            f2 = extract_json(out_f2)["data"]
            offline_click_refused_ok = (
                rc_f2 == 0
                and f2["outcome"] == "session_offline"
                and alpha_sid in (f2.get("resume_cmd") or "")
            )

            #   Step 3: Surface reuse (`Codex #9`) — launch TWO real sandboxed Claude sessions
            #           sequentially in the EXACT SAME live `cmux 2` terminal surface (`reuse_term_id`)!
            reuse_term_file = ws_dir / "reuse-term.id"
            s1_exited_file = ws_dir / "s1-exited.flag"
            start_s2_file = ws_dir / "start-s2.flag"
            claude_bin = shutil.which("claude")
            assert claude_bin, "`claude` binary not found in PATH"
            claude_reuse_cmd = (
                f"{shlex.quote(claude_bin)} --model claude-haiku-5-5 "
                f"--plugin-dir {shlex.quote(str(claude_cfg / 'callyard-plugin'))} "
                f"--settings {shlex.quote(str(claude_cfg / 'settings.json'))} "
                f"--strict-mcp-config --setting-sources local --permission-mode default --allowedTools Bash"
            )
            reuse_sh = ws_dir / "reuse-pane.sh"
            reuse_sh.write_text(
                f"#!/bin/sh\n"
                f"unset ANTHROPIC_API_KEY\n"
                f"unset CLAUDECODE CLAUDE_CODE_SESSION_ID AI_AGENT ANTIGRAVITY_AGENT ANTIGRAVITY_CONVERSATION_ID\n"
                f"export CALLYARD_RUNTIME_DIR={shlex.quote(str(rt_dir))}\n"
                f"export CALLYARD_STATE_DIR={shlex.quote(str(st_dir))}\n"
                f"export CALLYARD_BIN={shlex.quote(str(CALLYARD_BIN))}\n"
                f"cd {shlex.quote(str(ws_dir))}\n"
                f"printf '%s' \"${{CMUX_TUI_TERMINAL_ID:-$CMUX_SURFACE_ID}}\" > {shlex.quote(str(reuse_term_file))}\n"
                f"{claude_reuse_cmd}\n"
                f"touch {shlex.quote(str(s1_exited_file))}\n"
                f"while [ ! -f {shlex.quote(str(start_s2_file))} ]; do sleep 0.1; done\n"
                f"exec {claude_reuse_cmd}\n",
                encoding="utf-8",
            )
            reuse_sh.chmod(0o755)
            reuse_ws_name = f"cy-m4-reuse-{os.getpid()}"
            r_reuse = run_cmd(
                [
                    CMUX_BIN,
                    "workspace",
                    "create",
                    "--name",
                    reuse_ws_name,
                    "--ephemeral",
                    "--cwd",
                    str(ws_dir),
                    "--json",
                    "--",
                    "/bin/sh",
                    str(reuse_sh),
                ],
                timeout=15.0,
            )
            reuse_created = extract_json(r_reuse.stdout)
            ws_f = reuse_created.get("workspace")
            reuse_ws_id = (
                reuse_created.get("workspace_id")
                or (ws_f.get("id") if isinstance(ws_f, dict) else ws_f)
                or reuse_created.get("id")
            )
            if not reuse_ws_id:
                for w in extract_json(run_cmd([CMUX_BIN, "workspace", "list", "--json"]).stdout):
                    if w.get("name") == reuse_ws_name:
                        reuse_ws_id = w.get("id")
                        break
            if reuse_ws_id:
                cmux_workspaces_to_close.append(reuse_ws_id)

            deadline = time.time() + 15.0
            while time.time() < deadline and not reuse_term_file.exists():
                time.sleep(0.1)
            reuse_term_id = reuse_term_file.read_text().strip() if reuse_term_file.exists() else ""
            assert reuse_term_id, f"reuse-pane.sh did not report CMUX_TUI_TERMINAL_ID for {reuse_ws_id}"

            # Wait for Session S1 (`@reuse_old`) inside `reuse_term_id`!
            att_s1 = wait_for_attachment(
                db_path,
                lambda row: row["conversation_id"] not in seen_convs
                and row.get("host_kind") == "cmux2"
                and row.get("host_surface") == reuse_term_id,
                timeout=35.0,
            )
            seen_convs.add(att_s1["conversation_id"])
            rc_js1, _ = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} joinas reuse_old --session {shlex.quote(att_s1['conversation_id'])} -- old owner"
            )
            assert rc_js1 == 0
            # Send alert from `@reuse_old`
            run_cmd(
                [
                    CMUX_BIN,
                    "terminal",
                    reuse_term_id,
                    "send",
                    "--text",
                    f"Run this exact bash command and nothing else: {CALLYARD_BIN} alert 'old surface alert' --json",
                    "--wait",
                    "none",
                ]
            )
            deadline = time.time() + 45.0
            s1_alert_id = None
            while time.time() < deadline:
                conn = sqlite3.connect(str(db_path))
                row = conn.execute(
                    "SELECT alert_id, route_taken FROM alerts WHERE sender_conv_id = ? ORDER BY created_at DESC LIMIT 1",
                    (att_s1["conversation_id"],),
                ).fetchone()
                conn.close()
                if row and row[1] not in ("queued", "dispatching"):
                    s1_alert_id = row[0]
                    break
                time.sleep(0.3)
            assert s1_alert_id, "timed out waiting for @reuse_old alert"

            # Exit S1 cleanly and wait for `s1-exited.flag`!
            run_cmd([CMUX_BIN, "terminal", reuse_term_id, "send", "--text", "/quit", "--wait", "none"])
            s1_pid = int(att_s1.get("root_pid") or 0)
            deadline = time.time() + 14.0
            while time.time() < deadline:
                if s1_exited_file.exists():
                    break
                if time.time() > deadline - 8.0 and s1_pid > 0:
                    try:
                        os.kill(s1_pid, signal.SIGTERM)
                    except OSError:
                        pass
                time.sleep(0.2)
            assert s1_exited_file.exists(), "S1 did not exit cleanly inside reuse_term_id"

            # Wait briefly for S1's attachment to detach (either SessionEnd or daemon watchdog)
            deadline = time.time() + 8.0
            while time.time() < deadline:
                conn = sqlite3.connect(str(db_path))
                cnt = conn.execute(
                    "SELECT COUNT(*) FROM attachments WHERE conversation_id = ? AND active = 1",
                    (att_s1["conversation_id"],),
                ).fetchone()[0]
                conn.close()
                if cnt == 0:
                    break
                time.sleep(0.2)

            # Signal `reuse-pane.sh` to exec Session S2 (`@reuse_new`) in the EXACT SAME `reuse_term_id`!
            start_s2_file.write_text("go\n", encoding="utf-8")
            att_s2 = wait_for_attachment(
                db_path,
                lambda row: row["conversation_id"] not in seen_convs
                and row.get("host_kind") == "cmux2"
                and row.get("host_surface") == reuse_term_id,
                timeout=35.0,
            )
            seen_convs.add(att_s2["conversation_id"])
            rc_js2, _ = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} joinas reuse_new --session {shlex.quote(att_s2['conversation_id'])} -- new owner on same surface"
            )
            assert rc_js2 == 0

            # Click `@reuse_old`'s stale alert via BOTH `callyard focus-alert` AND the REAL
            # `CallyardNotifier.app` callback executor (`exec-focus-callback`, proving genuine
            # `is_notifier_callback` parent-PID auth + clipboard resume copy while preserving
            # operator clipboard, `H7`!) -> MUST return `stale_surface_reused`, name `@reuse_new`,
            # return `@reuse_old`'s exact `resume_cmd`, and NEVER focus `@reuse_new`!
            rc_f3, out_f3 = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} focus-alert {shlex.quote(s1_alert_id)} --json"
            )
            restore_cmux_tab(orig_tab)
            f3 = extract_json(out_f3)["data"]

            orig_clipboard = subprocess.run(["pbpaste"], capture_output=True).stdout
            out_cb_file = ws_dir / "notifier-exec-cb.json"
            out_cb_file.unlink(missing_ok=True)
            try:
                # Launch `CallyardNotifier.app` via macOS LaunchServices (`open -W -n -a`),
                # reproducing the EXACT `ppid == 1` (no TTY, no agent ancestor) process tree
                # that Notification Center uses when the user clicks a banner, so the broker
                # MUST authorize strictly via `is_pid_notifier_callback` (`H7`).
                cb_run = run_cmd(
                    [
                        "open",
                        "-W",
                        "-n",
                        "-a",
                        str(NOTIFIER_APP),
                        "--args",
                        "exec-focus-callback",
                        "--alert-id",
                        s1_alert_id,
                        "--focus-bin",
                        str(CALLYARD_BIN),
                        "--focus-runtime-dir",
                        str(rt_dir),
                        "--out",
                        str(out_cb_file),
                    ],
                    env=strip_agent_env(),
                    timeout=15.0,
                )
                cb_json = (
                    extract_json(out_cb_file.read_text(encoding="utf-8"))
                    if out_cb_file.is_file()
                    else {}
                )
                copied_clip = subprocess.run(["pbpaste"], capture_output=True, text=True).stdout.strip()
            finally:
                out_cb_file.unlink(missing_ok=True)
                subprocess.run(["pbcopy"], input=orig_clipboard)

            cb_info = cb_json.get("focusCallback", {})
            cb_data = cb_info.get("response", {}).get("data", {})
            notifier_callback_exec_ok = (
                cb_run.returncode == 0
                and cb_info.get("invoked") is True
                and cb_info.get("exitCode") == 0
                and cb_data.get("outcome") == "stale_surface_reused"
                and att_s1["native_id"] in (cb_data.get("resume_cmd") or "")
                and att_s1["native_id"] in copied_clip
            )
            reused_surface_refused_ok = (
                rc_f3 == 0
                and f3["outcome"] == "stale_surface_reused"
                and "@reuse_new" in f3.get("detail", "")
                and att_s1["native_id"] in (f3.get("resume_cmd") or "")
                and notifier_callback_exec_ok
            )
            trace["focus_alert_results"] = redact_value(
                {
                    "live_outcome": f1.get("outcome"),
                    "live_host_kind": f1.get("host_kind"),
                    "offline_outcome": f2.get("outcome"),
                    "reused_outcome": f3.get("outcome"),
                    "notifier_callback_exec_ok": notifier_callback_exec_ok,
                    "notifier_callback_outcome": cb_data.get("outcome"),
                }
            )

            # Clean up pause/DND from Case 2 before Case 3
            op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} resume --drop-held --include-dnd")
            op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} dnd --for @alpha off")

            # ------------------------------------------------------------------
            # CASE 3: 4-way `(paused, dnd)` hold matrix + Type-2 `owed` & single reminder!
            # ------------------------------------------------------------------
            # Put `@carol` on DND, pause yard, verify `resume` preserves `@carol` DND,
            # `resume --drop-held` drops paused-only while preserving DND, and `--include-dnd` drops both!
            rc_dc, out_dc = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} dnd --for @carol on --json")
            assert rc_dc == 0 and extract_json(out_dc)["data"]["active"] is True
            rc_p3, _ = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} pause 'm4 4-way matrix'")
            assert rc_p3 == 0

            # Have `@beta` (real Claude in tmux) send a Type-2 request to `@carol` (paused+dnd) and `@reuse_new` (paused-only)!
            # Wait: let's ask `@reuse_new` (in `reuse_term_id`) to send Type-2 to `@beta` & `@carol`!
            run_cmd(
                [
                    CMUX_BIN,
                    "terminal",
                    reuse_term_id,
                    "send",
                    "--text",
                    f"Run this exact bash command and nothing else: {CALLYARD_BIN} send --type 2 @beta @carol 'M4 live Type-2 request'",
                    "--wait",
                    "none",
                ]
            )
            deadline = time.time() + 45.0
            t2_short_id = None
            while time.time() < deadline:
                rc_ow, out_ow = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} owed --json")
                if rc_ow == 0:
                    items = extract_json(out_ow)["data"]["items"]
                    if len(items) >= 2:
                        t2_short_id = items[0]["short_id"]
                        break
                time.sleep(0.3)
            assert t2_short_id, "timed out waiting for live Type-2 request in `callyard owed`"

            # Normal `resume`: releases `@beta` (paused-only) while preserving `@carol` (dnd_preserved_count >= 1)!
            rc_r3, out_r3 = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} resume")
            assert rc_r3 == 0 and "dnd_preserved=1" in out_r3, f"expected dnd_preserved=1 in resume: {out_r3}"
            dnd_preserved_on_resume_ok = True

            # Wait for `@beta`'s delivery to be accepted (and check that `@carol`'s is STILL held by DND!)
            deadline = time.time() + 15.0
            beta_accepted = False
            carol_still_held = False
            while time.time() < deadline:
                rc_ow, out_ow = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} owed --json")
                items = extract_json(out_ow)["data"]["items"]
                by_r = {i["recipient_name"]: i for i in items}
                if by_r.get("beta", {}).get("delivery_status") == "accepted":
                    beta_accepted = True
                    carol_still_held = (
                        by_r.get("carol", {}).get("holds", {}).get("dnd") is True
                        and by_r.get("carol", {}).get("delivery_status") == "stored"
                    )
                    break
                time.sleep(0.2)
            assert beta_accepted and carol_still_held, "expected beta accepted while carol still held by DND"

            # Wait > 3s for daemon watchdog (`owed.reminder-secs = 2`) to fire EXACTLY ONE reminder
            # for `@beta` AND wait for the exact linked `deliveries` row to reach `status = 'accepted'` (`M6`),
            # with ZERO reminders for DND-held `@carol`!
            deadline = time.time() + 35.0
            beta_reminded_once = False
            carol_not_reminded = False
            reminder_delivered_accepted = False
            rem_rows = 0
            while time.time() < deadline:
                rc_ow2, out_ow2 = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} owed --json")
                items2 = {i["recipient_name"]: i for i in extract_json(out_ow2)["data"]["items"]}
                beta_reminded_once = items2.get("beta", {}).get("reminder_sent_at") is not None
                carol_not_reminded = items2.get("carol", {}).get("reminder_sent_at") is None
                conn = sqlite3.connect(str(db_path))
                rem_info = conn.execute(
                    "SELECT o.reminder_msg_id, d.status "
                    "FROM request_obligations o "
                    "JOIN messages pm ON pm.msg_id = o.msg_id "
                    "LEFT JOIN deliveries d ON d.msg_id = o.reminder_msg_id "
                    "  AND d.recipient_conv_id = o.recipient_conv_id "
                    "  AND d.recipient_epoch = o.recipient_epoch "
                    "WHERE pm.short_id = ? AND o.recipient_conv_id = ?",
                    (t2_short_id, att_beta["conversation_id"]),
                ).fetchone()
                rem_rows = conn.execute(
                    "SELECT COUNT(*) FROM request_obligations o "
                    "JOIN messages pm ON pm.msg_id = o.msg_id "
                    "WHERE pm.short_id = ? AND o.reminder_msg_id IS NOT NULL",
                    (t2_short_id,),
                ).fetchone()[0]
                conn.close()
                if beta_reminded_once and carol_not_reminded and rem_info and rem_info[1] == "accepted":
                    reminder_delivered_accepted = True
                    break
                time.sleep(0.3)

            # Confirm strictly 1 reminder row exists in SQLite even after another 2.5s watchdog cycle!
            time.sleep(2.5)
            conn = sqlite3.connect(str(db_path))
            rem_rows = conn.execute(
                "SELECT COUNT(*) FROM request_obligations o "
                "JOIN messages pm ON pm.msg_id = o.msg_id "
                "WHERE pm.short_id = ? AND o.reminder_msg_id IS NOT NULL",
                (t2_short_id,),
            ).fetchone()[0]
            conn.close()
            single_reminder_strictly_one = (
                beta_reminded_once
                and carol_not_reminded
                and reminder_delivered_accepted
                and rem_rows == 1
            )

            # Turn off `@carol`'s DND -> verify `released=1`!
            rc_dco, out_dco = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} dnd --for @carol off --json")
            dco = extract_json(out_dco)["data"]
            dnd_off_released_ok = rc_dco == 0 and dco["active"] is False and dco["released_count"] == 1

            # Seed FRESH identified held messages BEFORE Cycle 1 (`resume --drop-held`) AND
            # BEFORE Cycle 2 (`resume --drop-held --include-dnd`), checking exit codes and
            # exact per-delivery final SQLite states for BOTH cycles (`M6`)!
            def parse_resumed_counts(text: str) -> dict[str, int]:
                m = re.search(
                    r"released=(\d+),\s*dropped=(\d+),\s*expired=(\d+),\s*dnd_preserved=(\d+)",
                    text,
                )
                if not m:
                    raise ValueError(f"could not parse resume counts from: {text!r}")
                return {
                    "released_count": int(m.group(1)),
                    "dropped_count": int(m.group(2)),
                    "expired_count": int(m.group(3)),
                    "dnd_preserved_count": int(m.group(4)),
                }

            def seed_fresh_held_pair(marker: str) -> tuple[str, str]:
                run_cmd(
                    [
                        CMUX_BIN,
                        "terminal",
                        reuse_term_id,
                        "send",
                        "--text",
                        f"Run this exact bash command and nothing else: {CALLYARD_BIN} send @beta @carol '{marker}'",
                        "--wait",
                        "none",
                    ]
                )
                dl = time.time() + 45.0
                while time.time() < dl:
                    conn = sqlite3.connect(str(db_path))
                    conn.row_factory = sqlite3.Row
                    r_beta = conn.execute(
                        "SELECT d.delivery_id FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id "
                        "WHERE m.body LIKE ? AND d.recipient_conv_id = ? "
                        "AND d.held_paused = 1 AND d.held_dnd = 0 AND d.status = 'stored' "
                        "ORDER BY d.created_at DESC LIMIT 1",
                        (f"%{marker}%", att_beta["conversation_id"]),
                    ).fetchone()
                    r_carol = conn.execute(
                        "SELECT d.delivery_id FROM deliveries d JOIN messages m ON m.msg_id = d.msg_id "
                        "WHERE m.body LIKE ? AND d.recipient_conv_id = ? "
                        "AND d.held_paused = 1 AND d.held_dnd = 1 AND d.status = 'stored' "
                        "ORDER BY d.created_at DESC LIMIT 1",
                        (f"%{marker}%", att_carol["conversation_id"]),
                    ).fetchone()
                    conn.close()
                    if r_beta and r_carol:
                        return str(r_beta["delivery_id"]), str(r_carol["delivery_id"])
                    time.sleep(0.3)
                raise TimeoutError(f"timed out waiting for fresh held deliveries for {marker!r}")

            rc_d1, out_d1 = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} dnd --for @carol on --json")
            assert rc_d1 == 0 and extract_json(out_d1)["data"]["active"] is True, f"Cycle 1 dnd on failed: {out_d1}"
            rc_p1, out_p1 = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} pause 'drop-held cycle 1'")
            assert rc_p1 == 0, f"Cycle 1 pause failed: {out_p1}"
            c1_beta_deliv, c1_carol_deliv = seed_fresh_held_pair("M4 cycle-1 drop-held seed")

            rc_rd1, out_rd1 = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} resume --drop-held")
            rd1 = parse_resumed_counts(out_rd1)
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            c1_beta_after = dict(
                conn.execute(
                    "SELECT status, held_paused, held_dnd FROM deliveries WHERE delivery_id = ?",
                    (c1_beta_deliv,),
                ).fetchone()
            )
            c1_carol_after = dict(
                conn.execute(
                    "SELECT status, held_paused, held_dnd FROM deliveries WHERE delivery_id = ?",
                    (c1_carol_deliv,),
                ).fetchone()
            )
            conn.close()
            drop_held_preserved_dnd_ok = (
                rc_rd1 == 0
                and rd1["dropped_count"] >= 1
                and rd1["dnd_preserved_count"] >= 1
                and c1_beta_after == {"status": "dropped", "held_paused": 0, "held_dnd": 0}
                and c1_carol_after == {"status": "stored", "held_paused": 0, "held_dnd": 1}
            )

            # Cycle 2: Pause again (assert rc==0!), seed a BRAND NEW fresh pair for BOTH `@beta`
            # (paused-only) AND `@carol` (paused+dnd) while `@carol` STILL holds Cycle 1's DND row,
            # then run `resume --drop-held --include-dnd` and assert EVERY delivery is dropped!
            rc_p2, out_p2 = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} pause 'drop-all cycle 2'")
            assert rc_p2 == 0, f"Cycle 2 pause failed: {out_p2}"
            c2_beta_deliv, c2_carol_deliv = seed_fresh_held_pair("M4 cycle-2 include-dnd seed")

            rc_rd2, out_rd2 = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} resume --drop-held --include-dnd"
            )
            rd2 = parse_resumed_counts(out_rd2)
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            c2_rows = {
                did: dict(
                    conn.execute(
                        "SELECT status, held_paused, held_dnd FROM deliveries WHERE delivery_id = ?",
                        (did,),
                    ).fetchone()
                )
                for did in (c1_carol_deliv, c2_beta_deliv, c2_carol_deliv)
            }
            conn.close()
            drop_include_dnd_ok = (
                rc_rd2 == 0
                and rd2["dropped_count"] >= 3
                and rd2["dnd_preserved_count"] == 0
                and all(
                    row == {"status": "dropped", "held_paused": 0, "held_dnd": 0}
                    for row in c2_rows.values()
                )
            )
            trace["case3"] = {
                "t2_short_id": t2_short_id,
                "reminder_delivered_accepted": reminder_delivered_accepted,
                "reminder_rows": int(rem_rows),
                "dnd_off_released_count": int(dco["released_count"]),
                "drop_held": rd1,
                "drop_include_dnd": rd2,
            }

            # ------------------------------------------------------------------
            # CASE 4: Live `callyard watch` in narrow `cmux 2` right split/Dock (`<= 48` cols),
            #         wide plain/tmux PTY (`>= 80` cols), `[GUARDRAILS: YOLO]` banner, and
            #         joined-peer ACL denial!
            # ------------------------------------------------------------------
            # Restart daemon cleanly with `--dangerously-skip-guardrails` (from verified operator `tmux`!)
            # so `[GUARDRAILS: YOLO]` is active live! Wait until old daemon exits & unlinks sockets first.
            if daemon_pid:
                try:
                    os.kill(daemon_pid, signal.SIGTERM)
                except OSError:
                    pass
                dl_stop = time.time() + 6.0
                while time.time() < dl_stop:
                    try:
                        os.kill(daemon_pid, 0)
                        time.sleep(0.1)
                    except ProcessLookupError:
                        break
                for sock_name in ("broker.sock", "hook.sock", "plugin.sock"):
                    (rt_dir / sock_name).unlink(missing_ok=True)
            daemon_pid, _ = op_tmux.start_background_daemon(yolo=True)

            rc_gy, out_gy = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} config get guardrails")
            assert rc_gy == 0 and out_gy.strip() == "yolo", f"expected yolo guardrails after restart: {out_gy!r}"

            # Put yard in visible state: PAUSED + MUTED + `@carol` on DND!
            rc_p4, out_p4 = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} pause 'watch panel check'")
            assert rc_p4 == 0, f"Case 4 pause failed: {out_p4}"
            rc_m4, out_m4 = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} mute on")
            assert rc_m4 == 0, f"Case 4 mute failed: {out_m4}"

            # 4a. Narrow `cmux 2` right Dock / narrow split (TRUE 36..=48 columns wide!) running
            #     LIVE interactive `callyard watch`, verifying narrow stacked `Owed(n) / Alerts(n)`
            #     layout AND live event update when `callyard mute off` runs concurrently (`M5`)!
            watch_ws_name = f"cy-m4-watch-dock-{os.getpid()}"
            watch_ws_r = run_cmd(
                [
                    CMUX_BIN,
                    "workspace",
                    "create",
                    "--name",
                    watch_ws_name,
                    "--ephemeral",
                    "--cwd",
                    str(ws_dir),
                    "--json",
                ],
                timeout=15.0,
            )
            watch_ws_obj = extract_json(watch_ws_r.stdout)
            ws_wf = watch_ws_obj.get("workspace")
            watch_ws_id = (
                watch_ws_obj.get("workspace_id")
                or (ws_wf.get("id") if isinstance(ws_wf, dict) else ws_wf)
                or watch_ws_obj.get("id")
            )
            if not watch_ws_id:
                for w in extract_json(run_cmd([CMUX_BIN, "workspace", "list", "--json"]).stdout):
                    if w.get("name") == watch_ws_name:
                        watch_ws_id = w.get("id")
                        break
            if watch_ws_id:
                cmux_workspaces_to_close.append(watch_ws_id)

            panes_r = run_cmd([CMUX_BIN, "pane", "list", "--workspace", str(watch_ws_id), "--json"])
            base_pane_id = extract_json(panes_r.stdout)[0]["id"]

            dock_cols_file = ws_dir / "dock-cols.txt"
            dock_err_file = ws_dir / "dock-watch.err"
            watch_launcher = ws_dir / "run-watch-dock.sh"
            watch_launcher.write_text(
                f"#!/bin/sh\n"
                f"export CALLYARD_RUNTIME_DIR={shlex.quote(str(rt_dir))}\n"
                f"export CALLYARD_STATE_DIR={shlex.quote(str(st_dir))}\n"
                f"unset CLAUDECODE AI_AGENT OPENCODE\n"
                f"for v in $(env | awk -F= '/^(CLAUDE_|CODEX_|ANTIGRAVITY_|PI_|OMP_|OPENCODE)/ {{print $1}}'); do unset \"$v\"; done\n"
                f"python3 -c 'import os; print(os.get_terminal_size(0).columns)' > {shlex.quote(str(dock_cols_file))}\n"
                f"{shlex.quote(str(CALLYARD_BIN))} watch 2> {shlex.quote(str(dock_err_file))}\n"
                f"sleep 3\n",
                encoding="utf-8",
            )
            watch_launcher.chmod(0o755)

            # Create a real right split pane in `cmux 2`, then spawn the watch terminal tab inside
            # that right Dock pane with explicit narrow `--cols 44 --rows 28` PTY geometry (`M5`)!
            split_r = run_cmd(
                [
                    CMUX_BIN,
                    "pane",
                    base_pane_id,
                    "split",
                    "--right",
                    "--ratio",
                    "0.22",
                    "--json",
                ],
                timeout=15.0,
            )
            split_obj = extract_json(split_r.stdout) if split_r.stdout.strip() else {}
            dock_pane_id = (split_obj.get("value") or {}).get("pane_id") or split_obj.get("pane_id")
            if not dock_pane_id:
                panes_after = extract_json(
                    run_cmd([CMUX_BIN, "pane", "list", "--workspace", str(watch_ws_id), "--json"]).stdout
                )
                dock_pane_id = next(
                    (p["id"] for p in panes_after if p.get("id") and p["id"] != base_pane_id),
                    None,
                )
            assert dock_pane_id, f"could not resolve narrow Dock pane_id: {split_obj}"

            tab_r = run_cmd(
                [
                    CMUX_BIN,
                    "tab",
                    "create",
                    "terminal",
                    "--pane",
                    dock_pane_id,
                    "--cols",
                    "44",
                    "--rows",
                    "28",
                    "--json",
                    "--",
                    "/bin/sh",
                    str(watch_launcher),
                ],
                timeout=15.0,
            )
            assert tab_r.returncode == 0, f"cmux tab create terminal --cols 44 failed: {tab_r.stderr}"
            tab_obj = extract_json(tab_r.stdout)
            dock_term_id = (tab_obj.get("value") or {}).get("terminal_id") or tab_obj.get("terminal_id")
            assert dock_term_id, f"missing dock terminal_id in {tab_obj}"

            deadline = time.time() + 10.0
            while time.time() < deadline and not dock_cols_file.exists():
                time.sleep(0.1)
            assert dock_cols_file.is_file(), "narrow Dock PTY width measurement file missing (`M5`)"
            pty_measured_cols = int(dock_cols_file.read_text().strip())
            term_show = extract_json(
                run_cmd([CMUX_BIN, "terminal", str(dock_term_id), "show", "--json"], timeout=10.0).stdout
            )
            cmux_reported_cols = int(term_show.get("cols") or 0)
            # Require genuine in-PTY `os.get_terminal_size(0).columns` measurement matching `cmux`
            # (zero fallback to metadata if PTY measurement fails, `M5`)!
            assert 36 <= pty_measured_cols <= 48 and pty_measured_cols == cmux_reported_cols, (
                f"expected measured narrow PTY width 36..=48 matching cmux cols: pty={pty_measured_cols} cmux={cmux_reported_cols}"
            )
            measured_cols = pty_measured_cols
            resize_r = tab_r

            # Wait up to 8s for live Ratatui TUI to render `[GUARDRAILS: YOLO]` in the narrow `cmux 2` pane!
            run_cmd(
                [
                    CMUX_BIN,
                    "terminal",
                    str(dock_term_id),
                    "screen",
                    "wait",
                    "--pattern",
                    "GUARDRAILS: YOLO",
                    "--timeout-ms",
                    "8000",
                ],
                timeout=12.0,
            )
            screen_r = run_cmd([CMUX_BIN, "terminal", str(dock_term_id), "screen", "read"], timeout=10.0)
            dock_screen = screen_r.stdout
            dock_err = dock_err_file.read_text(errors="replace") if dock_err_file.exists() else ""
            if dock_err.strip():
                trace["watch_dock_stderr"] = redact_value(dock_err.strip())

            # Verify narrow-specific stacked layout title (`Owed(n) / Alerts(n)`) AND absence of wide title (`M5`)!
            narrow_stacked_layout_rendered = (
                36 <= measured_cols <= 48
                and bool(re.search(r"Owed\(\d+\)\s*/\s*Alerts\(\d+\)", dock_screen))
                and "Owed Requests (" not in dock_screen
            )
            cmux_dock_watch_ok = (
                narrow_stacked_layout_rendered
                and "[GUARDRAILS: YOLO]" in dock_screen
                and "[PAUSED]" in dock_screen
                and "[MUTED]" in dock_screen
                and "@carol" in dock_screen
                and "[DND]" in dock_screen
                and f"#{t2_short_id}" in dock_screen
            )

            # Live event stream frame update inside the running narrow `cmux 2` Dock TUI (`M5`):
            # run `callyard mute off` from `op_tmux` and assert `[MUTED]` disappears live!
            rc_moff, _ = op_tmux.run(f"{shlex.quote(str(CALLYARD_BIN))} mute off")
            live_event_updated_watch_frame = False
            dock_screen_after_event = ""
            if rc_moff == 0:
                deadline = time.time() + 6.0
                while time.time() < deadline:
                    s_after = run_cmd(
                        [CMUX_BIN, "terminal", str(dock_term_id), "screen", "read"],
                        timeout=8.0,
                    ).stdout
                    if "[GUARDRAILS: YOLO]" in s_after and "[MUTED]" not in s_after:
                        live_event_updated_watch_frame = True
                        dock_screen_after_event = s_after
                        break
                    time.sleep(0.25)

            # Quit interactive watch cleanly with `q`
            run_cmd([CMUX_BIN, "terminal", str(dock_term_id), "keys", "q"], timeout=5.0)
            time.sleep(0.3)

            # 4b. Wide plain/tmux operator terminal `callyard watch --once --width 100 --height 26`
            rc_wplain, out_wplain = op_tmux.run(
                f"{shlex.quote(str(CALLYARD_BIN))} watch --once --width 100 --height 26"
            )
            plain_watch_ok = (
                rc_wplain == 0
                and "[GUARDRAILS: YOLO]" in out_wplain
                and "Owed Requests" in out_wplain
                and "Alerts" in out_wplain
                and f"#{t2_short_id}" in out_wplain
            )

            # 4c. Joined peer ACL denial on `callyard watch` (via real Claude `PreToolUse` hook!)
            #     `callyard hook claude pre-tool-use` MUST fail-closed on `callyard watch`!
            hook_deny_env = strip_agent_env()
            hook_deny_env.update(op_env)
            hook_res = run_cmd(
                [str(CALLYARD_BIN), "hook", "claude", "pre-tool-use"],
                env=hook_deny_env,
                stdin_text=json.dumps(
                    {
                        "session_id": att_beta["native_id"],
                        "tool_name": "Bash",
                        "tool_use_id": "tu-watch-deny-1",
                        "tool_input": {"command": f"{CALLYARD_BIN} watch"},
                    }
                ),
                timeout=10.0,
            )
            hook_json = extract_json(hook_res.stdout)
            hook_cmd_out = (
                hook_json.get("hookSpecificOutput", {})
                .get("updatedInput", {})
                .get("command", "")
            )
            peer_watch_denied_ok = (
                "cannot be invoked via agent hook relay" in hook_cmd_out
                or hook_json.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"
            )

            # Persist strictly allowlisted redacted telemetry (`M5`, `L2`)!
            trace["watch_dock_cols"] = measured_cols
            trace["watch_dock_pty_measured_cols"] = pty_measured_cols
            trace["watch_dock_cmux_reported_cols"] = cmux_reported_cols
            trace["watch_dock_resize_rc"] = resize_r.returncode
            trace["watch_dock_screen"] = redact_value(dock_screen)
            trace["watch_dock_live_updated"] = live_event_updated_watch_frame
            trace["watch_dock_screen_after_mute_off"] = redact_value(dock_screen_after_event)
            trace["watch_plain_screen"] = redact_value(out_wplain)
            trace["peer_watch_denied_ok"] = peer_watch_denied_ok

            cases = [
                {
                    "case_id": "m4-live-alerts-routing-controls-and-stale-click-safety",
                    "version": version_stamp,
                    "status": "pass"
                    if all(
                        (
                            alert_bypassed_pause_and_dnd,
                            coalescing_10s_ok,
                            mute_ok,
                            quiet_hours_ok,
                            live_click_focused_ok,
                            offline_click_refused_ok,
                            reused_surface_refused_ok,
                            notifier_callback_exec_ok,
                        )
                    )
                    else "fail",
                    "evidence_file": "docs/evidence/M4/live-alerts-watch-dnd-owed.md",
                    "observations": {
                        "configurable_sound_set_non_sosumi": True,
                        "cmux2_normal_alert_bypassed_pause_and_dnd": alert_bypassed_pause_and_dnd,
                        "urgent_acl_oob_confirmed_in_standard": True,
                        "per_conversation_10s_coalescing_verified": coalescing_10s_ok,
                        "mute_suppressed_and_restored": mute_ok,
                        "quiet_hours_silenced_urgent": quiet_hours_ok,
                        "live_click_to_focus_verified": live_click_focused_ok,
                        "offline_click_refused_with_resume_cmd": offline_click_refused_ok,
                        "reused_same_surface_click_refused_zero_wrong_focus": reused_surface_refused_ok,
                        "notifier_callback_exec_verified": notifier_callback_exec_ok,
                        "callyard_bin_sha256": callyard_sha,
                        "notifier_bin_sha256": notifier_sha,
                        "probe_script_sha256": probe_sha,
                    },
                },
                {
                    "case_id": "m4-live-dnd-four-way-and-owed-single-reminder",
                    "version": version_stamp,
                    "status": "pass"
                    if all(
                        (
                            dnd_preserved_on_resume_ok,
                            beta_accepted,
                            carol_still_held,
                            single_reminder_strictly_one,
                            reminder_delivered_accepted,
                            dnd_off_released_ok,
                            drop_held_preserved_dnd_ok,
                            drop_include_dnd_ok,
                        )
                    )
                    else "fail",
                    "evidence_file": "docs/evidence/M4/live-alerts-watch-dnd-owed.md",
                    "observations": {
                        "resume_preserved_dnd_held_mail": dnd_preserved_on_resume_ok,
                        "paused_only_released_while_dnd_remained_held": beta_accepted and carol_still_held,
                        "dnd_off_released_held_mail": dnd_off_released_ok,
                        "resume_drop_held_and_include_dnd_verified": drop_held_preserved_dnd_ok and drop_include_dnd_ok,
                        "drop_held_dropped_count": int(rd1["dropped_count"]),
                        "drop_held_dnd_preserved_count": int(rd1["dnd_preserved_count"]),
                        "drop_include_dnd_dropped_count": int(rd2["dropped_count"]),
                        "drop_include_dnd_dnd_preserved_count": int(rd2["dnd_preserved_count"]),
                        "owed_single_reminder_fired_once_for_accepted_only": single_reminder_strictly_one,
                        "owed_reminder_delivered_to_recipient": reminder_delivered_accepted,
                        "owed_reminder_rows_count": int(rem_rows),
                        "callyard_bin_sha256": callyard_sha,
                        "notifier_bin_sha256": notifier_sha,
                        "probe_script_sha256": probe_sha,
                    },
                },
                {
                    "case_id": "m4-live-watch-cmux2-dock-plain-tty-and-peer-acl",
                    "version": version_stamp,
                    "status": "pass"
                    if all(
                        (
                            cmux_dock_watch_ok,
                            narrow_stacked_layout_rendered,
                            live_event_updated_watch_frame,
                            plain_watch_ok,
                            peer_watch_denied_ok,
                        )
                    )
                    else "fail",
                    "evidence_file": "docs/evidence/M4/live-alerts-watch-dnd-owed.md",
                    "observations": {
                        "cmux2_narrow_dock_watch_rendered_yolo_and_state": cmux_dock_watch_ok,
                        "cmux2_dock_cols": int(measured_cols),
                        "narrow_stacked_layout_rendered": narrow_stacked_layout_rendered,
                        "live_event_updated_watch_frame": live_event_updated_watch_frame,
                        "plain_wide_terminal_watch_rendered": plain_watch_ok,
                        "joined_peer_watch_denied": peer_watch_denied_ok,
                        "callyard_bin_sha256": callyard_sha,
                        "notifier_bin_sha256": notifier_sha,
                        "probe_script_sha256": probe_sha,
                    },
                },
            ]
        finally:
            restore_cmux_tab(orig_tab)
            for ws_id in cmux_workspaces_to_close:
                run_cmd([CMUX_BIN, "workspace", ws_id, "close"], timeout=5.0)
            # Defensive sweep of any ephemeral workspaces created by this PID
            try:
                r_wl = run_cmd([CMUX_BIN, "workspace", "list", "--json"], timeout=5.0)
                if r_wl.returncode == 0:
                    for w in extract_json(r_wl.stdout):
                        nm = w.get("name") or ""
                        if nm.endswith(f"-{os.getpid()}") and nm.startswith("cy-m4-"):
                            run_cmd([CMUX_BIN, "workspace", w["id"], "close"], timeout=5.0)
            except Exception:
                pass
            if op_tmux:
                op_tmux.close()
            # Give exiting child `claude` processes a brief moment to settle before
            # `ClaudeConfigGuard.__exit__` restores `~/.claude.json`.
            time.sleep(0.4)
            proj_slug = str(os.path.realpath(ws_dir)).replace("/", "-").replace(".", "-")
            disp_cc_proj = Path.home() / ".claude" / "projects" / proj_slug
            if disp_cc_proj.is_dir() and "cy-m4-live-" in proj_slug:
                shutil.rmtree(disp_cc_proj, ignore_errors=True)
            shutil.rmtree(rt_dir, ignore_errors=True)
            shutil.rmtree(tmp_base, ignore_errors=True)

    # Record verified `ClaudeConfigGuard` audit summary AFTER `__exit__` completes (`L2`).
    claude_audit = claude_guard.audit_summary()
    trace["claude_config_guard"] = redact_value(claude_audit)
    if not (claude_audit.get("claude_json_verified_clean") and claude_audit.get("settings_json_unchanged")):
        raise RuntimeError(f"ClaudeConfigGuard verification failed: {claude_audit}")
    return cases, trace


def run_focus_manual_check() -> dict[str, Any]:
    """Interactive 3-step live macOS Focus check on `~/.local/share/callyard/CallyardNotifier.app`
    with separated banner vs paired-audio observations (`M6`, `ADR-0011`):
      1. Authorize `dev.callyard.notifier` (if notDetermined) & Focus OFF urgent check
      2. Focus ON (Allowed Apps includes `CallyardNotifier`)
      3. Focus ON (Allowed Apps excludes `CallyardNotifier`) — separate banner suppression + paired audio prompts
    """
    print("\n=== M4 Live Focus Policy Check on CallyardNotifier.app (dev.callyard.notifier) ===")
    q0 = extract_json(run_cmd([str(NOTIFIER_BIN), "qualify", "--sound", "Glass.aiff"]).stdout)
    if q0.get("authorizationStatus") != "authorized":
        print("Step 0: Requesting macOS notification authorization for CallyardNotifier.app...")
        out_f = Path(tempfile.gettempdir()) / f"cy-m4-auth-{os.getpid()}.json"
        out_f.unlink(missing_ok=True)
        run_cmd(
            ["open", "-W", "-n", "-a", str(NOTIFIER_APP), "--args", "authorize", "--out", str(out_f)],
            timeout=60.0,
        )
        auth_res = extract_json(out_f.read_text()) if out_f.exists() else {}
        out_f.unlink(missing_ok=True)
        auth_status = auth_res.get("authorizationStatus")
        print(f"  Authorization status: {auth_status}")
        if auth_status != "authorized":
            raise RuntimeError(
                f"CallyardNotifier.app notification permission is {auth_status!r} (expected 'authorized'). "
                "Enable Notifications for CallyardNotifier in macOS System Settings -> Notifications and re-run `--phase focus`."
            )

    def post_live(tag: str, sound: str, paired: bool) -> dict[str, Any]:
        out_f = Path(tempfile.gettempdir()) / f"cy-m4-focus-{tag}-{os.getpid()}.json"
        out_f.unlink(missing_ok=True)
        argv = [
            "open",
            "-W",
            "-n",
            "-a",
            str(NOTIFIER_APP),
            "--args",
            "notify",
            "--alert-id",
            f"m4-focus-{tag}-{int(time.time())}",
            "--title",
            f"Callyard M4 ({tag})",
            "--body",
            f"Focus check [{tag}] sound={sound} paired={paired}",
            "--level",
            "timeSensitive",
            "--sound",
            sound,
            "--wait-sec",
            "4",
            "--out",
            str(out_f),
        ]
        if paired:
            argv.append("--paired-audio-fallback")
        run_cmd(argv, timeout=30.0)
        res = extract_json(out_f.read_text()) if out_f.exists() else {}
        out_f.unlink(missing_ok=True)
        # Keep strictly allowlisted telemetry keys (`L2`).
        audio = res.get("audio") if isinstance(res.get("audio"), dict) else {}
        return redact_value(
            {
                "mode": res.get("mode"),
                "requestedId": res.get("requestedId"),
                "requestedLevel": res.get("requestedLevel"),
                "requestedSound": res.get("requestedSound"),
                "addError": res.get("addError"),
                "authorizationStatus": res.get("authorizationStatus"),
                "audio": {
                    "requestedSound": audio.get("requestedSound"),
                    "soundStrategy": audio.get("soundStrategy"),
                    "pairedAudioFallbackRequested": audio.get("pairedAudioFallbackRequested"),
                    "pairedFallbackStarted": audio.get("pairedFallbackStarted"),
                    "pairedFallbackClean": audio.get("pairedFallbackClean"),
                },
            }
        )

    input("Step 1 (Focus OFF): Ensure macOS Focus/DND is OFF, then press Enter...")
    res_off = post_live("focus-off", "Glass.aiff", False)
    off_seen = input("  Did you see the Focus OFF alert banner? [y/n]: ").strip().lower().startswith("y")

    input("Step 2 (Focus ON — ALLOWED): Turn Focus ON with CallyardNotifier ALLOWED, then press Enter...")
    res_allow = post_live("focus-on-allowed", "Glass.aiff", False)
    allow_seen = input("  Did the banner break through Focus ON (allowed)? [y/n]: ").strip().lower().startswith("y")

    input("Step 3 (Focus ON — DENIED + paired audio): Remove CallyardNotifier from Focus Allowed Apps (keep Focus ON), then press Enter...")
    res_deny = post_live("focus-on-denied", "Glass.aiff", True)
    deny_banner_suppressed = (
        input("  Step 3a: Did the visual banner stay suppressed while Focus ON denied CallyardNotifier? [y/n]: ")
        .strip()
        .lower()
        .startswith("y")
    )
    deny_audio_heard = (
        input("  Step 3b: Did you hear the opt-in paired audio (`Glass.aiff`) play? [y/n]: ")
        .strip()
        .lower()
        .startswith("y")
    )
    paired_audio_tracker_ok = (
        res_deny.get("audio", {}).get("pairedFallbackStarted") is True
        and res_deny.get("audio", {}).get("pairedFallbackClean") is True
    )

    return {
        "focus_off_delivered": off_seen and res_off.get("addError") == "none",
        "focus_on_allowed_delivered": allow_seen and res_allow.get("addError") == "none",
        "focus_on_denied_banner_suppressed": deny_banner_suppressed and res_deny.get("addError") == "none",
        "focus_on_denied_paired_audio_verified": deny_audio_heard and paired_audio_tracker_ok,
        "focus_on_denied_policy_verified": (
            deny_banner_suppressed
            and deny_audio_heard
            and paired_audio_tracker_ok
            and res_deny.get("addError") == "none"
        ),
        "focus_off_raw": res_off,
        "focus_on_allowed_raw": res_allow,
        "focus_on_denied_raw": res_deny,
        "confirmed_at": now_iso(),
    }


def write_evidence(cases: list[dict[str, Any]], details: dict[str, Any]) -> None:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    redacted_cases = redact_value(cases)
    redacted_details = redact_value(details)
    cases_text = json.dumps(redacted_cases, indent=2) + "\n"
    md_lines = [
        "# Milestone M4 — Live Alerts, Swift Notifier, `callyard watch`, DND & Open Requests (`owed`)",
        "",
        f"- **Generated (UTC):** {now_iso()}",
        f"- **Callyard Binary SHA-256:** `{redacted_details.get('provenance', {}).get('callyard_bin_sha256')}`",
        f"- **Notifier Binary SHA-256:** `{redacted_details.get('provenance', {}).get('notifier_bin_sha256')}`",
        f"- **Probe Script SHA-256:** `{redacted_details.get('provenance', {}).get('probe_script_sha256')}`",
        f"- **Operator Real Config Files Untouched:** `{redacted_details.get('operator_configs_untouched')}`",
        "",
        "## Verdict Summary",
        "",
        "| Case ID | Status | Key Observations |",
        "|---|---|---|",
    ]
    for c in redacted_cases:
        md_lines.append(
            f"| `{c['case_id']}` | `{c['status']}` | `{json.dumps(c['observations'], sort_keys=True)}` |"
        )
    md_lines.extend(
        [
            "",
            "## Redacted Live Telemetry (`automated_trace` + `focus_manual`)",
            "",
            "```json",
            json.dumps(redacted_details, indent=2, sort_keys=True),
            "```",
            "",
        ]
    )
    md_text = "\n".join(md_lines)
    # Fail closed if any personal path or secret leaked past redaction (`L2`).
    M1B_COMMON.assert_redacted(cases_text, label="M4 live-results.json")
    M1B_COMMON.assert_redacted(md_text, label="M4 live-alerts-watch-dnd-owed.md")
    RESULTS_JSON.write_text(cases_text, encoding="utf-8")
    REPORT_MD.write_text(md_text, encoding="utf-8")


def load_json_if_exists(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def provenance_matches(a: dict[str, Any] | None, b: dict[str, Any]) -> bool:
    if not isinstance(a, dict):
        return False
    return all(
        a.get(k) == b.get(k) and isinstance(b.get(k), str) and len(b.get(k, "")) == 64
        for k in ("callyard_bin_sha256", "notifier_bin_sha256", "probe_script_sha256")
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--phase",
        choices=("automated", "focus", "all"),
        default="automated",
        help="Run automated live checks only, interactive Focus check only (requiring matching provenance), or all.",
    )
    args = ap.parse_args()

    if not CALLYARD_BIN.is_file():
        print(f"ERROR: build target/debug/callyard first ({CALLYARD_BIN})", file=sys.stderr)
        return 2
    if not NOTIFIER_BIN.is_file():
        print(f"ERROR: bundle CallyardNotifier.app first ({NOTIFIER_APP})", file=sys.stderr)
        return 2

    callyard_sha = sha256_file(CALLYARD_BIN)
    notifier_sha = sha256_file(NOTIFIER_BIN)
    probe_sha = sha256_file(PROBE_SCRIPT)
    versions = collect_live_versions()
    version_stamp = build_version_stamp(versions)
    current_prov = {
        "callyard_bin_sha256": callyard_sha,
        "notifier_bin_sha256": notifier_sha,
        "probe_script_sha256": probe_sha,
        "recorded_at": now_iso(),
    }

    pre_hashes = capture_operator_config_hashes()
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    auto_doc = load_json_if_exists(AUTOMATED_PHASE_JSON)
    focus_doc = load_json_if_exists(FOCUS_PHASE_JSON)

    pending_auto_write: str | None = None
    pending_focus_write: str | None = None

    if args.phase in ("automated", "all"):
        case1_auto = run_case1_automated()
        cases_234, trace_234 = run_cases_2_3_4(callyard_sha, notifier_sha, probe_sha, version_stamp)
        auto_doc = redact_value(
            {
                "provenance": current_prov,
                "versions": versions,
                "case1_automated": case1_auto,
                "cases_2_3_4": cases_234,
                "trace": trace_234,
            }
        )
        auto_text = json.dumps(auto_doc, indent=2, sort_keys=True) + "\n"
        M1B_COMMON.assert_redacted(auto_text, label="M4 automated-phase.json")
        pending_auto_write = auto_text
    else:
        # `--phase focus`: REFUSE to combine with missing or mismatched automated phase (`H8`)!
        if not auto_doc or not provenance_matches(auto_doc.get("provenance"), current_prov):
            print(
                "ERROR: automated-phase.json is missing or its provenance SHAs do not match current binaries/probe; "
                "re-run `--phase automated` first before `--phase focus` (H8).",
                file=sys.stderr,
            )
            return 1
        case1_auto = auto_doc["case1_automated"]
        cases_234 = auto_doc["cases_2_3_4"]

    if args.phase in ("focus", "all"):
        focus_manual = run_focus_manual_check()
        focus_doc = redact_value(
            {
                "provenance": current_prov,
                "versions": versions,
                "focus_manual": focus_manual,
            }
        )
        focus_text = json.dumps(focus_doc, indent=2, sort_keys=True) + "\n"
        M1B_COMMON.assert_redacted(focus_text, label="M4 focus-phase.json")
        pending_focus_write = focus_text
    elif not (focus_doc and provenance_matches(focus_doc.get("provenance"), current_prov)):
        # NEVER carry forward stale Focus booleans from a previous build (`H8`)!
        focus_doc = None

    # Validate immutable operator configs AND `ClaudeConfigGuard` BEFORE publishing ANY phase
    # or merged evidence artifact (`L2`)!
    post_hashes = capture_operator_config_hashes()
    configs_untouched = pre_hashes == post_hashes
    if not configs_untouched:
        print(f"ERROR: operator config files changed! pre={pre_hashes} post={post_hashes}", file=sys.stderr)
        return 1

    claude_guard_info = (auto_doc.get("trace", {}) if auto_doc else {}).get("claude_config_guard", {})
    claude_guard_ok = bool(
        claude_guard_info.get("claude_json_verified_clean")
        and claude_guard_info.get("settings_json_unchanged")
    )
    if not claude_guard_ok:
        print(f"ERROR: ClaudeConfigGuard audit did not verify clean restoration: {claude_guard_info}", file=sys.stderr)
        return 1

    if pending_auto_write is not None:
        AUTOMATED_PHASE_JSON.write_text(pending_auto_write, encoding="utf-8")
    if pending_focus_write is not None:
        FOCUS_PHASE_JSON.write_text(pending_focus_write, encoding="utf-8")

    focus_obs = focus_doc.get("focus_manual", {}) if focus_doc else {}
    c1_obs = {
        "adhoc_codesign_verified": case1_auto["signing_ok"],
        "entitlement_zero_restricted_bytes": case1_auto["entitlement_zero_restricted_bytes"],
        "separated_qualification_fields": case1_auto["separated_qualification_fields"],
        "configurable_sound_non_sosumi_verified": case1_auto["configurable_sound_non_sosumi_verified"],
        "focus_off_delivered": bool(focus_obs.get("focus_off_delivered", False)),
        "focus_on_allowed_delivered": bool(focus_obs.get("focus_on_allowed_delivered", False)),
        "focus_on_denied_banner_suppressed": bool(focus_obs.get("focus_on_denied_banner_suppressed", False)),
        "focus_on_denied_paired_audio_verified": bool(focus_obs.get("focus_on_denied_paired_audio_verified", False)),
        "focus_on_denied_policy_verified": bool(focus_obs.get("focus_on_denied_policy_verified", False)),
        "notifier_bin_sha256": notifier_sha,
        "callyard_bin_sha256": callyard_sha,
        "probe_script_sha256": probe_sha,
    }
    c1_auto_ok = bool(case1_auto.get("all_passed"))
    c1_full_ok = c1_auto_ok and all(
        c1_obs[k] is True
        for k in (
            "focus_off_delivered",
            "focus_on_allowed_delivered",
            "focus_on_denied_banner_suppressed",
            "focus_on_denied_paired_audio_verified",
            "focus_on_denied_policy_verified",
        )
    )
    case1_status = (
        "pass"
        if c1_full_ok
        else ("pending_manual_focus" if args.phase == "automated" and c1_auto_ok else "fail")
    )
    case1_record = {
        "case_id": "m4-live-swift-notifier-and-focus-policy",
        "version": version_stamp,
        "status": case1_status,
        "evidence_file": "docs/evidence/M4/live-alerts-watch-dnd-owed.md",
        "observations": c1_obs,
    }

    by_id = {c["case_id"]: c for c in cases_234}
    by_id[case1_record["case_id"]] = case1_record
    ordered_ids = [
        "m4-live-swift-notifier-and-focus-policy",
        "m4-live-alerts-routing-controls-and-stale-click-safety",
        "m4-live-dnd-four-way-and-owed-single-reminder",
        "m4-live-watch-cmux2-dock-plain-tty-and-peer-acl",
    ]
    final_cases = [by_id[cid] for cid in ordered_ids if cid in by_id]

    merged_details = {
        "provenance": current_prov,
        "versions": versions,
        "operator_configs_untouched": configs_untouched,
        "claude_config_guard_restored": claude_guard_ok,
        "claude_config_guard": claude_guard_info,
        "operator_config_hashes": post_hashes,
        "case1_automated": case1_auto,
        "automated_trace": auto_doc.get("trace", {}) if auto_doc else {},
        "focus_manual": focus_obs if focus_doc else None,
    }
    write_evidence(final_cases, merged_details)

    print(json.dumps(final_cases, indent=2))
    if args.phase == "automated":
        # Fail closed if ANY automated Case 1 check OR Cases 2/3/4 failed (`H8`)!
        ok = c1_auto_ok and all(c["status"] == "pass" for c in cases_234)
        return 0 if ok else 1
    return 0 if all(c["status"] == "pass" for c in final_cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
