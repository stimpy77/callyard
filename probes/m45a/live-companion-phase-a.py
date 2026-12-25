#!/usr/bin/env python3
"""
Milestone M4.5a Live Split Verification Probe (`M4.5a-06`):
Runs 100% disposable end-to-end verification across BOTH domains required by `ADR-0012`
and `docs/milestones/M4.5a-companion-core-ui-and-groups.md`:

  Case 1 (`m45a-live-release-bundle-isolation-and-signing`):
    - Proves root headless Cargo workspace (`cargo tree --workspace`) has ZERO `gpui`/`gpui-kit`/
      `tray-icon` GUI dependencies.
    - Verifies `~/.local/share/callyard/CallyardCompanion.app` strict deep codesign, distinct
      bundle ID `dev.callyard.companion`, `LSUIElement = true`, zero entitlements, hardened
      runtime, exact binary SHA-256 provenance, and Cargo `--message-format=json` manifest proof
      of ZERO `driver`/`driver-in-release`/`test-support` features.

  Case 2 (`m45a-live-finder-launch-enrollment-auth-revocation-and-negatives`):
    - Spawns a disposable `callyard daemon` + isolated outside-operator `tmux` terminal.
    - Launches the REAL signed release `CallyardCompanion.app` via macOS LaunchServices
      (`open -n -g -a ...`, verifying real `ppid == 1`, no TTY, zero agent env markers).
    - Negative #1: Unenrolled LaunchServices Companion is rejected before enrollment.
    - Positive Enrollment: Runs real `callyard companion trust` OOB confirmation ceremony in
      `standard` mode (`ConfirmationRequired` -> `callyard confirm <id>` -> `companion trust`),
      verifying enrolled `cdhash` matches installed `CallyardCompanion.app`.
    - Positive Live Auth + Groups + Stream: Verifies the LaunchServices release Companion connects
      over real UDS `LOCAL_PEERTOKEN` + `SecCodeCheckValidity` + `cdhash` and opens a live
      `StreamEvents` subscription; exercises live `callyard group create/list/delete` and
      `callyard send --preview`.
    - Immediate Stream Revocation (`B1`): Runs `callyard companion trust --revoke` and verifies
      `disconnected_streams >= 1` (proving immediate termination of the live release Companion's
      authenticated UDS stream!) and post-revoke denial.
    - Negative #2: Refuses copied bundle residing under `/tmp`.
    - Daemon Restart Recovery: Restarts disposable daemon and verifies Companion trust persists
      in SQLite `meta` after re-enrollment.

  Case 3 (`m45a-live-driver-accesskit-and-rendered-screenshots`):
    - Launches the debug `driver`-enabled build (`apps/callyard-companion/target/debug/callyard-companion`)
      with `GPUI_KIT_DRIVER=stdin` (completely separate from the signed release bundle!).
    - Runs real AccessKit `find role:button` queries and captures real GPU-rendered Metal PNG
      screenshots across:
        1. Narrow docked rail (`360x680`, *Switchboard Obsidian* dark, populated Attention/Groups/Canvas)
        2. Wide split (`780x680`, *Drafting Vellum* light, two-column workspace + Canvas + Stream)
        3. Compact narrow (`310x640`, *Amber Constellation*, header overflow pill + `Graph` tab)
        4. Live unenrolled debug binary connected to a REAL disposable `callyard daemon` (`380x640`,
           proving real `UntrustedOrRevoked` UI recovery state!).
"""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "probes" / "m1b"))
import _common as M1B_COMMON  # type: ignore  # noqa: E402

CALLYARD_BIN = REPO_ROOT / "target" / "debug" / "callyard"
COMPANION_DIR = REPO_ROOT / "apps" / "callyard-companion"
COMPANION_RAW_REL = COMPANION_DIR / "target" / "release" / "callyard-companion"
COMPANION_DRIVER_BIN = COMPANION_DIR / "target" / "debug" / "callyard-companion"
COMPANION_APP = Path.home() / ".local" / "share" / "callyard" / "CallyardCompanion.app"
COMPANION_BIN = COMPANION_APP / "Contents" / "MacOS" / "callyard-companion"
COMPANION_MANIFEST = Path.home() / ".local" / "share" / "callyard" / "CallyardCompanion.app.manifest.json"
PROBE_SCRIPT = Path(__file__).resolve()
EVIDENCE_DIR = REPO_ROOT / "docs" / "evidence" / "M4.5a"
RESULTS_JSON = EVIDENCE_DIR / "live-results.json"
REPORT_MD = EVIDENCE_DIR / "live-companion-phase-a.md"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compute_companion_sources_sha256(comp_dir: Path) -> str:
    h = hashlib.sha256()
    repo_root = comp_dir.parent.parent
    entries: list[tuple[str, Path]] = []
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


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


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


def strip_agent_env() -> dict[str, str]:
    prefixes = (
        "CLAUDE",
        "CODEX_",
        "ANTIGRAVITY_",
        "PI_",
        "OMP_",
        "OPENCODE",
        "AGENT_",
        "CALLYARD_",
    )
    clean: dict[str, str] = {}
    for k, v in os.environ.items():
        if k in ("CLAUDECODE", "AI_AGENT", "OPENCODE") or any(k.startswith(p) for p in prefixes):
            continue
        clean[k] = v
    return clean


class TmuxOperatorTerminal:
    """Isolated tmux server providing a genuine interactive outside operator terminal (stdin/stdout on PTY)."""

    def __init__(self, tag: str, extra_env: dict[str, str]) -> None:
        self.socket = f"cy-m45a-op-{tag}-{os.getpid()}"
        self.session = "op"
        self.extra_env = dict(extra_env)
        self.base_env = strip_agent_env()
        self.base_env.update(self.extra_env)
        self.base_env.pop("TMUX", None)
        self.base_env.pop("TMUX_PANE", None)
        self._seq = 0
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
            timeout=10.0,
        )
        if r.returncode != 0:
            raise RuntimeError(f"failed starting isolated tmux operator session: {r.stderr}")
        time.sleep(0.35)
        exports = " ".join(f"{k}={shlex.quote(v)}" for k, v in sorted(self.extra_env.items()))
        if exports:
            rc, out, _ = self.run_shell(f"export {exports}")
            if rc != 0:
                raise RuntimeError(f"failed exporting env in tmux op: {out}")

    def run_shell(self, cmd: str, timeout: float = 15.0) -> tuple[int, str, str]:
        self._seq += 1
        tag = f"M45OP_{self._seq}_{os.getpid()}"
        start_m = f"__S_{tag}__"
        end_m = f"__E_{tag}__"
        pane_cmd = f"printf '{start_m}\\n'; {cmd}; printf '\\n{end_m}:%s\\n' $?"
        r = run_cmd(
            ["tmux", "-L", self.socket, "send-keys", "-t", f"{self.session}:0.0", pane_cmd, "Enter"],
            env=self.base_env,
            timeout=5.0,
        )
        if r.returncode != 0:
            raise RuntimeError(f"tmux send-keys failed: {r.stderr}")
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
                timeout=5.0,
            )
            txt = cap.stdout
            m = re.search(rf"{re.escape(end_m)}:(\d+)", txt)
            if m:
                rc = int(m.group(1))
                si = txt.rfind(start_m + "\n")
                body = txt[si + len(start_m) + 1 : m.start()].strip() if si >= 0 else txt
                return rc, body, body
            time.sleep(0.06)
        raise TimeoutError(f"tmux operator command timed out after {timeout}s: {cmd}")

    def run(self, argv: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
        cmd_str = " ".join(shlex.quote(a) for a in argv)
        return self.run_shell(cmd_str, timeout=timeout)

    def close(self) -> None:
        run_cmd(["tmux", "-L", self.socket, "kill-server"], env=self.base_env, timeout=5.0)


def wait_for_socket(sock_path: Path, proc: subprocess.Popen[str] | None = None, timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if sock_path.exists():
            return
        if proc is not None and proc.poll() is not None:
            out, err = proc.communicate(timeout=2.0)
            raise RuntimeError(
                f"daemon exited prematurely (rc={proc.returncode}) before creating {sock_path}: stdout={out!r} stderr={err!r}"
            )
        time.sleep(0.05)
    raise TimeoutError(f"daemon socket never appeared at {sock_path}")


def find_companion_pids(runtime_dir: Path) -> list[int]:
    """Finds running CallyardCompanion.app PIDs whose process environment matches `runtime_dir`."""
    r = run_cmd(["pgrep", "-f", str(COMPANION_BIN)], timeout=5.0)
    if r.returncode != 0 or not r.stdout.strip():
        return []
    matched: list[int] = []
    for line in r.stdout.strip().splitlines():
        try:
            pid = int(line.strip())
        except ValueError:
            continue
        env_r = run_cmd(["ps", "eww", "-o", "command=", "-p", str(pid)], timeout=5.0)
        if str(runtime_dir) in (env_r.stdout or ""):
            matched.append(pid)
    return matched


def kill_pid(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    for _ in range(20):
        try:
            os.kill(pid, 0)
        except OSError:
            return
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def collect_versions() -> str:
    parts: list[str] = []
    for label, argv in (
        ("callyard", [str(CALLYARD_BIN), "--version"]),
        ("rustc", ["rustc", "--version"]),
        ("tmux", ["tmux", "-V"]),
    ):
        r = run_cmd(argv, timeout=15.0)
        txt = (r.stdout or r.stderr).strip().splitlines()[0] if (r.stdout or r.stderr).strip() else "unknown"
        parts.append(f"{label}={M1B_COMMON.redact(txt)}")
    ver_file = COMPANION_DIR / "VERSION"
    comp_ver = ver_file.read_text().strip() if ver_file.exists() else "unknown"
    parts.append(f"companion={comp_ver}")
    return "; ".join(parts)


def run_case_1(prov: dict[str, str]) -> tuple[dict[str, Any], dict[str, Any]]:
    print("==> Case 1: Release bundle isolation, signing, zero-GUI root workspace & Cargo JSON features")
    tree = run_cmd(["cargo", "tree", "--workspace"], cwd=REPO_ROOT, timeout=30.0)
    if tree.returncode != 0:
        raise RuntimeError(f"cargo tree failed: {tree.stderr}")
    tree_out = tree.stdout
    gui_hits = [
        tok for tok in ("gpui-kit", "gpui ", "gpui-pre", "tray-icon") if tok in tree_out
    ]
    headless_zero_gui = len(gui_hits) == 0

    cs_verify = run_cmd(["codesign", "--verify", "--deep", "--strict", str(COMPANION_APP)], timeout=10.0)
    codesign_strict_ok = cs_verify.returncode == 0

    cs_ent = run_cmd(["codesign", "-d", "--entitlements", "-", str(COMPANION_APP)], timeout=10.0)
    entitlement_zero = cs_ent.returncode == 0 and cs_ent.stdout.strip() == ""

    cs_info = run_cmd(["codesign", "-dvvv", str(COMPANION_APP)], timeout=10.0)
    cs_text = (cs_info.stdout or "") + "\n" + (cs_info.stderr or "")
    m_id = re.search(r"^Identifier=(.+)$", cs_text, re.MULTILINE)
    m_cd = re.search(r"^CDHash=([0-9a-f]+)$", cs_text, re.MULTILINE)
    signing_id = m_id.group(1).strip() if m_id else ""
    cdhash = m_cd.group(1).strip() if m_cd else ""
    hardened_runtime = bool(re.search(r"flags=0x[0-9a-f]+\([^)]*\bruntime\b[^)]*\)", cs_text))

    plist = plistlib.loads((COMPANION_APP / "Contents" / "Info.plist").read_bytes())
    lsui_true = plist.get("LSUIElement") is True
    zero_url_schemes = "CFBundleURLTypes" not in plist

    manifest = json.loads(COMPANION_MANIFEST.read_text(encoding="utf-8"))
    raw_sha = sha256_file(COMPANION_RAW_REL)
    signed_sha = sha256_file(COMPANION_BIN)
    manifest_matches = (
        manifest.get("bundle_identifier") == "dev.callyard.companion"
        and manifest.get("entitlement_bytes") == 0
        and manifest.get("hardened_runtime") is True
        and manifest.get("companion_sources_sha256") == prov["companion_sources_sha256"]
        and manifest.get("raw_release_bin_sha256") == raw_sha
        and manifest.get("signed_installed_bin_sha256") == signed_sha
        and manifest.get("cdhash") == cdhash
    )
    feats = manifest.get("release_artifact_features") or {}
    forbidden = {"driver", "driver-in-release", "test-support"}
    forbidden_found: dict[str, list[str]] = {}
    for k, flist in feats.items():
        bad = sorted(set(flist) & forbidden)
        if bad:
            forbidden_found[k] = bad
    cargo_json_zero_driver_test = (
        isinstance(feats, dict)
        and "callyard-companion" in feats
        and "gpui-kit" in feats
        and len(forbidden_found) == 0
    )

    obs = {
        "headless_workspace_zero_gui_deps": headless_zero_gui,
        "codesign_strict_verified": codesign_strict_ok,
        "distinct_bundle_identifier_verified": signing_id == "dev.callyard.companion",
        "lsuielement_accessory_verified": lsui_true,
        "zero_url_schemes_verified": zero_url_schemes,
        "entitlement_zero_restricted_bytes": entitlement_zero,
        "hardened_runtime_verified": hardened_runtime,
        "manifest_provenance_verified": manifest_matches,
        "cargo_json_zero_driver_or_test_support": cargo_json_zero_driver_test,
        **prov,
    }
    if not all(v is True for k, v in obs.items() if not k.endswith("_sha256")):
        raise RuntimeError(f"Case 1 failed invariants: {obs}")

    trace = {
        "gui_hits_in_root_workspace": gui_hits,
        "signing_id": signing_id,
        "cdhash": cdhash,
        "release_artifact_features": feats,
    }
    return obs, trace


def run_case_2(prov: dict[str, str]) -> tuple[dict[str, Any], dict[str, Any]]:
    print("==> Case 2: LaunchServices signed release Companion auth, enrollment, stream revocation & negatives")
    tmp_root = Path(tempfile.mkdtemp(prefix="cy45-", dir="/tmp"))
    rt_dir = tmp_root / "rt"
    st_dir = tmp_root / "state"
    cfg_path = tmp_root / "companion.json"
    rt_dir.mkdir(mode=0o700)
    st_dir.mkdir(mode=0o700)

    daemon_env = strip_agent_env()
    daemon_env["CALLYARD_RUNTIME_DIR"] = str(rt_dir)
    daemon_env["CALLYARD_STATE_DIR"] = str(st_dir)

    daemon_proc: subprocess.Popen[str] | None = None
    daemon_stderr_path = tmp_root / "daemon.stderr.log"
    daemon_stderr_fh = open(daemon_stderr_path, "w+", encoding="utf-8")
    op_term: TmuxOperatorTerminal | None = None
    launched_pids: list[int] = []
    copied_tmp_app: Path | None = None
    trace: dict[str, Any] = {}

    def count_companion_rejects(pid: int) -> int:
        daemon_stderr_fh.flush()
        txt = daemon_stderr_path.read_text(encoding="utf-8", errors="replace")
        return len(re.findall(rf"companion_auth_rejected pid={pid}\b", txt))

    try:
        daemon_proc = subprocess.Popen(
            [str(CALLYARD_BIN), "daemon"],
            env=daemon_env,
            stdout=subprocess.PIPE,
            stderr=daemon_stderr_fh,
            text=True,
        )
        wait_for_socket(rt_dir / "broker.sock", proc=daemon_proc, timeout=8.0)

        op_term = TmuxOperatorTerminal(
            "case2",
            {
                "CALLYARD_RUNTIME_DIR": str(rt_dir),
                "CALLYARD_STATE_DIR": str(st_dir),
            },
        )

        # Negative #0: Verify initial companion status is unenrolled.
        rc, out, err = op_term.run([str(CALLYARD_BIN), "companion", "status", "--json"])
        if rc != 0:
            raise RuntimeError(f"companion status failed: rc={rc} err={err}")
        st0 = extract_json(out)
        initial_unenrolled = st0.get("data", {}).get("enrolled") is False

        # Launch signed release CallyardCompanion.app via real macOS LaunchServices (`open -n -g -a`),
        # capturing stderr lifecycle diagnostics and opening the non-activating sliver panel (`M12`).
        comp_stderr_path = tmp_root / "companion-release.stderr.log"
        open_res = run_cmd(
            [
                "open",
                "-n",
                "-g",
                "-a",
                str(COMPANION_APP),
                "--stderr",
                str(comp_stderr_path),
                "--env",
                f"CALLYARD_RUNTIME_DIR={rt_dir}",
                "--env",
                f"CALLYARD_COMPANION_CONFIG={cfg_path}",
                "--env",
                "CALLYARD_COMPANION_OPEN_SLIVER=1",
            ],
            env=strip_agent_env(),
            timeout=10.0,
        )
        if open_res.returncode != 0:
            raise RuntimeError(f"open -n -g -a failed: {open_res.stderr}")

        def read_companion_lifecycle() -> list[str]:
            if not comp_stderr_path.is_file():
                return []
            return [
                ln.strip()
                for ln in comp_stderr_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if "companion_lifecycle:" in ln
            ]

        # Wait for the launched Companion process to appear and verify LaunchServices provenance.
        comp_pid = None
        deadline = time.time() + 8.0
        while time.time() < deadline:
            pids = find_companion_pids(rt_dir)
            if pids:
                comp_pid = pids[0]
                break
            time.sleep(0.1)
        if comp_pid is None:
            raise RuntimeError("LaunchServices-launched CallyardCompanion.app PID not found")
        launched_pids.append(comp_pid)

        ps_meta = run_cmd(["ps", "-o", "ppid=,tty=", "-p", str(comp_pid)], timeout=5.0)
        parts = ps_meta.stdout.strip().split()
        ppid = int(parts[0]) if parts else -1
        tty = parts[1] if len(parts) > 1 else ""
        ps_env = run_cmd(["ps", "eww", "-o", "command=", "-p", str(comp_pid)], timeout=5.0)
        leaked_agent_vars = [
            m
            for m in ("CLAUDECODE=", "CODEX_SANDBOX", "ANTIGRAVITY_AGENT=")
            if m in (ps_env.stdout or "")
        ]
        launchservices_provenance_ok = ppid == 1 and tty == "??" and len(leaked_agent_vars) == 0

        # M12: Verify real release AppKit native lifecycle on `comp_pid`:
        #   1. Initial sidebar opened with live `policy=accessory` and `tray_alive=true` (plus GPUI focus telemetry).
        #   2. Non-activating `GPUIPanel` sliver configured cleanly (`nonactivating=true`).
        #   3. Native AppKit `performClose:` -> `windowShouldClose:` preserves `TrayIcon` and `Accessory` policy.
        #   4. LaunchServices `open -g -a` reopens the sidebar cleanly (`event=app_reopen` + 2nd `sidebar_opened`).
        lc_dl = time.time() + 6.0
        lc_lines: list[str] = []
        while time.time() < lc_dl:
            lc_lines = read_companion_lifecycle()
            has_open = any("event=sidebar_opened" in ln for ln in lc_lines)
            has_sliver = any("event=sliver_opened" in ln for ln in lc_lines)
            if has_open and has_sliver:
                break
            time.sleep(0.1)

        # Close the floating sidebar window cleanly via local POSIX SIGUSR1 toggle (zero TCC needed,
        # zero CLI flags or URL schemes), verifying `sidebar_closed` preserves `TrayIcon` & Accessory!
        os.kill(comp_pid, signal.SIGUSR1)
        close_dl = time.time() + 4.0
        while time.time() < close_dl:
            lc_lines = read_companion_lifecycle()
            if any("event=sidebar_closed" in ln for ln in lc_lines):
                break
            time.sleep(0.1)

        # Reopen the sidebar via real LaunchServices reopen (`open -g -a`, NO `-n`).
        _ = run_cmd(
            ["open", "-g", "-a", str(COMPANION_APP)],
            env=strip_agent_env(),
            timeout=8.0,
        )
        reopen_dl = time.time() + 5.0
        while time.time() < reopen_dl:
            lc_lines = read_companion_lifecycle()
            open_cnt = sum(1 for ln in lc_lines if "event=sidebar_opened" in ln)
            if open_cnt >= 2:
                break
            time.sleep(0.1)

        sidebar_open_lines = [ln for ln in lc_lines if "event=sidebar_opened" in ln]
        sidebar_close_lines = [ln for ln in lc_lines if "event=sidebar_closed" in ln]
        app_reopen_lines = [ln for ln in lc_lines if "event=app_reopen" in ln]
        sliver_lines = [ln for ln in lc_lines if "event=sliver_opened" in ln]

        lifecycle_sequence: list[str] = []
        for ln in lc_lines:
            if "event=sidebar_opened" in ln:
                lifecycle_sequence.append("sidebar_opened")
            elif "event=sliver_opened" in ln:
                lifecycle_sequence.append("sliver_opened")
            elif "event=sidebar_closed" in ln:
                if "via=native_should_close" in ln:
                    lifecycle_sequence.append("sidebar_closed:native_should_close")
                else:
                    lifecycle_sequence.append("sidebar_closed:programmatic_toggle")
            elif "event=app_reopen" in ln:
                lifecycle_sequence.append("app_reopen")

        def verify_ordered_lifecycle(seq: list[str]) -> bool:
            try:
                i_open1 = seq.index("sidebar_opened")
                i_close = seq.index("sidebar_closed:native_should_close", i_open1 + 1)
                i_reopen = seq.index("app_reopen", i_close + 1)
                _i_open2 = seq.index("sidebar_opened", i_reopen + 1)
                return True
            except ValueError:
                return False

        sliver_panel_configured = ""
        for ln in sliver_lines:
            m_pan = re.search(r"panel=(.+?)\s+policy=", ln)
            if m_pan:
                sliver_panel_configured = m_pan.group(1).strip()
                break

        release_live_accessory_policy_verified = (
            len(sidebar_open_lines) >= 2
            and all("policy=accessory" in ln for ln in sidebar_open_lines)
            and all("policy=accessory" in ln for ln in sidebar_close_lines)
        )
        release_sliver_panel_configured_verified = (
            "class=GPUIPanel" in sliver_panel_configured
            and "nonactivating=true" in sliver_panel_configured
        )
        release_native_should_close_verified = (
            any("via=native_should_close" in ln for ln in sidebar_close_lines)
            and verify_ordered_lifecycle(lifecycle_sequence)
        )
        release_close_reopen_tray_preserved_verified = (
            release_native_should_close_verified
            and len(sidebar_close_lines) >= 1
            and len(app_reopen_lines) >= 1
            and len(sidebar_open_lines) >= 2
            and all("tray_alive=true" in ln for ln in sidebar_close_lines)
            and all("tray_alive=true" in ln for ln in sidebar_open_lines)
        )
        gpui_input_focus_attached_observed = (
            len(sidebar_open_lines) >= 2
            and all("gpui_input_focus_attached=true" in ln for ln in sidebar_open_lines)
        )
        os_window_active_observed = any(
            "os_window_active=true" in ln for ln in sidebar_open_lines
        )

        # Negative #1: Wait for the unenrolled LaunchServices Companion (`comp_pid`) to actually hit
        # the daemon and be actively rejected in daemon stderr (`R2-Medium4`), with 0 streams active!
        unenrolled_rejects = 0
        dl_un = time.time() + 4.0
        while time.time() < dl_un:
            unenrolled_rejects = count_companion_rejects(comp_pid)
            if unenrolled_rejects >= 1:
                break
            time.sleep(0.1)
        rc_un, out_un, err_un = op_term.run(
            [str(CALLYARD_BIN), "companion", "trust", "--revoke", "--json"]
        )
        if rc_un != 0:
            raise RuntimeError(f"pre-enroll revoke probe failed: rc={rc_un} err={err_un}")
        un_doc = extract_json(out_un).get("data", {})
        initial_unenrolled_rejected_by_daemon = (
            unenrolled_rejects >= 1
            and un_doc.get("enrolled") is False
            and int(un_doc.get("disconnected_streams", -1)) == 0
        )

        # Positive Enrollment Ceremony (`H6`):
        # 1. `callyard companion trust --json` returns ConfirmationRequired (never silent!).
        # 2. `callyard confirm <id> --detail --json` exposes full (bundle_path, signing_id, cdhash, hardened_runtime, binding_sha256).
        # 3. Binding-less `callyard confirm <id>` is REFUSED for `companion_trust`!
        # 4. Explicit binding approval `callyard confirm <id> --binding <sha>` + commit succeeds!
        rc_t1, out_t1, err_t1 = op_term.run([str(CALLYARD_BIN), "companion", "trust", "--json"])
        m_cfm = re.search(r"(cfm-[a-z0-9]+)", (out_t1 + "\n" + err_t1))
        if rc_t1 == 0 or not m_cfm:
            raise RuntimeError(
                f"expected ConfirmationRequired from companion trust in standard mode, got rc={rc_t1} out={out_t1} err={err_t1}"
            )
        cfm_id = m_cfm.group(1)
        enrollment_oob_required = True

        rc_det, out_det, err_det = op_term.run(
            [str(CALLYARD_BIN), "confirm", cfm_id, "--detail", "--json"]
        )
        if rc_det != 0:
            raise RuntimeError(f"confirm --detail failed: rc={rc_det} err={err_det}")
        det_doc = extract_json(out_det).get("data", {})
        binding_sha = str(det_doc.get("binding_sha256") or "")
        det_details = (det_doc.get("display_json") or {}).get("details") or {}
        manifest = json.loads(COMPANION_MANIFEST.read_text(encoding="utf-8"))
        detail_complete = (
            len(binding_sha) == 64
            and det_details.get("signing_id") == "dev.callyard.companion"
            and det_details.get("cdhash") == manifest.get("cdhash")
            and det_details.get("hardened_runtime") is True
            and bool(det_details.get("bundle_path"))
        )

        # Binding-less confirm MUST be rejected for `companion_trust` (`H6`)!
        rc_nobind, _, _ = op_term.run([str(CALLYARD_BIN), "confirm", cfm_id, "--json"])
        bindingless_confirm_rejected = rc_nobind != 0

        rc_c, out_c, err_c = op_term.run(
            [str(CALLYARD_BIN), "confirm", cfm_id, "--binding", binding_sha, "--json"]
        )
        if rc_c != 0:
            raise RuntimeError(f"confirm {cfm_id} --binding failed: rc={rc_c} err={err_c}")

        rc_t2, out_t2, err_t2 = op_term.run(
            [str(CALLYARD_BIN), "companion", "trust", "--confirmation-id", cfm_id, "--json"]
        )
        if rc_t2 != 0:
            raise RuntimeError(f"companion trust commit failed: rc={rc_t2} out={out_t2} err={err_t2}")
        trust_doc = extract_json(out_t2).get("data", {})
        enrollment_committed_ok = (
            trust_doc.get("enrolled") is True
            and trust_doc.get("cdhash") == manifest.get("cdhash")
            and trust_doc.get("hardened_runtime") is True
        )
        enrollment_binding_ceremony_verified = (
            detail_complete and bindingless_confirm_rejected and enrollment_committed_ok
        )

        # Exercise hierarchical group CLI (`create`, nested `--parent`, `move --root` (`H5`),
        # `list`, `send --preview` (`M12`), and `delete` (`M12`)).
        rc_ge, out_ge, err_ge = op_term.run(
            [str(CALLYARD_BIN), "group", "create", "eng", "--description", "root eng", "--json"]
        )
        if rc_ge != 0:
            raise RuntimeError(f"group create eng failed: rc={rc_ge} err={err_ge}")
        eng_doc = extract_json(out_ge).get("data", {})
        eng_gid = eng_doc.get("group_id")

        rc_g1, out_g1, err_g1 = op_term.run(
            [
                str(CALLYARD_BIN),
                "group",
                "create",
                "backend",
                "--parent",
                "eng",
                "--description",
                "api",
                "--json",
            ]
        )
        if rc_g1 != 0:
            raise RuntimeError(f"group create backend failed: rc={rc_g1} err={err_g1}")
        grp_doc = extract_json(out_g1).get("data", {})
        group_cli_ok = (
            grp_doc.get("name") == "backend"
            and grp_doc.get("revision") == 1
            and grp_doc.get("parent_group_id") == eng_gid
        )

        # H5 live verification: `callyard group move backend --root` clears `parent_group_id`!
        rc_gm, out_gm, err_gm = op_term.run(
            [str(CALLYARD_BIN), "group", "move", "backend", "--root", "--json"]
        )
        if rc_gm != 0:
            raise RuntimeError(f"group move --root failed: rc={rc_gm} err={err_gm}")
        moved_doc = extract_json(out_gm).get("data", {})
        moved_to_root_ok = (
            moved_doc.get("name") == "backend"
            and moved_doc.get("parent_group_id") is None
            and moved_doc.get("revision") == 2
        )

        rc_gl, out_gl, err_gl = op_term.run([str(CALLYARD_BIN), "group", "list", "--json"])
        if rc_gl != 0:
            raise RuntimeError(f"group list failed: rc={rc_gl} err={err_gl}")
        listed_groups = extract_json(out_gl).get("data", {}).get("groups", [])
        backend_listed = next((g for g in listed_groups if g.get("name") == "backend"), None)
        group_list_ok = (
            len(listed_groups) == 2
            and backend_listed is not None
            and backend_listed.get("parent_group_id") is None
        )

        # M12: `callyard send --preview @backend` returns authoritative recipient digest!
        rc_prev, out_prev, err_prev = op_term.run(
            [str(CALLYARD_BIN), "send", "--preview", "@backend"]
        )
        send_preview_verified = (
            rc_prev == 0 and bool(re.search(r"digest=[0-9a-f]{64}", out_prev))
        )

        # M12: `callyard group delete backend` removes backend cleanly!
        rc_gd, out_gd, err_gd = op_term.run(
            [str(CALLYARD_BIN), "group", "delete", "backend", "--json"]
        )
        if rc_gd != 0:
            raise RuntimeError(f"group delete backend failed: rc={rc_gd} err={err_gd}")
        rc_gl2, out_gl2, err_gl2 = op_term.run([str(CALLYARD_BIN), "group", "list", "--json"])
        if rc_gl2 != 0:
            raise RuntimeError(f"group list after delete failed: rc={rc_gl2} err={err_gl2}")
        remaining_names = [
            g.get("name") for g in extract_json(out_gl2).get("data", {}).get("groups", [])
        ]
        group_move_root_and_delete_verified = (
            moved_to_root_ok and remaining_names == ["eng"]
        )

        # Wait so the LaunchServices-launched Companion's reconnect timer opens its live StreamEvents!
        time.sleep(3.5)

        # Immediate Active Stream Revocation (`B1`): `companion trust --revoke` must cut >= 1 live stream!
        rc_rev, out_rev, err_rev = op_term.run(
            [str(CALLYARD_BIN), "companion", "trust", "--revoke", "--json"]
        )
        if rc_rev != 0:
            raise RuntimeError(f"companion trust --revoke failed: rc={rc_rev} err={err_rev}")
        rev_doc = extract_json(out_rev).get("data", {})
        disconnected_streams = int(rev_doc.get("disconnected_streams", 0))
        if disconnected_streams < 1:
            # If the Companion hit its 5s backoff window just before enrollment, re-enroll once
            # via the explicit `--confirm-phrase` ceremony, wait 5.5s, and revoke again!
            op_term.run(
                [
                    str(CALLYARD_BIN),
                    "companion",
                    "trust",
                    "--confirm-phrase",
                    "TRUST CALLYARD COMPANION",
                    "--json",
                ]
            )
            time.sleep(5.5)
            rc_rev, out_rev, err_rev = op_term.run(
                [str(CALLYARD_BIN), "companion", "trust", "--revoke", "--json"]
            )
            rev_doc = extract_json(out_rev).get("data", {})
            disconnected_streams = int(rev_doc.get("disconnected_streams", 0))

        live_stream_revoked_immediately = (
            rev_doc.get("enrolled") is False and disconnected_streams >= 1
        )

        # Post-revoke denial (`M12`, `R2-Medium4`): record reject baseline right after `--revoke`,
        # wait for the revoked LaunchServices Companion (`comp_pid`) to reconnect and trigger a
        # real daemon `companion_auth_rejected` log entry while holding ZERO active streams!
        rejects_at_revoke = count_companion_rejects(comp_pid)
        post_revoke_rejects = 0
        dl_pr = time.time() + 4.5
        while time.time() < dl_pr:
            post_revoke_rejects = count_companion_rejects(comp_pid) - rejects_at_revoke
            if post_revoke_rejects >= 1:
                break
            time.sleep(0.1)
        rc_pr, out_pr, err_pr = op_term.run(
            [str(CALLYARD_BIN), "companion", "trust", "--revoke", "--json"]
        )
        if rc_pr != 0:
            raise RuntimeError(f"post-revoke denial probe failed: rc={rc_pr} err={err_pr}")
        pr_doc = extract_json(out_pr).get("data", {})
        post_revoke_denial_verified = (
            post_revoke_rejects >= 1
            and pr_doc.get("enrolled") is False
            and int(pr_doc.get("disconnected_streams", -1)) == 0
        )

        # Negative #2: Refuse copied bundle located under `/tmp`!
        copied_tmp_app = tmp_root / "CallyardCompanion.app"
        shutil.copytree(COMPANION_APP, copied_tmp_app, symlinks=True)
        rc_tmp, out_tmp, err_tmp = op_term.run(
            [str(CALLYARD_BIN), "companion", "trust", "--bundle", str(copied_tmp_app)]
        )
        copied_tmp_bundle_refused = rc_tmp != 0 and "temporary" in (out_tmp + "\n" + err_tmp).lower()

        # Daemon Restart Persistence: Re-enroll via explicit `--confirm-phrase` ceremony (`H6`),
        # restart daemon, and confirm `companion status` stays enrolled!
        rc_p2, _, err_p2 = op_term.run(
            [
                str(CALLYARD_BIN),
                "companion",
                "trust",
                "--confirm-phrase",
                "TRUST CALLYARD COMPANION",
                "--json",
            ]
        )
        if rc_p2 != 0:
            raise RuntimeError(f"re-enroll with confirm-phrase failed: {err_p2}")

        daemon_proc.terminate()
        daemon_proc.wait(timeout=5.0)
        daemon_proc = subprocess.Popen(
            [str(CALLYARD_BIN), "daemon"],
            env=daemon_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        wait_for_socket(rt_dir / "broker.sock", proc=daemon_proc, timeout=8.0)
        rc_post, out_post, err_post = op_term.run(
            [str(CALLYARD_BIN), "companion", "status", "--json"]
        )
        if rc_post != 0:
            raise RuntimeError(f"post-restart companion status failed: {err_post}")
        post_doc = extract_json(out_post).get("data", {})
        daemon_restart_trust_persisted = (
            post_doc.get("enrolled") is True
            and post_doc.get("cdhash") == manifest.get("cdhash")
        )

        obs = {
            "initial_unenrolled_verified": initial_unenrolled,
            "initial_unenrolled_rejected_by_daemon": initial_unenrolled_rejected_by_daemon,
            "launchservices_ppid1_notty_clean_env": launchservices_provenance_ok,
            "enrollment_oob_required_in_standard": enrollment_oob_required,
            "enrollment_binding_ceremony_verified": enrollment_binding_ceremony_verified,
            "enrollment_committed_matching_cdhash": enrollment_committed_ok,
            "group_cli_create_and_list_verified": group_cli_ok and group_list_ok,
            "group_move_root_and_delete_verified": group_move_root_and_delete_verified,
            "send_preview_verified": send_preview_verified,
            "live_release_companion_stream_revoked_immediately": live_stream_revoked_immediately,
            "post_revoke_denial_verified": post_revoke_denial_verified,
            "disconnected_streams_on_revoke": disconnected_streams,
            "copied_tmp_bundle_refused": copied_tmp_bundle_refused,
            "daemon_restart_trust_persisted": daemon_restart_trust_persisted,
            "release_live_accessory_policy_verified": release_live_accessory_policy_verified,
            "release_sliver_panel_configured_verified": release_sliver_panel_configured_verified,
            "release_native_should_close_verified": release_native_should_close_verified,
            "release_close_reopen_tray_preserved_verified": release_close_reopen_tray_preserved_verified,
            **prov,
        }
        trace = {
            "launchservices_ppid": ppid,
            "launchservices_tty": tty,
            "leaked_agent_vars": leaked_agent_vars,
            "enrolled_cdhash": trust_doc.get("cdhash"),
            "disconnected_streams_on_revoke": disconnected_streams,
            "unenrolled_reject_count": unenrolled_rejects,
            "post_revoke_reject_count": post_revoke_rejects,
            "sidebar_open_count": len(sidebar_open_lines),
            "sidebar_close_count": len(sidebar_close_lines),
            "app_reopen_count": len(app_reopen_lines),
            "sliver_panel_configured": sliver_panel_configured,
            "accessory_policy_observed": "accessory" if release_live_accessory_policy_verified else "mismatch",
            "tray_alive_after_close_and_reopen": release_close_reopen_tray_preserved_verified,
            "gpui_input_focus_attached_observed": gpui_input_focus_attached_observed,
            "os_window_active_observed_under_open_g": os_window_active_observed,
            "os_key_focus_and_ime_proven_by_background_probe": False,
            "lifecycle_sequence": lifecycle_sequence,
            "lifecycle_events": lc_lines[:16],
        }
        for k, v in obs.items():
            if isinstance(v, bool) and not v:
                raise RuntimeError(f"Case 2 failed invariant {k}: {obs}")
        return obs, trace
    finally:
        for pid in launched_pids:
            kill_pid(pid)
        for pid in find_companion_pids(rt_dir):
            kill_pid(pid)
        if op_term is not None:
            op_term.close()
        if daemon_proc is not None:
            try:
                daemon_proc.terminate()
                daemon_proc.wait(timeout=4.0)
            except Exception:
                try:
                    daemon_proc.kill()
                except Exception:
                    pass
        try:
            daemon_stderr_fh.close()
        except Exception:
            pass
        shutil.rmtree(tmp_root, ignore_errors=True)


def sample_populated_snapshot() -> dict[str, Any]:
    return {
        "machine_id": "tardis-demo",
        "daemon_gen": 4,
        "guardrails_mode": "standard",
        "persisted_guardrails_mode": "standard",
        "process_yolo_override": False,
        "paused": False,
        "alerts_muted": False,
        "quiet_hours_active": False,
        "urgent_sound": "default",
        "members": [
            {
                "name": "alpha",
                "description": "API migration & SQLite V5",
                "status": "active",
                "harness": "claude",
                "harness_version": "2.1.352",
                "sandbox_mode": "sandboxed",
                "permission_mode": "default",
                "isolation": "os_isolated_write_confined",
                "conversation_id": "conv-alpha",
                "native_session_id": "sid-alpha",
                "membership_epoch": 1,
                "attachment_gen": 2,
                "cwd": "/workspace/callyard",
                "machine_id": "tardis-demo",
                "git_branch": "main",
                "attachment_state": "working",
                "joined_at": 1700000000,
                "last_seen_at": 1700000120,
                "urgent_allowed": True,
                "display_order": 0,
                "group_id": "grp-backend",
            },
            {
                "name": "beta",
                "description": "Codex test runner",
                "status": "active",
                "harness": "codex",
                "harness_version": "0.179.0",
                "sandbox_mode": "sandboxed",
                "permission_mode": "default",
                "isolation": "os_isolated_write_confined",
                "conversation_id": "conv-beta",
                "native_session_id": "sid-beta",
                "membership_epoch": 1,
                "attachment_gen": 1,
                "cwd": "/workspace/callyard",
                "machine_id": "tardis-demo",
                "attachment_state": "idle",
                "joined_at": 1700000000,
                "last_seen_at": 1700000110,
                "dnd_until": 1700003600,
                "urgent_allowed": False,
                "display_order": 1,
                "group_id": "grp-backend",
            },
            {
                "name": "gamma",
                "description": "UI design polish",
                "status": "offline",
                "harness": "claude",
                "harness_version": "2.1.352",
                "sandbox_mode": "sandboxed",
                "permission_mode": "default",
                "isolation": "os_isolated_write_confined",
                "conversation_id": "conv-gamma",
                "native_session_id": "sid-gamma",
                "membership_epoch": 1,
                "attachment_gen": 1,
                "cwd": "/workspace/callyard",
                "machine_id": "tardis-demo",
                "attachment_state": "detached",
                "joined_at": 1700000000,
                "last_seen_at": 1700000050,
                "urgent_allowed": False,
                "display_order": 0,
                "group_id": "grp-frontend",
            },
        ],
        "total_members": 3,
        "members_truncated": False,
        "open_owed": [
            {
                "msg_id": "msg-owed-1",
                "short_id": "k7q",
                "sender_name": "callyard operator",
                "recipient_name": "beta",
                "recipient_conv_id": "conv-beta",
                "recipient_epoch": 1,
                "state": "open",
                "body_preview": "Confirm V5 migration tests pass before release.",
                "delivery_status": "accepted",
                "holds": {"paused": False, "dnd": False},
                "created_at": 1700000090,
            }
        ],
        "total_open_owed": 1,
        "open_owed_truncated": False,
        "recent_alerts": [
            {
                "alert_id": "alrt-1",
                "sender_name": "alpha",
                "urgency": "urgent",
                "message": "Schema check requires approval before rebase",
                "route_taken": "swift_notifier:urgent",
                "coalesced_count": 1,
                "target_host_kind": "cmux2",
                "target_resume_cmd": "claude --resume sid-alpha",
                "created_at": 1700000105,
            }
        ],
        "recent_events": [
            {
                "seq": 40,
                "event_kind": "message_sent",
                "payload": {
                    "short_id": "k7q",
                    "sender": "callyard operator",
                    "recipient_conv_ids": ["conv-alpha", "conv-beta"],
                    "group_names": ["backend"],
                    "msg_type": 2,
                    "body_preview": "Confirm V5 migration tests pass before release.",
                },
                "created_at": 1700000090,
            },
            {
                "seq": 41,
                "event_kind": "delivery_accepted",
                "payload": {
                    "short_id": "k7q",
                    "recipient_conv_id": "conv-alpha",
                    "sender": "alpha",
                },
                "created_at": 1700000092,
            },
            {
                "seq": 42,
                "event_kind": "operator_reply_received",
                "payload": {
                    "short_id": "r4m",
                    "parent_short_id": "k7q",
                    "sender": "alpha",
                    "sender_conv_id": "conv-alpha",
                    "body_preview": "All 7 callyard-store V5 tests are green!",
                },
                "created_at": 1700000100,
            },
        ],
        "latest_seq": 42,
        "groups": [
            {
                "group_id": "grp-eng",
                "name": "eng",
                "display_order": 0,
                "revision": 1,
                "description": "Engineering root group",
                "member_conv_ids": [],
            },
            {
                "group_id": "grp-backend",
                "name": "backend",
                "parent_group_id": "grp-eng",
                "display_order": 0,
                "revision": 2,
                "description": "Backend workers",
                "member_conv_ids": ["conv-alpha", "conv-beta"],
            },
            {
                "group_id": "grp-frontend",
                "name": "frontend",
                "parent_group_id": "grp-eng",
                "display_order": 1,
                "revision": 1,
                "description": "Frontend workers",
                "member_conv_ids": ["conv-gamma"],
            },
        ],
        "total_groups": 3,
        "groups_truncated": False,
        "pending_confirmations": [
            {
                "confirmation_id": "cfm-demo1",
                "action_kind": "event_cmd_add",
                "binding_sha256": "aabbccddeeff00112233445566778899",
                "status": "pending",
                "initiator_surface": "outside_terminal",
                "summary_preview": "Register /usr/local/bin/notify-hook on member_joined",
                "has_full_detail": True,
                "created_at": 1700000115,
                "expires_at": 1700000415,
            }
        ],
        "total_pending_confirmations": 1,
        "pending_confirmations_truncated": False,
        "operator_mailbox": [
            {
                "msg_id": "msg-rep-1",
                "short_id": "r4m",
                "parent_short_id": "k7q",
                "sender_name": "alpha",
                "sender_conv_id": "conv-alpha",
                "sender_epoch": 1,
                "body_preview": "All 7 callyard-store V5 tests are green!",
                "received_at": 1700000100,
            }
        ],
        "unread_operator_replies": 1,
        "operator_mailbox_truncated": False,
        "attention_total_count": 4,
        "companion_trusted": True,
    }


def run_driver_session(
    env: dict[str, str],
    commands: list[str],
    size: str,
) -> list[dict[str, Any]]:
    run_env = dict(env)
    run_env["GPUI_KIT_DRIVER"] = "stdin"
    run_env["GPUI_KIT_DRIVER_SIZE"] = size
    script = "\n".join(commands) + "\nquit\n"
    res = run_cmd([str(COMPANION_DRIVER_BIN)], env=run_env, input_text=script, timeout=25.0)
    replies: list[dict[str, Any]] = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                replies.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    if res.returncode != 0:
        raise RuntimeError(
            f"GPUI_KIT_DRIVER exited non-zero (rc={res.returncode}): stdout={res.stdout} stderr={res.stderr}"
        )
    expected_replies = len(commands) + 1  # Every command PLUS the trailing `quit` ack (`Astra R6 M3`).
    if len(replies) != expected_replies:
        raise RuntimeError(
            f"GPUI_KIT_DRIVER returned unexpected reply count ({len(replies)} != {expected_replies}): stdout={res.stdout} stderr={res.stderr}"
        )
    for idx, rep in enumerate(replies):
        if rep.get("ok") is False:
            cmd_label = commands[idx] if idx < len(commands) else "quit"
            raise RuntimeError(
                f"GPUI_KIT_DRIVER command #{idx} ({cmd_label!r}) failed: {rep!r}"
            )
    return replies[: len(commands)]


def run_case_3(prov: dict[str, str]) -> tuple[dict[str, Any], dict[str, Any]]:
    print("==> Case 3: Debug GPUI_KIT_DRIVER AccessKit queries & GPU Metal screenshots")
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    tmp_root = Path(tempfile.mkdtemp(prefix="cy45d-", dir="/tmp"))
    rt_dir = tmp_root / "rt"
    st_dir = tmp_root / "state"
    rt_dir.mkdir(mode=0o700)
    st_dir.mkdir(mode=0o700)

    mock_snap_path = tmp_root / "snapshot.json"
    mock_snap_path.write_text(json.dumps(sample_populated_snapshot()), encoding="utf-8")

    shot_narrow = EVIDENCE_DIR / "shot-narrow-obsidian.png"
    shot_wide = EVIDENCE_DIR / "shot-wide-vellum.png"
    shot_compact = EVIDENCE_DIR / "shot-compact-amber.png"
    shot_untrusted = EVIDENCE_DIR / "shot-untrusted-live.png"

    # Delete any stale screenshots BEFORE capturing so old PNGs can never masquerade as fresh (`M12`)!
    for stale_shot in (shot_narrow, shot_wide, shot_compact, shot_untrusted):
        stale_shot.unlink(missing_ok=True)

    def button_in_viewport(
        buttons: list[dict[str, Any]],
        label_sub: str,
        vw: float,
        vh: float,
    ) -> tuple[bool, dict[str, Any] | None]:
        for b in buttons:
            lbl = str(b.get("label") or "")
            if label_sub in lbl:
                bnd = b.get("bounds") or {}
                x = float(bnd.get("x", -1.0))
                y = float(bnd.get("y", -1.0))
                w = float(bnd.get("width", 0.0))
                h = float(bnd.get("height", 0.0))
                in_vp = (
                    b.get("visible") is True
                    and w > 4.0
                    and h > 4.0
                    and x >= 0.0
                    and y >= 0.0
                    and (x + w) <= vw + 1.0
                    and (y + h) <= vh + 1.0
                )
                return in_vp, bnd
        return False, None

    daemon_proc: subprocess.Popen[str] | None = None
    try:
        # 1. Narrow Docked Rail (360x680) — Switchboard Obsidian (Dark)
        cfg_dark = tmp_root / "cfg-obsidian.json"
        cfg_dark.write_text(json.dumps({"theme": "switchboard_obsidian", "window_width": 360.0, "window_height": 680.0}), encoding="utf-8")
        env_dark = strip_agent_env()
        env_dark["CALLYARD_COMPANION_CONFIG"] = str(cfg_dark)
        env_dark["CALLYARD_DRIVER_MOCK_SNAPSHOT"] = str(mock_snap_path)
        replies_narrow = run_driver_session(
            env_dark,
            [
                "wait 140",
                "frame 4",
                "find role:button",
                f"screenshot {shot_narrow}",
            ],
            "360x680",
        )
        narrow_buttons = replies_narrow[2].get("elements", []) if len(replies_narrow) > 2 else []
        narrow_shot_ok = shot_narrow.is_file() and shot_narrow.stat().st_size > 10_000

        # 2. Wide Two-Column Split (780x680) — Drafting Vellum (Light)
        cfg_light = tmp_root / "cfg-vellum.json"
        cfg_light.write_text(json.dumps({"theme": "drafting_vellum", "window_width": 780.0, "window_height": 680.0}), encoding="utf-8")
        env_light = strip_agent_env()
        env_light["CALLYARD_COMPANION_CONFIG"] = str(cfg_light)
        env_light["CALLYARD_DRIVER_MOCK_SNAPSHOT"] = str(mock_snap_path)
        replies_wide = run_driver_session(
            env_light,
            [
                "wait 140",
                "frame 4",
                "find role:button",
                f"screenshot {shot_wide}",
            ],
            "780x680",
        )
        wide_buttons = replies_wide[2].get("elements", []) if len(replies_wide) > 2 else []
        wide_shot_ok = shot_wide.is_file() and shot_wide.stat().st_size > 10_000

        # 3. Compact Narrow (310x640) — Amber Constellation with Graph tab + overflow pill
        snap_compact = sample_populated_snapshot()
        snap_compact["paused"] = True
        snap_compact["alerts_muted"] = True
        snap_compact["guardrails_mode"] = "yolo"
        mock_compact_path = tmp_root / "snapshot-compact.json"
        mock_compact_path.write_text(json.dumps(snap_compact), encoding="utf-8")
        cfg_amber = tmp_root / "cfg-amber.json"
        cfg_amber.write_text(json.dumps({"theme": "amber_constellation", "window_width": 310.0, "window_height": 640.0}), encoding="utf-8")
        env_amber = strip_agent_env()
        env_amber["CALLYARD_COMPANION_CONFIG"] = str(cfg_amber)
        env_amber["CALLYARD_DRIVER_MOCK_SNAPSHOT"] = str(mock_compact_path)
        replies_compact = run_driver_session(
            env_amber,
            [
                "wait 140",
                "frame 4",
                "find role:button",
                f"screenshot {shot_compact}",
            ],
            "310x640",
        )
        compact_buttons = replies_compact[2].get("elements", []) if len(replies_compact) > 2 else []
        compact_shot_ok = shot_compact.is_file() and shot_compact.stat().st_size > 10_000

        # 4. Live Unenrolled Debug Binary against a REAL disposable `callyard daemon`!
        daemon_env = strip_agent_env()
        daemon_env["CALLYARD_RUNTIME_DIR"] = str(rt_dir)
        daemon_env["CALLYARD_STATE_DIR"] = str(st_dir)
        daemon_proc = subprocess.Popen(
            [str(CALLYARD_BIN), "daemon"],
            env=daemon_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        wait_for_socket(rt_dir / "broker.sock", proc=daemon_proc, timeout=8.0)

        env_untrusted = strip_agent_env()
        env_untrusted["CALLYARD_RUNTIME_DIR"] = str(rt_dir)
        env_untrusted["CALLYARD_COMPANION_CONFIG"] = str(cfg_dark)
        replies_untrusted = run_driver_session(
            env_untrusted,
            [
                "wait 1400",
                "frame 4",
                "find role:button",
                "find role:label",
                f"screenshot {shot_untrusted}",
            ],
            "380x640",
        )
        untrusted_buttons = replies_untrusted[2].get("elements", []) if len(replies_untrusted) > 2 else []
        untrusted_label_els = replies_untrusted[3].get("elements", []) if len(replies_untrusted) > 3 else []
        untrusted_label_values = [str(el.get("value") or el.get("label") or "") for el in untrusted_label_els if el.get("visible") is True]
        untrusted_labels = [str(b.get("label") or "") for b in untrusted_buttons]
        untrusted_recovery_rendered = any("Copy trust command" in lbl for lbl in untrusted_labels)
        untrusted_no_false_all_clear_verified = (
            any("Attention unavailable" in v for v in untrusted_label_values)
            and any("Roster unavailable" in v for v in untrusted_label_values)
            and not any("All clear" in v for v in untrusted_label_values)
            and not any("No sessions in the yard yet" in v for v in untrusted_label_values)
        )
        untrusted_shot_ok = shot_untrusted.is_file() and shot_untrusted.stat().st_size > 10_000

        # 5. M12 + M10 Interactive 400ms Disarm Boundary Check (t0 disabled -> ~200ms STILL disabled -> ~460ms enabled!)
        env_disarm = strip_agent_env()
        env_disarm["CALLYARD_COMPANION_CONFIG"] = str(cfg_dark)
        env_disarm["CALLYARD_DRIVER_MOCK_SNAPSHOT"] = str(mock_snap_path)
        env_disarm["CALLYARD_DRIVER_KEEP_DISARM"] = "1"
        replies_disarm = run_driver_session(
            env_disarm,
            [
                "frame 2",
                "find role:button",
                "wait 200",
                "frame 2",
                "find role:button",
                "wait 260",
                "frame 4",
                "find role:button",
            ],
            "360x680",
        )
        disarm_before_btns = replies_disarm[1].get("elements", []) if len(replies_disarm) > 1 else []
        disarm_mid_btns = replies_disarm[4].get("elements", []) if len(replies_disarm) > 4 else []
        disarm_after_btns = replies_disarm[7].get("elements", []) if len(replies_disarm) > 7 else []
        disarm_before_disabled = any(
            str(b.get("label") or "") == "Review" and b.get("disabled") is True
            for b in disarm_before_btns
        )
        disarm_mid_still_disabled = any(
            str(b.get("label") or "") == "Review" and b.get("disabled") is True
            for b in disarm_mid_btns
        )
        disarm_after_enabled = any(
            str(b.get("label") or "") == "Review"
            and b.get("visible") is True
            and b.get("disabled") is not True
            for b in disarm_after_btns
        )
        disarm_transition_before_and_after_verified = (
            disarm_before_disabled and disarm_mid_still_disabled and disarm_after_enabled
        )

        # 6. M10 Confirmation Modal `Approve` & `Deny` 400ms Disarm Boundary Check
        env_modal = strip_agent_env()
        env_modal["CALLYARD_COMPANION_CONFIG"] = str(cfg_dark)
        env_modal["CALLYARD_DRIVER_MOCK_SNAPSHOT"] = str(mock_snap_path)
        env_modal["CALLYARD_DRIVER_KEEP_DISARM"] = "1"
        env_modal["CALLYARD_DRIVER_MOCK_MODAL"] = "1"
        replies_modal = run_driver_session(
            env_modal,
            [
                "frame 2",
                "find role:button",
                "wait 200",
                "frame 2",
                "find role:button",
                "wait 260",
                "frame 4",
                "find role:button",
            ],
            "380x680",
        )
        modal_before_btns = replies_modal[1].get("elements", []) if len(replies_modal) > 1 else []
        modal_mid_btns = replies_modal[4].get("elements", []) if len(replies_modal) > 4 else []
        modal_after_btns = replies_modal[7].get("elements", []) if len(replies_modal) > 7 else []
        modal_approve_before_disabled = any(
            str(b.get("label") or "") == "Approve" and b.get("disabled") is True
            for b in modal_before_btns
        )
        modal_deny_before_disabled = any(
            str(b.get("label") or "") == "Deny" and b.get("disabled") is True
            for b in modal_before_btns
        )
        modal_approve_mid_still_disabled = any(
            str(b.get("label") or "") == "Approve" and b.get("disabled") is True
            for b in modal_mid_btns
        )
        modal_deny_mid_still_disabled = any(
            str(b.get("label") or "") == "Deny" and b.get("disabled") is True
            for b in modal_mid_btns
        )
        modal_approve_after_enabled = any(
            str(b.get("label") or "") == "Approve"
            and b.get("visible") is True
            and b.get("disabled") is not True
            for b in modal_after_btns
        )
        modal_deny_after_enabled = any(
            str(b.get("label") or "") == "Deny"
            and b.get("visible") is True
            and b.get("disabled") is not True
            for b in modal_after_btns
        )
        modal_approve_deny_disarm_verified = (
            modal_approve_before_disabled
            and modal_deny_before_disabled
            and modal_approve_mid_still_disabled
            and modal_deny_mid_still_disabled
            and modal_approve_after_enabled
            and modal_deny_after_enabled
        )

        # 7. Interactive UI Font Picker verification in Preferences (isolated temp config, zero HOME writes!
        #    Astra M3: exercises real font enumeration, browser scroll, auto-focused filter typing,
        #    font selection, fresh-process label restoration, horizontal+vertical 130%/310x640 bounds,
        #    and Reset Defaults label + config cleanup!)
        cfg_font = tmp_root / "cfg-font.json"
        cfg_font.write_text(
            json.dumps(
                {
                    "theme": "switchboard_obsidian",
                    "ui_scale": 1.30,
                    "window_width": 310.0,
                    "window_height": 640.0,
                }
            ),
            encoding="utf-8",
        )
        env_font = strip_agent_env()
        env_font["CALLYARD_COMPANION_CONFIG"] = str(cfg_font)
        env_font["CALLYARD_DRIVER_MOCK_SNAPSHOT"] = str(mock_snap_path)
        replies_font = run_driver_session(
            env_font,
            [
                "wait 140",
                "frame 4",
                "click id:btn-open-settings",
                "wait 120",
                "frame 4",
                "find role:button",
                "click id:btn-toggle-font-browser",
                "wait 120",
                "frame 4",
                "find id:btn-font-item-0",
                "scroll id:btn-font-item-0 0 -160",
                "wait 80",
                "frame 4",
                "find id:btn-font-item-0",
                "type menlo",
                "wait 80",
                "frame 4",
                "find id:btn-font-item-0",
                "click id:btn-font-item-0",
                "wait 80",
                "frame 4",
            ],
            "310x640",
        )
        font_prefs_btns = replies_font[5].get("elements", [])
        all_fonts_label = next(
            (str(b.get("label") or "") for b in font_prefs_btns if str(b.get("label") or "").startswith("All Fonts (")),
            "",
        )
        m_fcount = re.search(r"All Fonts \((\d+)\)", all_fonts_label)
        discovered_font_count = int(m_fcount.group(1)) if m_fcount else 0

        # Confirm 130% scale at 310x640 keeps Done and Reset Defaults strictly inside horizontal & vertical bounds!
        done_in_vp, _ = button_in_viewport(font_prefs_btns, "Done", 310.0, 640.0)
        reset_in_vp, _ = button_in_viewport(font_prefs_btns, "Reset Defaults", 310.0, 640.0)
        prefs_130_bounds_verified = done_in_vp and reset_in_vp

        # Confirm real scrolling moved `btn-font-item-0` vertically inside the scrollable font list!
        before_el = (replies_font[9].get("elements") or [None])[0]
        after_el = (replies_font[13].get("elements") or [None])[0]
        scroll_before_y = float((before_el.get("bounds") or {}).get("y", 0.0)) if isinstance(before_el, dict) else None
        scroll_after_y = float((after_el.get("bounds") or {}).get("y", 0.0)) if isinstance(after_el, dict) else None
        browser_scrolled = (
            scroll_before_y is not None
            and scroll_after_y is not None
            and scroll_after_y < scroll_before_y - 20.0
        )

        # Confirm typing "menlo" into the auto-focused filter narrowed `btn-font-item-0` to Menlo and clicking persisted it!
        filtered_el = (replies_font[17].get("elements") or [None])[0]
        filtered_has_menlo = isinstance(filtered_el, dict) and str(filtered_el.get("label") or "") == "Menlo"
        saved_after_pick = json.loads(cfg_font.read_text(encoding="utf-8"))
        picked_font_family = saved_after_pick.get("ui_font_family")
        browser_filtered_and_picked = filtered_has_menlo and picked_font_family == "Menlo"

        # Now launch a FRESH driver process with the persisted config and verify BOTH:
        # (a) live UI restores and renders `UI FONT · Menlo` label, and
        # (b) clicking Reset Defaults clears config AND live UI renders `UI FONT · System UI`!
        replies_restore = run_driver_session(
            env_font,
            [
                "wait 140",
                "frame 4",
                "click id:btn-open-settings",
                "wait 120",
                "frame 4",
                "find role:label",
                "click id:btn-settings-reset",
                "wait 80",
                "frame 4",
                "find role:label",
            ],
            "360x680",
        )
        restored_labels = [
            str(el.get("value") or el.get("label") or "")
            for el in replies_restore[5].get("elements", [])
            if el.get("visible") is True
        ]
        reset_labels = [
            str(el.get("value") or el.get("label") or "")
            for el in replies_restore[9].get("elements", [])
            if el.get("visible") is True
        ]
        restored_label_observed = any("UI FONT · Menlo" in v for v in restored_labels)
        reset_label_observed = any("UI FONT · System UI" in v for v in reset_labels)
        saved_after_reset = json.loads(cfg_font.read_text(encoding="utf-8"))
        reset_cleared = "ui_font_family" not in saved_after_reset
        ui_font_picker_verified = (
            discovered_font_count >= 10
            and prefs_130_bounds_verified
            and browser_scrolled
            and browser_filtered_and_picked
            and restored_label_observed
            and reset_cleared
            and reset_label_observed
        )

        # M5 + M12: Verify key Composer `Send Operator Mail` button is strictly inside EVERY viewport!
        narrow_send_ok, narrow_send_bounds = button_in_viewport(narrow_buttons, "Send Operator Mail", 360.0, 680.0)
        wide_send_ok, wide_send_bounds = button_in_viewport(wide_buttons, "Send Operator Mail", 780.0, 680.0)
        compact_send_ok, compact_send_bounds = button_in_viewport(compact_buttons, "Send Operator Mail", 310.0, 640.0)
        untrusted_send_ok, untrusted_send_bounds = button_in_viewport(untrusted_buttons, "Send Operator Mail", 380.0, 640.0)
        composer_in_viewport_verified = (
            narrow_send_ok and wide_send_ok and compact_send_ok and untrusted_send_ok
        )
        # R2-Low14: Confirm `Review` button is armed (not disabled; AccessKit reports `None` or `False` when enabled)!
        review_armed_verified = any(
            str(b.get("label") or "") == "Review"
            and b.get("visible") is True
            and b.get("disabled") is not True
            for b in narrow_buttons
        )
        screenshot_sha256 = {
            "shot-narrow-obsidian.png": sha256_file(shot_narrow) if narrow_shot_ok else "",
            "shot-wide-vellum.png": sha256_file(shot_wide) if wide_shot_ok else "",
            "shot-compact-amber.png": sha256_file(shot_compact) if compact_shot_ok else "",
            "shot-untrusted-live.png": sha256_file(shot_untrusted) if untrusted_shot_ok else "",
        }

        obs = {
            "driver_narrow_obsidian_screenshot_verified": narrow_shot_ok,
            "driver_wide_vellum_screenshot_verified": wide_shot_ok,
            "driver_compact_amber_screenshot_verified": compact_shot_ok,
            "driver_live_untrusted_recovery_verified": untrusted_recovery_rendered and untrusted_shot_ok,
            "untrusted_no_false_all_clear_verified": untrusted_no_false_all_clear_verified,
            "composer_in_viewport_verified": composer_in_viewport_verified,
            "review_armed_in_screenshot_verified": review_armed_verified,
            "disarm_transition_before_and_after_verified": disarm_transition_before_and_after_verified,
            "modal_approve_deny_disarm_verified": modal_approve_deny_disarm_verified,
            "ui_font_picker_verified": ui_font_picker_verified,
            "accesskit_narrow_button_count": len(narrow_buttons),
            "accesskit_wide_button_count": len(wide_buttons),
            "accesskit_compact_button_count": len(compact_buttons),
            **prov,
        }
        trace = {
            "narrow_button_count": len(narrow_buttons),
            "wide_button_count": len(wide_buttons),
            "compact_button_count": len(compact_buttons),
            "disarm_transition": {
                "before_disabled": disarm_before_disabled,
                "mid_200ms_still_disabled": disarm_mid_still_disabled,
                "after_enabled": disarm_after_enabled,
            },
            "modal_disarm_transition": {
                "approve_before_disabled": modal_approve_before_disabled,
                "deny_before_disabled": modal_deny_before_disabled,
                "approve_mid_200ms_still_disabled": modal_approve_mid_still_disabled,
                "deny_mid_200ms_still_disabled": modal_deny_mid_still_disabled,
                "approve_after_enabled": modal_approve_after_enabled,
                "deny_after_enabled": modal_deny_after_enabled,
            },
            "composer_send_bounds": {
                "narrow_360x680": narrow_send_bounds,
                "wide_780x680": wide_send_bounds,
                "compact_310x640": compact_send_bounds,
                "untrusted_380x640": untrusted_send_bounds,
            },
            "ui_font_picker": {
                "discovered_font_count": discovered_font_count,
                "prefs_130_bounds_verified": prefs_130_bounds_verified,
                "browser_scrolled": browser_scrolled,
                "browser_filtered_and_picked": browser_filtered_and_picked,
                "picked_font_family": picked_font_family,
                "restored_label_observed": restored_label_observed,
                "reset_cleared": reset_cleared,
                "reset_label_observed": reset_label_observed,
            },
            "screenshot_sha256": screenshot_sha256,
            "untrusted_labels": untrusted_labels[:15],
            "screenshots": [
                "docs/evidence/M4.5a/shot-narrow-obsidian.png",
                "docs/evidence/M4.5a/shot-wide-vellum.png",
                "docs/evidence/M4.5a/shot-compact-amber.png",
                "docs/evidence/M4.5a/shot-untrusted-live.png",
            ],
        }
        if not (
            narrow_shot_ok
            and wide_shot_ok
            and compact_shot_ok
            and untrusted_recovery_rendered
            and untrusted_no_false_all_clear_verified
            and untrusted_shot_ok
            and composer_in_viewport_verified
            and review_armed_verified
            and disarm_transition_before_and_after_verified
            and modal_approve_deny_disarm_verified
            and ui_font_picker_verified
        ):
            raise RuntimeError(f"Case 3 failed: obs={obs} trace={trace}")
        if len(narrow_buttons) < 8 or len(wide_buttons) < 10:
            raise RuntimeError(f"Case 3 AccessKit button counts too low: narrow={len(narrow_buttons)} wide={len(wide_buttons)}")
        return obs, trace
    finally:
        if daemon_proc is not None:
            try:
                daemon_proc.terminate()
                daemon_proc.wait(timeout=4.0)
            except Exception:
                try:
                    daemon_proc.kill()
                except Exception:
                    pass
        shutil.rmtree(tmp_root, ignore_errors=True)


def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    for req_path in (CALLYARD_BIN, COMPANION_APP, COMPANION_BIN, COMPANION_RAW_REL, COMPANION_MANIFEST, COMPANION_DRIVER_BIN):
        if not req_path.exists():
            print(f"FAIL: missing required build artifact: {req_path}", file=sys.stderr)
            return 1

    prov = {
        "callyard_bin_sha256": sha256_file(CALLYARD_BIN),
        "companion_raw_release_sha256": sha256_file(COMPANION_RAW_REL),
        "companion_signed_installed_sha256": sha256_file(COMPANION_BIN),
        "companion_driver_bin_sha256": sha256_file(COMPANION_DRIVER_BIN),
        "companion_sources_sha256": compute_companion_sources_sha256(COMPANION_DIR),
        "probe_script_sha256": sha256_file(PROBE_SCRIPT),
    }
    # Strictly consume the build-time manifest generated by `scripts/build-driver.sh` read-only
    # (NEVER overwrite or synthesize it at probe time, `M9` / `M-5`)!
    driver_manifest_path = COMPANION_DRIVER_BIN.with_suffix(".driver-manifest.json")
    if not driver_manifest_path.is_file() or driver_manifest_path.is_symlink():
        print(
            f"FAIL: missing build-time driver manifest {driver_manifest_path}; run apps/callyard-companion/scripts/build-driver.sh first",
            file=sys.stderr,
        )
        return 1
    dm_doc = json.loads(driver_manifest_path.read_text(encoding="utf-8"))
    if (
        dm_doc.get("built_by") != "build-driver.sh"
        or dm_doc.get("driver_bin_sha256") != prov["companion_driver_bin_sha256"]
        or dm_doc.get("companion_sources_sha256") != prov["companion_sources_sha256"]
    ):
        print(
            f"FAIL: stale or unverified driver manifest {driver_manifest_path}: {dm_doc!r}; re-run apps/callyard-companion/scripts/build-driver.sh",
            file=sys.stderr,
        )
        return 1
    versions_str = collect_versions()

    obs1, trace1 = run_case_1(prov)
    obs2, trace2 = run_case_2(prov)
    obs3, trace3 = run_case_3(prov)

    results = [
        {
            "case_id": "m45a-live-release-bundle-isolation-and-signing",
            "version": versions_str,
            "status": "pass",
            "evidence_file": "docs/evidence/M4.5a/live-companion-phase-a.md",
            "observations": obs1,
        },
        {
            "case_id": "m45a-live-finder-launch-enrollment-auth-revocation-and-negatives",
            "version": versions_str,
            "status": "pass",
            "evidence_file": "docs/evidence/M4.5a/live-companion-phase-a.md",
            "observations": obs2,
        },
        {
            "case_id": "m45a-live-driver-accesskit-and-rendered-screenshots",
            "version": versions_str,
            "status": "pass",
            "evidence_file": "docs/evidence/M4.5a/live-companion-phase-a.md",
            "observations": obs3,
        },
    ]

    RESULTS_JSON.write_text(
        M1B_COMMON.redact(json.dumps(results, indent=2, sort_keys=True) + "\n"),
        encoding="utf-8",
    )

    report = {
        "versions": versions_str,
        "provenance": prov,
        "case1_trace": trace1,
        "case2_trace": trace2,
        "case3_trace": trace3,
    }
    md_body = (
        "# Milestone M4.5a Live Split Verification Evidence\n\n"
        f"- **Versions:** `{versions_str}`\n"
        f"- **Provenance:** `callyard={prov['callyard_bin_sha256'][:12]}..`, "
        f"`companion_signed={prov['companion_signed_installed_sha256'][:12]}..`, "
        f"`probe={prov['probe_script_sha256'][:12]}..`\n\n"
        "## Rendered Metal Verification Screenshots (`GPUI_KIT_DRIVER`, Debug Build Only)\n\n"
        "- `docs/evidence/M4.5a/shot-narrow-obsidian.png` (360×680 Switchboard Obsidian Dark)\n"
        "- `docs/evidence/M4.5a/shot-wide-vellum.png` (780×680 Drafting Vellum Light)\n"
        "- `docs/evidence/M4.5a/shot-compact-amber.png` (310×640 Amber Constellation Compact Narrow)\n"
        "- `docs/evidence/M4.5a/shot-untrusted-live.png` (380×640 Live Unenrolled Recovery Banner)\n\n"
        "## Structured Telemetry\n\n"
        "```json\n"
        + M1B_COMMON.redact(json.dumps(report, indent=2, sort_keys=True))
        + "\n```\n"
    )
    REPORT_MD.write_text(md_body, encoding="utf-8")
    print("==> M4.5a split live verification PASSED! Results written to docs/evidence/M4.5a/live-results.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
