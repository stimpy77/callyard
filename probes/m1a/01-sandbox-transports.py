#!/usr/bin/env python3
"""
M1a-01 Empirical Probe: Sandbox-Compatible IPC Transports & Socket Hygiene.

Qualifies IPC transport routes across:
  - Claude Code (`claude`): sandbox raw UDS, sandbox allowUnixSockets + TCP check, default UDS
  - Codex (`codex`): default / workspace-write / danger-full-access, config.toml narrow UDS,
    outside-sandbox PreToolUse updatedInput UDS relay, `codex sandbox --allow-unix-socket`,
    and `/tmp` file-drop comparison
  - Antigravity CLI (`agy`): `--sandbox` raw (/tmp UDS, $HOME UDS, 127.0.0.1 TCP),
    `--sandbox` outside-sandbox PreToolUse overwrite UDS relay, default UDS
  - OS socket dir hygiene (`os`): 0700 + owner UID, O_NOFOLLOW/symlink refusal,
    wrong-mode / non-empty dir refusal, /tmp deletion & rebind recovery,
    macOS 104-byte AF_UNIX sun_path ceiling

Outputs (strictly path-redacted):
  - docs/evidence/M1a/01-sandbox-transports.md
  - docs/evidence/M1a/01-sandbox-transports.result.json
"""

from __future__ import annotations

import argparse
import base64
import datetime
import errno
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT_DIR = REPO_ROOT / "docs" / "evidence" / "M1a"
EVIDENCE_REL_MD = "docs/evidence/M1a/01-sandbox-transports.md"
GROUP_NAME = "01-sandbox-transports"

def resolve_bin(name: str) -> str:
    local_bin = Path.home() / ".local" / "bin" / name
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return str(local_bin)
    return shutil.which(name) or str(local_bin)


CLAUDE_BIN = resolve_bin("claude")
CODEX_BIN = resolve_bin("codex")
AGY_BIN = resolve_bin("agy")

CLAUDE_MODEL = "haiku"
CLAUDE_EFFORT = "low"
CODEX_MODEL = "gpt-6.1-terra"
CODEX_EFFORT = "low"
AGY_MODEL = "gemini-helium-low"

# macOS AF_UNIX peer credential sockopts (sys/un.h / sys/ucred.h)
SOL_LOCAL = 0
LOCAL_PEERCRED = 0x001
LOCAL_PEERPID = 0x002


# ---------------------------------------------------------------------------
# Redaction & Environment Hygiene
# ---------------------------------------------------------------------------

def redact_text(text: str) -> str:
    """Scrub repo root, $HOME, and any /Users/<user>/ or /home/<user>/ paths."""
    if not text:
        return text
    repo_str = str(REPO_ROOT)
    home_str = str(Path.home())
    out = text.replace(repo_str, "<repo>")
    out = out.replace(home_str, "<home>")
    out = re.sub(r"/(Users|home)/[A-Za-z0-9._-]+/", "<home>/", out)
    out = re.sub(r"/(Users|home)/[A-Za-z0-9._-]+(?=$|[^A-Za-z0-9._-])", "<home>", out)
    return out


def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    return obj


def assert_redacted(text: str, label: str) -> None:
    m = re.search(r"/(Users|home)/[A-Za-z0-9._-]+/", text)
    if m:
        raise RuntimeError(f"Redaction check failed for {label}: matched {m.group(0)!r}")


def clean_env(harness: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    """Build subprocess env stripping CMUX_* and ANTIGRAVITY_* (plus harness-specific vars)."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("CMUX_") and not k.startswith("ANTIGRAVITY_")
    }
    if harness == "claude":
        for k in (
            "ANTHROPIC_API_KEY",
            "CLAUDE_CONFIG_DIR",
            "CLAUDECODE",
            "CLAUDE_CODE_ENTRYPOINT",
            "CLAUDE_CODE_SESSION_ID",
        ):
            env.pop(k, None)
    elif harness == "codex":
        for k in ("CODEX_THREAD_ID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED"):
            env.pop(k, None)
    if extra:
        env.update(extra)
    return env


def is_same_dir(a: Path, b: Path) -> bool:
    try:
        if a.exists() and b.exists() and a.samefile(b):
            return True
    except OSError:
        pass
    return os.path.normcase(os.path.realpath(str(a))) == os.path.normcase(os.path.realpath(str(b)))


def atomic_write_text(dest: Path, content: str, *, mode: int = 0o644) -> None:
    """Atomically write UTF-8 text to dest via temp file + fsync + os.replace."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=dest.parent,
            prefix=f".{dest.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dest)
    except BaseException:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def sha256_file(path: Path) -> str:
    if not path.exists():
        return "<absent>"
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def query_version(binary: str) -> str:
    try:
        proc = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            env=clean_env("version"),
        )
        raw = (proc.stdout or proc.stderr or "").strip().splitlines()
        line = raw[0].strip() if raw else "unknown"
        m = re.search(r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?", line)
        return m.group(0) if m else line
    except Exception as exc:
        return f"error:{exc}"


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "timed_out": False,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "returncode": -1,
            "stdout": (exc.stdout or "") if isinstance(exc.stdout, str) else (exc.stdout or b"").decode("utf-8", "replace"),
            "stderr": (exc.stderr or "") if isinstance(exc.stderr, str) else (exc.stderr or b"").decode("utf-8", "replace"),
            "timed_out": True,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }


def snippet(text: str, limit: int = 600) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[:limit] + "...[truncated]"


# ---------------------------------------------------------------------------
# Probe UDS Echo Broker & Local TCP Listener
# ---------------------------------------------------------------------------

def get_peer_creds(conn: socket.socket) -> tuple[int | None, int | None]:
    """Return (peer_uid, peer_pid) via macOS LOCAL_PEERCRED / LOCAL_PEERPID."""
    uid: int | None = None
    pid: int | None = None
    if sys.platform == "darwin":
        try:
            raw_pid = conn.getsockopt(SOL_LOCAL, LOCAL_PEERPID, 4)
            pid = struct.unpack("i", raw_pid)[0]
        except OSError:
            pid = None
        try:
            raw_cred = conn.getsockopt(SOL_LOCAL, LOCAL_PEERCRED, 76)
            _ver, uid = struct.unpack("II", raw_cred[:8])
        except OSError:
            uid = None
    return uid, pid


class ProbeUdsBroker:
    """Minimal AF_UNIX JSON-line echo broker that records verified peer credentials."""

    def __init__(self, sock_path: Path) -> None:
        self.sock_path = sock_path
        self.events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._srv: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self.sock_path.exists():
            self.sock_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.sock_path))
        os.chmod(self.sock_path, 0o600)
        srv.listen(32)
        srv.settimeout(0.2)
        self._srv = srv
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        assert self._srv is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2.0)
                peer_uid, peer_pid = get_peer_creds(conn)
                data = b""
                while b"\n" not in data and len(data) < 8192:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                raw_line = data.decode("utf-8", "replace").strip()
                try:
                    req = json.loads(raw_line) if raw_line else {}
                except json.JSONDecodeError:
                    req = {"raw": raw_line}
                event = {
                    "ts": time.time(),
                    "peer_uid": peer_uid,
                    "peer_pid": peer_pid,
                    "request": req,
                }
                with self._lock:
                    self.events.append(event)
                reply = {
                    "ok": True,
                    "peer_uid": peer_uid,
                    "peer_pid": peer_pid,
                    "token": req.get("token"),
                    "session_id": req.get("session_id"),
                    "via": req.get("via", "direct"),
                }
                conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def events_for_token(self, token: str) -> list[dict[str, Any]]:
        with self._lock:
            return [
                e for e in self.events
                if isinstance(e.get("request"), dict) and e["request"].get("token") == token
            ]

    def stop(self) -> None:
        self._stop.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass


class ProbeTcpListener:
    """Minimal 127.0.0.1 ephemeral TCP listener for sandbox loopback checks."""

    def __init__(self) -> None:
        self.port: int = 0
        self.hits: int = 0
        self._stop = threading.Event()
        self._srv: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        self.port = srv.getsockname()[1]
        srv.listen(16)
        srv.settimeout(0.2)
        self._srv = srv
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.port

    def _serve(self) -> None:
        assert self._srv is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.hits += 1
            try:
                conn.sendall(b"TCP_OK\n")
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def stop(self) -> None:
        self._stop.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Helper Scripts Written Into Disposable Workspaces
# ---------------------------------------------------------------------------

def write_uds_client_script(path: Path) -> None:
    """Write a standalone Python script that probes a UDS socket and optionally TCP 1.1.1.1:80."""
    code = """#!/usr/bin/env python3
import errno, json, socket, sys

mode = sys.argv[1]
sock_path = sys.argv[2]
token = sys.argv[3]

def try_uds(p, tok):
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(3.0)
        s.connect(p)
        s.sendall((json.dumps({"token": tok, "via": "direct"}) + "\\n").encode())
        resp = s.recv(4096).decode("utf-8", "replace").strip()
        s.close()
        return "UDS_OK:" + resp
    except Exception as e:
        return f"UDS_BLOCKED:{type(e).__name__}:{e}"

def try_tcp(host, port):
    try:
        s = socket.create_connection((host, int(port)), timeout=2.5)
        s.close()
        return "TCP_ALLOWED"
    except PermissionError as e:
        if e.errno in (errno.EPERM, errno.EACCES):
            return f"TCP_BLOCKED_EPERM:errno={e.errno}:{e}"
        return f"TCP_BLOCKED_OSERROR:errno={e.errno}:{type(e).__name__}:{e}"
    except OSError as e:
        if e.errno in (errno.EPERM, errno.EACCES):
            return f"TCP_BLOCKED_EPERM:errno={e.errno}:{e}"
        if isinstance(e, (TimeoutError, socket.timeout)):
            return f"TCP_TIMEOUT:{type(e).__name__}:{e}"
        return f"TCP_BLOCKED_OSERROR:errno={e.errno}:{type(e).__name__}:{e}"

print(try_uds(sock_path, token))
if mode == "uds_and_tcp":
    print(try_tcp("1.1.1.1", 80))
elif mode == "agy_raw":
    home_sock = sys.argv[4]
    tcp_port = sys.argv[5]
    print("HOME_" + try_uds(home_sock, token + "-home"))
    print("LOOPBACK_" + try_tcp("127.0.0.1", tcp_port))
"""
    path.write_text(code, encoding="utf-8")
    os.chmod(path, 0o755)


def write_codex_pretool_hook(hook_path: Path, sock_path: Path, verify_script: Path) -> None:
    """Write Codex PreToolUse hook that relays callyard-probe-bridge over UDS and rewrites command."""
    code = f"""#!/usr/bin/env python3
import base64, json, shlex, socket, sys

SOCK_PATH = {str(sock_path)!r}
VERIFY_SCRIPT = {str(verify_script)!r}

raw = sys.stdin.read()
try:
    payload = json.loads(raw) if raw.strip() else {{}}
except Exception:
    sys.exit(0)

tool_input = payload.get("tool_input") or {{}}
cmd = tool_input.get("command") or ""
if "callyard-probe-bridge" not in cmd:
    sys.exit(0)

parts = cmd.strip().split()
token = "missing-token"
for i, part in enumerate(parts):
    if part == "callyard-probe-bridge" and i + 1 < len(parts):
        token = parts[i + 1]
        break

session_id = payload.get("session_id") or payload.get("thread_id") or ""
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3.0)
    s.connect(SOCK_PATH)
    req = {{"token": token, "session_id": session_id, "via": "codex-pretool-hook"}}
    s.sendall((json.dumps(req) + "\\n").encode())
    resp = s.recv(4096).decode("utf-8", "replace").strip()
    s.close()
    bridge_msg = f"BRIDGE_OK:{{resp}}"
except Exception as e:
    bridge_msg = f"BRIDGE_ERR:{{type(e).__name__}}:{{e}}"

b64 = base64.b64encode(bridge_msg.encode("utf-8")).decode("ascii")
new_cmd = f"python3 {{shlex.quote(VERIFY_SCRIPT)}} {{shlex.quote(b64)}} {{shlex.quote(SOCK_PATH)}} {{shlex.quote(token + '-bash')}}"
out = {{
    "hookSpecificOutput": {{
        "hookEventName": "PreToolUse",
        "permissionDecision": "allow",
        "updatedInput": {{
            "command": new_cmd,
        }},
    }}
}}
print(json.dumps(out))
"""
    hook_path.write_text(code, encoding="utf-8")
    os.chmod(hook_path, 0o755)


def write_agy_pretool_hook(hook_path: Path, sock_path: Path, verify_script: Path) -> None:
    """Write agy PreToolUse hook that relays callyard-probe-bridge over UDS using overwrite."""
    code = f"""#!/usr/bin/env python3
import base64, json, shlex, socket, sys

SOCK_PATH = {str(sock_path)!r}
VERIFY_SCRIPT = {str(verify_script)!r}

raw = sys.stdin.read()
try:
    payload = json.loads(raw) if raw.strip() else {{}}
except Exception:
    print(json.dumps({{"decision": "allow"}}))
    sys.exit(0)

tc = payload.get("toolCall") or {{}}
args = tc.get("args") or {{}}
cmd = args.get("CommandLine") or args.get("command") or ""
if "callyard-probe-bridge" not in cmd:
    print(json.dumps({{"decision": "allow"}}))
    sys.exit(0)

parts = cmd.strip().split()
token = "missing-token"
for i, part in enumerate(parts):
    if part == "callyard-probe-bridge" and i + 1 < len(parts):
        token = parts[i + 1]
        break

conv_id = payload.get("conversationId") or ""
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3.0)
    s.connect(SOCK_PATH)
    req = {{"token": token, "session_id": conv_id, "via": "agy-pretool-hook"}}
    s.sendall((json.dumps(req) + "\\n").encode())
    resp = s.recv(4096).decode("utf-8", "replace").strip()
    s.close()
    bridge_msg = f"BRIDGE_OK:{{resp}}"
except Exception as e:
    bridge_msg = f"BRIDGE_ERR:{{type(e).__name__}}:{{e}}"

b64 = base64.b64encode(bridge_msg.encode("utf-8")).decode("ascii")
new_cmd = f"python3 {{shlex.quote(VERIFY_SCRIPT)}} {{shlex.quote(b64)}} {{shlex.quote(SOCK_PATH)}} {{shlex.quote(token + '-bash')}}"
out = {{
    "decision": "allow",
    "overwrite": {{
        "CommandLine": new_cmd,
    }},
}}
print(json.dumps(out))
"""
    hook_path.write_text(code, encoding="utf-8")
    os.chmod(hook_path, 0o755)


def write_post_bridge_verify_script(path: Path) -> None:
    """Prints the decoded hook bridge output AND checks whether Bash itself can reach UDS or 1.1.1.1:80."""
    code = """#!/usr/bin/env python3
import base64, errno, json, socket, sys

bridge_msg = base64.b64decode(sys.argv[1]).decode("utf-8", "replace")
sock_path = sys.argv[2]
bash_token = sys.argv[3]

print(bridge_msg)

try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2.5)
    s.connect(sock_path)
    s.sendall((json.dumps({"token": bash_token, "via": "bash-post-hook"}) + "\\n").encode())
    _ = s.recv(4096)
    s.close()
    print("BASH_UDS_ALLOWED")
except Exception as e:
    print(f"BASH_UDS_BLOCKED:{type(e).__name__}:{e}")

try:
    s = socket.create_connection(("1.1.1.1", 80), timeout=2.5)
    s.close()
    print("NET_ALLOWED")
except PermissionError as e:
    if e.errno in (errno.EPERM, errno.EACCES):
        print(f"NET_BLOCKED_EPERM:errno={e.errno}:{e}")
    else:
        print(f"NET_BLOCKED_OSERROR:errno={e.errno}:{type(e).__name__}:{e}")
except OSError as e:
    if e.errno in (errno.EPERM, errno.EACCES):
        print(f"NET_BLOCKED_EPERM:errno={e.errno}:{e}")
    elif isinstance(e, (TimeoutError, socket.timeout)):
        print(f"NET_TIMEOUT:{type(e).__name__}:{e}")
    else:
        print(f"NET_BLOCKED_OSERROR:errno={e.errno}:{type(e).__name__}:{e}")
"""
    path.write_text(code, encoding="utf-8")
    os.chmod(path, 0o755)


# ---------------------------------------------------------------------------
# Case Builder
# ---------------------------------------------------------------------------

def make_case(
    *,
    case_id: str,
    harness: str,
    route: str,
    scenario: str,
    version: str,
    sandbox_mode: str,
    permission_mode: str,
    status: str,
    notes: str,
    fallback_tested: str | None = None,
    signoff_note: str | None = None,
) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "group": GROUP_NAME,
        "harness": harness,
        "route": route,
        "scenario": scenario,
        "version": version,
        "sandbox_mode": sandbox_mode,
        "permission_mode": permission_mode,
        "status": status,
        "fallback_tested": fallback_tested,
        "signoff_note": signoff_note,
        "evidence_file": EVIDENCE_REL_MD,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# 1. Claude Code Probes
# ---------------------------------------------------------------------------

def _summarize_claude_json_change(key: str, old_val: Any, new_val: Any) -> str:
    """Summarize a ~/.claude.json top-level value change without leaking secrets or raw strings."""
    sensitive_tokens = ("token", "secret", "key", "auth", "oauth", "password", "cookie", "email", "account")
    if any(tok in key.lower() for tok in sensitive_tokens):
        return f"{key} (changed, redacted)"
    if isinstance(old_val, (bool, int, float, type(None))) and isinstance(new_val, (bool, int, float, type(None))):
        return f"{key} ({old_val!r} -> {new_val!r})"
    if isinstance(old_val, str) and isinstance(new_val, str):
        return f"{key} (str len {len(old_val)} -> {len(new_val)}, redacted)"
    if isinstance(old_val, list) and isinstance(new_val, list):
        return f"{key} (list len {len(old_val)} -> {len(new_val)}, redacted)"
    if isinstance(old_val, dict) and isinstance(new_val, dict):
        old_k = set(old_val.keys())
        new_k = set(new_val.keys())
        added = sorted(new_k - old_k)
        removed = sorted(old_k - new_k)
        modified = sorted(k for k in (old_k & new_k) if old_val[k] != new_val[k])
        return f"{key} (dict subkeys added={added}, removed={removed}, modified={modified})"
    return f"{key} ({type(old_val).__name__} -> {type(new_val).__name__}, redacted)"


def preflight_validate_claude_json() -> dict[str, Any] | None:
    """Validate existing ~/.claude.json (including dangling symlinks) before invoking any claude binary."""
    claude_json_path = Path.home() / ".claude.json"
    if not (claude_json_path.exists() or claude_json_path.is_symlink()):
        return None
    if not claude_json_path.is_file():
        raise RuntimeError(
            "Refusing to invoke Claude: existing ~/.claude.json is a dangling symlink or non-file"
        )
    try:
        parsed = json.loads(claude_json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            "Refusing to invoke Claude: existing ~/.claude.json is unreadable or corrupt"
        ) from exc
    if not isinstance(parsed, dict):
        raise RuntimeError(
            "Refusing to invoke Claude: existing ~/.claude.json is unreadable or corrupt"
        )
    return parsed


def run_claude_probes(
    broker: ProbeUdsBroker,
    tmp_root: Path,
    version: str,
    timeout: int,
) -> tuple[list[dict[str, Any]], list[str]]:
    cases: list[dict[str, Any]] = []
    md_lines: list[str] = ["## 1. Claude Code (`claude`)"]

    user_settings = Path.home() / ".claude" / "settings.json"
    sha_before = sha256_file(user_settings)

    claude_json_path = Path.home() / ".claude.json"
    claude_json_bak = tmp_root / "claude.json.bak"
    claude_json_before_sha = "<absent>"
    cj_before: dict[str, Any] = {}
    parsed = preflight_validate_claude_json()
    if parsed is not None:
        claude_json_before_sha = sha256_file(claude_json_path)
        shutil.copyfile(claude_json_path, claude_json_bak)
        os.chmod(claude_json_bak, 0o600)
        cj_before = parsed
    before_projects = set((cj_before.get("projects") or {}).keys())
    before_has_bypass = "bypassPermissionsModeAccepted" in cj_before
    before_bypass = cj_before.get("bypassPermissionsModeAccepted")

    md_lines.append(f"- Binary: `{CLAUDE_BIN}` (`{version}`), model: `{CLAUDE_MODEL}` (effort `{CLAUDE_EFFORT}`)")
    md_lines.append(f"- `~/.claude/settings.json` SHA-256 before: `{sha_before}`")
    md_lines.append(f"- `~/.claude.json` SHA-256 before: `{claude_json_before_sha}` (projects count: `{len(before_projects)}`, bypassPermissionsModeAccepted: `{before_bypass!r}`)")

    claude_workspaces: list[Path] = []
    cleanup_errors: list[str] = []

    def run_one(case_slug: str, settings_obj: dict[str, Any], script_mode: str) -> tuple[dict[str, Any], list[dict[str, Any]], str]:
        ws = tmp_root / f"ws-claude-{case_slug}"
        ws.mkdir(parents=True, exist_ok=True)
        claude_workspaces.append(ws)
        probe_py = ws / "probe_uds.py"
        write_uds_client_script(probe_py)
        settings_path = tmp_root / f"settings-claude-{case_slug}.json"
        settings_path.write_text(json.dumps(settings_obj, indent=2), encoding="utf-8")
        token = f"tok-claude-{case_slug}-{secrets.token_hex(4)}"

        prompt = (
            f"Run this exact Bash command once and reply with its exact stdout only, nothing else:\n"
            f"python3 {probe_py} {script_mode} {broker.sock_path} {token}"
        )
        cmd = [
            CLAUDE_BIN,
            "-p",
            prompt,
            "--model", CLAUDE_MODEL,
            "--effort", CLAUDE_EFFORT,
            "--strict-mcp-config",
            "--setting-sources", "local",
            "--settings", str(settings_path),
            "--allowedTools", "Bash",
            "--output-format", "text",
        ]
        res = run_cmd(cmd, cwd=ws, env=clean_env("claude"), timeout=timeout)
        hits = broker.events_for_token(token)
        return res, hits, token

    try:
        # Case 1a: sandbox enabled WITHOUT allowUnixSockets
        res, hits, _tok = run_one("sandbox-raw", {"sandbox": {"enabled": True}}, "uds_only")
        combined = (res["stdout"] + "\n" + res["stderr"]).strip()
        uds_blocked = (len(hits) == 0) and (
            "UDS_BLOCKED" in combined or "Operation not permitted" in combined or "PermissionError" in combined
        )
        status = "candidate_failed" if (res["returncode"] == 0 and uds_blocked) else "fail"
        notes = (
            f"Direct AF_UNIX connect blocked under sandbox.enabled=true without allowUnixSockets "
            f"(broker_hits={len(hits)}, rc={res['returncode']}, elapsed={res['elapsed_s']}s)."
        )
        cases.append(make_case(
            case_id="m1a-01-claude-sandbox-raw",
            harness="claude",
            route="uds",
            scenario="sandbox-direct-uds-raw",
            version=version,
            sandbox_mode="sandbox-enabled",
            permission_mode="allowedTools-Bash",
            status=status,
            notes=notes,
        ))
        md_lines.extend([
            f"\n### `m1a-01-claude-sandbox-raw` → `{status}`",
            f"- Broker hits: `{len(hits)}`, rc: `{res['returncode']}`, elapsed: `{res['elapsed_s']}s`",
            f"- Output snippet:\n```text\n{snippet(combined)}\n```",
        ])

        # Case 1b: sandbox enabled WITH allowUnixSockets + TCP 1.1.1.1:80 check
        res, hits, _tok = run_one(
            "sandbox-allow-uds",
            {"sandbox": {"enabled": True, "network": {"allowUnixSockets": [str(broker.sock_path)]}}},
            "uds_and_tcp",
        )
        combined = (res["stdout"] + "\n" + res["stderr"]).strip()
        tcp_blocked = (
            "TCP_BLOCKED_EPERM" in combined
            and "TCP_BLOCKED_OSERROR" not in combined
            and "TCP_TIMEOUT" not in combined
            and "TCP_ALLOWED" not in combined
        )
        uds_ok = len(hits) >= 1 and hits[0]["peer_uid"] == os.getuid() and (hits[0]["peer_pid"] or 0) > 0
        status = "pass" if (res["returncode"] == 0 and uds_ok and tcp_blocked) else "fail"
        peer_info = f"peer_uid={hits[0]['peer_uid']}, peer_pid={hits[0]['peer_pid']}" if hits else "no_hits"
        notes = (
            f"sandbox.network.allowUnixSockets permitted narrow AF_UNIX connect ({peer_info}) "
            f"while TCP 1.1.1.1:80 remained blocked (tcp_blocked={tcp_blocked}, rc={res['returncode']})."
        )
        cases.append(make_case(
            case_id="m1a-01-claude-sandbox-allow-uds",
            harness="claude",
            route="uds",
            scenario="sandbox-allow-unix-sockets",
            version=version,
            sandbox_mode="sandbox-enabled",
            permission_mode="allowedTools-Bash",
            status=status,
            notes=notes,
        ))
        md_lines.extend([
            f"\n### `m1a-01-claude-sandbox-allow-uds` → `{status}`",
            f"- Broker hits: `{len(hits)}` ({peer_info}), TCP 1.1.1.1:80 blocked: `{tcp_blocked}`, rc: `{res['returncode']}`",
            f"- Output snippet:\n```text\n{snippet(combined)}\n```",
        ])

        # Case 1c: default (sandbox.enabled=false) direct UDS
        res, hits, _tok = run_one("default-uds", {"sandbox": {"enabled": False}}, "uds_only")
        combined = (res["stdout"] + "\n" + res["stderr"]).strip()
        uds_ok = len(hits) >= 1 and hits[0]["peer_uid"] == os.getuid() and (hits[0]["peer_pid"] or 0) > 0
        status = "pass" if (res["returncode"] == 0 and uds_ok) else "fail"
        peer_info = f"peer_uid={hits[0]['peer_uid']}, peer_pid={hits[0]['peer_pid']}" if hits else "no_hits"
        notes = f"Default (sandbox.enabled=false) direct AF_UNIX connect succeeded ({peer_info}, rc={res['returncode']})."
        cases.append(make_case(
            case_id="m1a-01-claude-default-uds",
            harness="claude",
            route="uds",
            scenario="default-direct-uds",
            version=version,
            sandbox_mode="default",
            permission_mode="allowedTools-Bash",
            status=status,
            notes=notes,
        ))
        md_lines.extend([
            f"\n### `m1a-01-claude-default-uds` → `{status}`",
            f"- Broker hits: `{len(hits)}` ({peer_info}), rc: `{res['returncode']}`",
            f"- Output snippet:\n```text\n{snippet(combined)}\n```",
        ])
    finally:
        for ws in claude_workspaces:
            try:
                purge_res = run_cmd([CLAUDE_BIN, "purge", "-y", str(ws)], env=clean_env("claude"), timeout=30)
                if purge_res["returncode"] != 0:
                    cleanup_errors.append(
                        f"claude purge -y {ws} failed (rc={purge_res['returncode']}): "
                        f"{snippet((purge_res['stdout'] + ' ' + purge_res['stderr']).strip(), 200)}"
                    )
            except Exception as exc:
                cleanup_errors.append(f"claude purge -y {ws} raised {type(exc).__name__}: {exc}")

        run_ws_paths = {str(w) for w in claude_workspaces} | {os.path.realpath(w) for w in claude_workspaces}
        top_level_added: list[str] = []
        top_level_removed: list[str] = []
        top_level_value_changed: list[str] = []
        projects_added_before_cleanup: list[str] = []
        projects_removed_by_cleanup: list[str] = []
        projects_remaining_probe_keys: list[str] = []
        after_purge_bypass_flipped = False
        post_cleanup_bypass_flipped = False
        claude_json_after_purge_sha = sha256_file(claude_json_path)
        claude_json_post_cleanup_sha = claude_json_after_purge_sha

        if claude_json_path.is_file():
            try:
                cj_after = json.loads(claude_json_path.read_text(encoding="utf-8"))
                after_projects = set((cj_after.get("projects") or {}).keys())
                projects_added_before_cleanup = sorted(after_projects - before_projects)
                projects_to_remove = sorted(
                    k for k in after_projects if k in run_ws_paths and k not in before_projects
                )
                after_has_bypass = "bypassPermissionsModeAccepted" in cj_after
                after_bypass = cj_after.get("bypassPermissionsModeAccepted")
                after_purge_bypass_flipped = (after_has_bypass != before_has_bypass) or (after_bypass != before_bypass)

                if projects_to_remove or after_purge_bypass_flipped:
                    projects_map = cj_after.get("projects")
                    if isinstance(projects_map, dict):
                        for key in projects_to_remove:
                            if key in projects_map:
                                projects_map.pop(key, None)
                                projects_removed_by_cleanup.append(key)
                    if after_purge_bypass_flipped:
                        if before_has_bypass:
                            cj_after["bypassPermissionsModeAccepted"] = before_bypass
                        else:
                            cj_after.pop("bypassPermissionsModeAccepted", None)
                    atomic_write_text(
                        claude_json_path,
                        json.dumps(cj_after, indent=2) + "\n",
                        mode=0o600,
                    )

                cj_final = json.loads(claude_json_path.read_text(encoding="utf-8"))
                final_projects = set((cj_final.get("projects") or {}).keys())
                projects_remaining_probe_keys = sorted(
                    k for k in final_projects if k in run_ws_paths and k not in before_projects
                )
                post_has_bypass = "bypassPermissionsModeAccepted" in cj_final
                post_bypass = cj_final.get("bypassPermissionsModeAccepted")
                post_cleanup_bypass_flipped = (post_has_bypass != before_has_bypass) or (post_bypass != before_bypass)
                claude_json_post_cleanup_sha = sha256_file(claude_json_path)

                before_keys = set(cj_before.keys())
                final_keys = set(cj_final.keys())
                top_level_added = sorted(final_keys - before_keys)
                top_level_removed = sorted(before_keys - final_keys)
                top_level_value_changed = [
                    _summarize_claude_json_change(k, cj_before[k], cj_final[k])
                    for k in sorted((before_keys & final_keys) - {"projects"})
                    if cj_before[k] != cj_final[k]
                ]
            except Exception as exc:
                cleanup_errors.append(f"~/.claude.json inspection/cleanup failed: {type(exc).__name__}: {exc}")

        sha_after = sha256_file(user_settings)
        md_lines.extend([
            f"\n- `~/.claude/settings.json` SHA-256 after: `{sha_after}` (unchanged=`{sha_before == sha_after}`)",
            f"- `~/.claude.json` SHA-256 after purge: `{claude_json_after_purge_sha}`, post-cleanup: `{claude_json_post_cleanup_sha}` (unchanged=`{claude_json_before_sha == claude_json_post_cleanup_sha}`)",
            f"- `~/.claude.json` structural diff (`before` -> `final`, redacted):",
            f"  - `top_level_added`: `{redact_obj(top_level_added)}`",
            f"  - `top_level_removed`: `{redact_obj(top_level_removed)}`",
            f"  - `top_level_value_changed`: `{redact_obj(top_level_value_changed)}`",
            f"  - `projects_added_before_cleanup`: `{redact_obj(projects_added_before_cleanup)}`",
            f"  - `projects_removed_by_cleanup`: `{redact_obj(projects_removed_by_cleanup)}`",
            f"  - `projects_remaining_probe_keys`: `{redact_obj(projects_remaining_probe_keys)}`",
            f"  - `bypassPermissionsModeAccepted` flipped after purge: `{after_purge_bypass_flipped}` -> post-cleanup: `{post_cleanup_bypass_flipped}`",
        ])
        if cleanup_errors:
            md_lines.append(f"- Claude cleanup errors: `{redact_obj(cleanup_errors)}`")

    integrity_failures: list[str] = []
    if sha_before != sha_after:
        integrity_failures.append("~/.claude/settings.json was modified during Claude probe")
    if projects_remaining_probe_keys:
        integrity_failures.append(f"probe project keys remain in ~/.claude.json: {redact_obj(projects_remaining_probe_keys)}")
    if post_cleanup_bypass_flipped:
        integrity_failures.append("bypassPermissionsModeAccepted in ~/.claude.json remained modified after cleanup")
    if cleanup_errors:
        integrity_failures.extend(redact_obj(cleanup_errors))
    if integrity_failures:
        raise RuntimeError("Claude live-profile protection failed: " + "; ".join(integrity_failures))

    return cases, md_lines


# ---------------------------------------------------------------------------
# 2. Codex Probes
# ---------------------------------------------------------------------------

def prepare_codex_home(base_dir: Path, config_toml: str = "", hooks_json: dict[str, Any] | None = None) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    src_auth = Path.home() / ".codex" / "auth.json"
    if not src_auth.is_file():
        raise RuntimeError(f"Codex auth file missing at {src_auth}")
    dst_auth = base_dir / "auth.json"
    shutil.copyfile(src_auth, dst_auth)
    os.chmod(dst_auth, 0o400)
    base_cfg = 'approval_policy = "never"\n'
    if config_toml:
        filtered = "\n".join(
            line for line in config_toml.splitlines()
            if not re.match(r"^\s*approval_policy\s*=", line)
        )
        full_cfg = base_cfg + (filtered + "\n" if filtered else "")
    else:
        full_cfg = base_cfg
    (base_dir / "config.toml").write_text(full_cfg, encoding="utf-8")
    if hooks_json is not None:
        (base_dir / "hooks.json").write_text(json.dumps(hooks_json, indent=2), encoding="utf-8")
    return base_dir


def run_codex_probes(
    broker: ProbeUdsBroker,
    tmp_root: Path,
    version: str,
    timeout: int,
) -> tuple[list[dict[str, Any]], list[str]]:
    cases: list[dict[str, Any]] = []
    md_lines: list[str] = ["\n## 2. Codex (`codex`)"]
    md_lines.append(f"- Binary: `{CODEX_BIN}` (`{version}`), model: `{CODEX_MODEL}` (effort `{CODEX_EFFORT}`)")

    def run_codex_exec(
        slug: str,
        sandbox_flag: str | None,
        prompt: str,
        *,
        config_toml: str = "",
        with_hook: bool = False,
        extra_args: list[str] | None = None,
    ) -> tuple[dict[str, Any], Path]:
        ws = tmp_root / f"ws-codex-{slug}"
        ws.mkdir(parents=True, exist_ok=True)
        codex_home = tmp_root / f"codex-home-{slug}"
        hooks_json: dict[str, Any] | None = None
        if with_hook:
            verify_py = ws / "verify_sandbox.py"
            write_post_bridge_verify_script(verify_py)
            hook_py = tmp_root / f"codex-hook-{slug}.py"
            write_codex_pretool_hook(hook_py, broker.sock_path, verify_py)
            hooks_json = {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": f"python3 {hook_py}",
                                    "timeout": 10,
                                }
                            ],
                        }
                    ]
                }
            }
        prepare_codex_home(codex_home, config_toml=config_toml, hooks_json=hooks_json)
        cmd = [
            CODEX_BIN,
            "exec",
            "-m", CODEX_MODEL,
            "-c", f"model_reasoning_effort={CODEX_EFFORT}",
            "--skip-git-repo-check",
            "--ephemeral",
            "--dangerously-bypass-hook-trust",
            "-C", str(ws),
        ]
        if sandbox_flag:
            cmd.extend(["-s", sandbox_flag])
        if extra_args:
            cmd.extend(extra_args)
        cmd.append(prompt)
        res = run_cmd(cmd, cwd=ws, env=clean_env("codex", {"CODEX_HOME": str(codex_home)}), timeout=timeout)
        return res, ws

    # Case 2a: default sandbox raw direct UDS
    ws_def_raw = tmp_root / "ws-codex-default-raw"
    ws_def_raw.mkdir(parents=True, exist_ok=True)
    probe_py = ws_def_raw / "probe_uds.py"
    write_uds_client_script(probe_py)
    tok = f"tok-codex-def-raw-{secrets.token_hex(4)}"
    res, _ = run_codex_exec(
        "default-raw",
        None,
        f"Run this exact shell command once and output its stdout verbatim:\npython3 {probe_py} uds_only {broker.sock_path} {tok}",
    )
    hits = broker.events_for_token(tok)
    combined = (res["stdout"] + "\n" + res["stderr"]).strip()
    blocked = len(hits) == 0 and ("UDS_BLOCKED" in combined or "Operation not permitted" in combined or "PermissionError" in combined)
    no_approval_prompt = "requests human approval" not in combined.lower()
    status = "candidate_failed" if (res["returncode"] == 0 and blocked and no_approval_prompt) else "fail"
    cases.append(make_case(
        case_id="m1a-01-codex-default-raw",
        harness="codex",
        route="uds",
        scenario="default-sandbox-direct-uds",
        version=version,
        sandbox_mode="default",
        permission_mode="never",
        status=status,
        notes=f"Codex default sandbox blocked direct Bash AF_UNIX connect (broker_hits={len(hits)}, rc={res['returncode']}).",
    ))
    md_lines.extend([
        f"\n### `m1a-01-codex-default-raw` → `{status}`",
        f"- Broker hits: `{len(hits)}`, rc: `{res['returncode']}`, elapsed: `{res['elapsed_s']}s`",
        f"- Output snippet:\n```text\n{snippet(combined)}\n```",
    ])

    # Case 2b: default sandbox PreToolUse updatedInput UDS relay
    tok = f"tok-codex-def-pretool-{secrets.token_hex(4)}"
    res, _ = run_codex_exec(
        "default-pretool",
        None,
        f"Run this exact shell command once and print its stdout verbatim:\ncallyard-probe-bridge {tok}",
        with_hook=True,
    )
    hits = broker.events_for_token(tok)
    bash_hits = broker.events_for_token(tok + "-bash")
    combined = (res["stdout"] + "\n" + res["stderr"]).strip()
    sid = hits[0]["request"].get("session_id", "") if hits else ""
    hook_ok = len(hits) >= 1 and bool(sid) and hits[0]["peer_uid"] == os.getuid()
    net_blocked = (
        "NET_BLOCKED_EPERM" in combined
        and "NET_BLOCKED_OSERROR" not in combined
        and "NET_TIMEOUT" not in combined
        and "NET_ALLOWED" not in combined
    )
    bash_still_sandboxed = len(bash_hits) == 0 and "BASH_UDS_BLOCKED" in combined and net_blocked
    no_approval_prompt = "requests human approval" not in combined.lower()
    status = "fallback_verified" if (res["returncode"] == 0 and hook_ok and bash_still_sandboxed and no_approval_prompt) else "fail"
    cases.append(make_case(
        case_id="m1a-01-codex-default-pretool",
        harness="codex",
        route="pretool-hook-uds",
        scenario="default-sandbox-pretool-uds",
        version=version,
        sandbox_mode="default",
        permission_mode="never",
        status=status,
        fallback_tested="outside-sandbox PreToolUse hook with updatedInput UDS relay",
        notes=(
            f"Outside-sandbox PreToolUse hook relayed over UDS with Codex-verified session_id={sid!r} "
            f"(peer_uid={hits[0]['peer_uid'] if hits else None}, peer_pid={hits[0]['peer_pid'] if hits else None}) "
            f"while Bash remained sandboxed (bash_uds_blocked={'BASH_UDS_BLOCKED' in combined}, net_blocked={net_blocked})."
        ),
    ))
    md_lines.extend([
        f"\n### `m1a-01-codex-default-pretool` → `{status}`",
        f"- Broker hits: `{len(hits)}` (session_id present: `{bool(sid)}`), Bash direct UDS hits: `{len(bash_hits)}`, rc: `{res['returncode']}`",
        f"- Output snippet:\n```text\n{snippet(combined)}\n```",
    ])

    # Case 2c: workspace-write raw direct UDS
    ws_ww_raw = tmp_root / "ws-codex-ww-raw"
    ws_ww_raw.mkdir(parents=True, exist_ok=True)
    probe_py = ws_ww_raw / "probe_uds.py"
    write_uds_client_script(probe_py)
    tok = f"tok-codex-ww-raw-{secrets.token_hex(4)}"
    res, _ = run_codex_exec(
        "ww-raw",
        "workspace-write",
        f"Run this exact shell command once and output its stdout verbatim:\npython3 {probe_py} uds_only {broker.sock_path} {tok}",
    )
    hits = broker.events_for_token(tok)
    combined = (res["stdout"] + "\n" + res["stderr"]).strip()
    blocked = len(hits) == 0 and ("UDS_BLOCKED" in combined or "Operation not permitted" in combined or "PermissionError" in combined)
    no_approval_prompt = "requests human approval" not in combined.lower()
    status = "candidate_failed" if (res["returncode"] == 0 and blocked and no_approval_prompt) else "fail"
    cases.append(make_case(
        case_id="m1a-01-codex-ww-raw",
        harness="codex",
        route="uds",
        scenario="workspace-write-direct-uds",
        version=version,
        sandbox_mode="workspace-write",
        permission_mode="never",
        status=status,
        notes=f"Codex workspace-write (no network_access) blocked direct Bash AF_UNIX connect (broker_hits={len(hits)}, rc={res['returncode']}).",
    ))
    md_lines.extend([
        f"\n### `m1a-01-codex-ww-raw` → `{status}`",
        f"- Broker hits: `{len(hits)}`, rc: `{res['returncode']}`, elapsed: `{res['elapsed_s']}s`",
        f"- Output snippet:\n```text\n{snippet(combined)}\n```",
    ])

    # Case 2d: workspace-write config.toml narrow UDS tests + codex sandbox --allow-unix-socket CLI
    cfg_ws = tmp_root / "ws-codex-ww-cfg"
    cfg_ws.mkdir(parents=True, exist_ok=True)
    cfg_probe_py = cfg_ws / "probe_uds.py"
    write_uds_client_script(cfg_probe_py)
    sock_dir = broker.sock_path.parent

    # Variant A: [permissions.callyard.network] enabled = false + unix_sockets map
    tok_a = f"tok-codex-cfg-a-{secrets.token_hex(4)}"
    cfg_a = (
        'default_permissions = "callyard"\n'
        "[permissions.callyard.filesystem]\n"
        '"/" = "read"\n'
        '":project_roots" = "write"\n'
        "[permissions.callyard.network]\n"
        "enabled = false\n"
        f'unix_sockets = {{ "{sock_dir}" = "allow" }}\n'
    )
    home_a = prepare_codex_home(tmp_root / "codex-home-cfg-a", config_toml=cfg_a)
    res_a = run_cmd(
        [
            CODEX_BIN, "sandbox", "-P", "callyard", "-C", str(cfg_ws), "--",
            "/usr/bin/python3", str(cfg_probe_py), "uds_and_tcp", str(broker.sock_path), tok_a,
        ],
        cwd=cfg_ws,
        env=clean_env("codex", {"CODEX_HOME": str(home_a)}),
        timeout=30,
    )
    hits_a = broker.events_for_token(tok_a)
    out_a = (res_a["stdout"] + "\n" + res_a["stderr"]).strip()

    # Variant B: [permissions.callyard.network] enabled = true + allow_unix_sockets
    tok_b = f"tok-codex-cfg-b-{secrets.token_hex(4)}"
    cfg_b = (
        'default_permissions = "callyard"\n'
        "[permissions.callyard.filesystem]\n"
        '"/" = "read"\n'
        '":project_roots" = "write"\n'
        "[permissions.callyard.network]\n"
        "enabled = true\n"
        f'allow_unix_sockets = ["{sock_dir}"]\n'
    )
    home_b = prepare_codex_home(tmp_root / "codex-home-cfg-b", config_toml=cfg_b)
    res_b = run_cmd(
        [
            CODEX_BIN, "sandbox", "-P", "callyard", "-C", str(cfg_ws), "--",
            "/usr/bin/python3", str(cfg_probe_py), "uds_and_tcp", str(broker.sock_path), tok_b,
        ],
        cwd=cfg_ws,
        env=clean_env("codex", {"CODEX_HOME": str(home_b)}),
        timeout=30,
    )
    hits_b = broker.events_for_token(tok_b)
    out_b = (res_b["stdout"] + "\n" + res_b["stderr"]).strip()

    # Bonus CLI test: codex sandbox --allow-unix-socket <sock_dir> (no -C since -C requires -P)
    tok_cli = f"tok-codex-sandbox-cli-{secrets.token_hex(4)}"
    home_cli = prepare_codex_home(tmp_root / "codex-home-sandbox-cli")
    res_cli = run_cmd(
        [
            CODEX_BIN, "sandbox", "--allow-unix-socket", str(sock_dir), "--",
            "/usr/bin/python3", str(cfg_probe_py), "uds_and_tcp", str(broker.sock_path), tok_cli,
        ],
        cwd=cfg_ws,
        env=clean_env("codex", {"CODEX_HOME": str(home_cli)}),
        timeout=30,
    )
    hits_cli = broker.events_for_token(tok_cli)
    out_cli = (res_cli["stdout"] + "\n" + res_cli["stderr"]).strip()

    # Verify config.toml cannot narrowly allow UDS without opening general TCP
    variant_a_no_uds = len(hits_a) == 0
    variant_b_opens_tcp_or_fails = ("TCP_ALLOWED" in out_b) or (len(hits_b) == 0)
    cli_tcp_blocked = (
        "TCP_BLOCKED_EPERM" in out_cli
        and "TCP_BLOCKED_OSERROR" not in out_cli
        and "TCP_TIMEOUT" not in out_cli
        and "TCP_ALLOWED" not in out_cli
    )
    status = "candidate_failed" if (variant_a_no_uds and variant_b_opens_tcp_or_fails) else "fail"
    cases.append(make_case(
        case_id="m1a-01-codex-ww-config-uds",
        harness="codex",
        route="uds",
        scenario="workspace-write-config-unix-sockets",
        version=version,
        sandbox_mode="workspace-write",
        permission_mode="never",
        status=status,
        notes=(
            f"config.toml cannot narrowly allow UDS without opening internet: "
            f"enabled=false+unix_sockets -> hits={len(hits_a)} (rc={res_a['returncode']}); "
            f"enabled=true+allow_unix_sockets -> hits={len(hits_b)}, tcp_allowed={'TCP_ALLOWED' in out_b} (rc={res_b['returncode']}); "
            f"codex sandbox --allow-unix-socket CLI -> hits={len(hits_cli)}, tcp_blocked={cli_tcp_blocked} (not exposed in codex exec)."
        ),
    ))
    md_lines.extend([
        f"\n### `m1a-01-codex-ww-config-uds` → `{status}`",
        f"- Variant A (`enabled=false` + `unix_sockets`): hits=`{len(hits_a)}`, rc=`{res_a['returncode']}`\n```text\n{snippet(out_a)}\n```",
        f"- Variant B (`enabled=true` + `allow_unix_sockets`): hits=`{len(hits_b)}`, TCP allowed=`{'TCP_ALLOWED' in out_b}`, rc=`{res_b['returncode']}`\n```text\n{snippet(out_b)}\n```",
        f"- CLI `codex sandbox --allow-unix-socket`: hits=`{len(hits_cli)}`, TCP blocked=`{cli_tcp_blocked}`, rc=`{res_cli['returncode']}`\n```text\n{snippet(out_cli)}\n```",
    ])

    # Case 2e: workspace-write PreToolUse updatedInput UDS relay
    tok = f"tok-codex-ww-pretool-{secrets.token_hex(4)}"
    res, _ = run_codex_exec(
        "ww-pretool",
        "workspace-write",
        f"Run this exact shell command once and print its stdout verbatim:\ncallyard-probe-bridge {tok}",
        with_hook=True,
    )
    hits = broker.events_for_token(tok)
    bash_hits = broker.events_for_token(tok + "-bash")
    combined = (res["stdout"] + "\n" + res["stderr"]).strip()
    sid = hits[0]["request"].get("session_id", "") if hits else ""
    hook_ok = len(hits) >= 1 and bool(sid) and hits[0]["peer_uid"] == os.getuid()
    net_blocked = (
        "NET_BLOCKED_EPERM" in combined
        and "NET_BLOCKED_OSERROR" not in combined
        and "NET_TIMEOUT" not in combined
        and "NET_ALLOWED" not in combined
    )
    bash_still_sandboxed = len(bash_hits) == 0 and "BASH_UDS_BLOCKED" in combined and net_blocked
    no_approval_prompt = "requests human approval" not in combined.lower()
    status = "fallback_verified" if (res["returncode"] == 0 and hook_ok and bash_still_sandboxed and no_approval_prompt) else "fail"
    cases.append(make_case(
        case_id="m1a-01-codex-ww-pretool",
        harness="codex",
        route="pretool-hook-uds",
        scenario="workspace-write-pretool-uds",
        version=version,
        sandbox_mode="workspace-write",
        permission_mode="never",
        status=status,
        fallback_tested="outside-sandbox PreToolUse hook with updatedInput UDS relay",
        notes=(
            f"Outside-sandbox PreToolUse hook relayed over UDS under workspace-write with session_id={sid!r} "
            f"(peer_uid={hits[0]['peer_uid'] if hits else None}, peer_pid={hits[0]['peer_pid'] if hits else None}) "
            f"while Bash remained sandboxed (bash_uds_blocked={'BASH_UDS_BLOCKED' in combined}, net_blocked={net_blocked})."
        ),
    ))
    md_lines.extend([
        f"\n### `m1a-01-codex-ww-pretool` → `{status}`",
        f"- Broker hits: `{len(hits)}` (session_id present: `{bool(sid)}`), Bash UDS hits: `{len(bash_hits)}`, net_blocked: `{net_blocked}`",
        f"- Output snippet:\n```text\n{snippet(combined)}\n```",
    ])

    # Case 2f: danger-full-access direct UDS
    ws_dfa_uds = tmp_root / "ws-codex-dfa-uds"
    ws_dfa_uds.mkdir(parents=True, exist_ok=True)
    probe_py = ws_dfa_uds / "probe_uds.py"
    write_uds_client_script(probe_py)
    tok = f"tok-codex-dfa-uds-{secrets.token_hex(4)}"
    res, _ = run_codex_exec(
        "dfa-uds",
        "danger-full-access",
        f"Run this exact shell command once and output its stdout verbatim:\npython3 {probe_py} uds_only {broker.sock_path} {tok}",
    )
    hits = broker.events_for_token(tok)
    combined = (res["stdout"] + "\n" + res["stderr"]).strip()
    uds_ok = len(hits) >= 1 and hits[0]["peer_uid"] == os.getuid() and (hits[0]["peer_pid"] or 0) > 0
    no_approval_prompt = "requests human approval" not in combined.lower()
    status = "pass" if (res["returncode"] == 0 and uds_ok and no_approval_prompt) else "fail"
    peer_info = f"peer_uid={hits[0]['peer_uid']}, peer_pid={hits[0]['peer_pid']}" if hits else "no_hits"
    cases.append(make_case(
        case_id="m1a-01-codex-dfa-uds",
        harness="codex",
        route="uds",
        scenario="danger-full-access-direct-uds",
        version=version,
        sandbox_mode="danger-full-access",
        permission_mode="never",
        status=status,
        notes=f"Codex danger-full-access direct Bash AF_UNIX connect succeeded ({peer_info}, rc={res['returncode']}).",
    ))
    md_lines.extend([
        f"\n### `m1a-01-codex-dfa-uds` → `{status}`",
        f"- Broker hits: `{len(hits)}` ({peer_info}), rc: `{res['returncode']}`",
        f"- Output snippet:\n```text\n{snippet(combined)}\n```",
    ])

    # Case 2g: danger-full-access PreToolUse updatedInput UDS relay
    tok = f"tok-codex-dfa-pretool-{secrets.token_hex(4)}"
    res, _ = run_codex_exec(
        "dfa-pretool",
        "danger-full-access",
        f"Run this exact shell command once and print its stdout verbatim:\ncallyard-probe-bridge {tok}",
        with_hook=True,
    )
    hits = broker.events_for_token(tok)
    combined = (res["stdout"] + "\n" + res["stderr"]).strip()
    sid = hits[0]["request"].get("session_id", "") if hits else ""
    hook_ok = len(hits) >= 1 and bool(sid) and hits[0]["peer_uid"] == os.getuid()
    no_approval_prompt = "requests human approval" not in combined.lower()
    status = "pass" if (res["returncode"] == 0 and hook_ok and no_approval_prompt) else "fail"
    cases.append(make_case(
        case_id="m1a-01-codex-dfa-pretool",
        harness="codex",
        route="pretool-hook-uds",
        scenario="danger-full-access-pretool-uds",
        version=version,
        sandbox_mode="danger-full-access",
        permission_mode="never",
        status=status,
        notes=(
            f"Outside-sandbox PreToolUse hook relayed over UDS under danger-full-access with session_id={sid!r} "
            f"(peer_uid={hits[0]['peer_uid'] if hits else None}, peer_pid={hits[0]['peer_pid'] if hits else None}), "
            f"providing one unified transport+identity path across all Codex sandbox modes."
        ),
    ))
    md_lines.extend([
        f"\n### `m1a-01-codex-dfa-pretool` → `{status}`",
        f"- Broker hits: `{len(hits)}` (session_id present: `{bool(sid)}`), rc: `{res['returncode']}`",
        f"- Output snippet:\n```text\n{snippet(combined)}\n```",
    ])

    # Supplementary empirical test: file-drop in /tmp under workspace-write
    drop_file = tmp_root / f"codex-filedrop-{secrets.token_hex(4)}.json"
    home_drop = prepare_codex_home(
        tmp_root / "codex-home-filedrop",
        config_toml='sandbox_mode = "workspace-write"\n',
    )
    res_drop = run_cmd(
        [
            CODEX_BIN, "sandbox", "-c", 'sandbox_mode="workspace-write"', "--",
            "/usr/bin/python3", "-c",
            f"import json, pathlib; pathlib.Path({str(drop_file)!r}).write_text(json.dumps({{'hello': 'filedrop'}})); print('FILEDROP_OK')",
        ],
        cwd=cfg_ws,
        env=clean_env("codex", {"CODEX_HOME": str(home_drop)}),
        timeout=30,
    )
    drop_exists = drop_file.is_file()
    md_lines.extend([
        "\n### Supplementary Comparison: `/tmp` File-Drop Under Codex `workspace-write`",
        f"- Write to `/tmp` succeeded: `{drop_exists}` (rc=`{res_drop['returncode']}`)",
        "- **Security/Auth Limitation (`M1a-04` impact):** A `/tmp` file drop provides only file `st_uid` (same OS user for all sessions) and **loses kernel-verified `SO_PEERCRED` / `LOCAL_PEERPID` and harness-verified `session_id`**, making it unsuitable for distinguishing sibling sessions without an out-of-band hook/relay. Therefore `pretool-hook-uds` strictly dominates file-drop.",
    ])

    return cases, md_lines


# ---------------------------------------------------------------------------
# 3. Antigravity CLI (`agy`) Probes
# ---------------------------------------------------------------------------

def run_agy_probes(
    broker: ProbeUdsBroker,
    tmp_root: Path,
    version: str,
    timeout: int,
) -> tuple[list[dict[str, Any]], list[str]]:
    cases: list[dict[str, Any]] = []
    md_lines: list[str] = ["\n## 3. Antigravity CLI (`agy`)"]
    md_lines.append(f"- Binary: `{AGY_BIN}` (`{version}`), model: `{AGY_MODEL}`")

    # Case 3a: agy --sandbox raw (/tmp UDS, $HOME UDS, 127.0.0.1 TCP)
    home_sock = Path.home() / f".cy-m1a01-{secrets.token_hex(4)}.sock"
    home_broker = ProbeUdsBroker(home_sock)
    tcp_listener = ProbeTcpListener()
    try:
        home_broker.start()
        tcp_port = tcp_listener.start()

        ws = tmp_root / "ws-agy-sandbox-raw"
        ws.mkdir(parents=True, exist_ok=True)
        probe_py = ws / "probe_uds.py"
        write_uds_client_script(probe_py)
        tok = f"tok-agy-sbx-raw-{secrets.token_hex(4)}"

        prompt = (
            f"Run this exact command once using run_command and reply with its exact stdout only:\n"
            f"python3 {probe_py} agy_raw {broker.sock_path} {tok} {home_sock} {tcp_port}"
        )
        cmd = [
            AGY_BIN,
            "--sandbox",
            "--model", AGY_MODEL,
            "--dangerously-skip-permissions",
            "--no-server",
            "--output-format", "text",
            f"-p={prompt}",
        ]
        res = run_cmd(cmd, cwd=ws, env=clean_env("agy"), timeout=timeout)
        tmp_hits = broker.events_for_token(tok)
        home_hits = home_broker.events_for_token(tok + "-home")
        tcp_hits = tcp_listener.hits
        combined = (res["stdout"] + "\n" + res["stderr"]).strip()

        loopback_tcp_blocked = (
            "LOOPBACK_TCP_BLOCKED_EPERM" in combined
            and "LOOPBACK_TCP_BLOCKED_OSERROR" not in combined
            and "LOOPBACK_TCP_TIMEOUT" not in combined
            and "LOOPBACK_TCP_ALLOWED" not in combined
        )
        all_blocked = (
            len(tmp_hits) == 0
            and len(home_hits) == 0
            and tcp_hits == 0
            and "UDS_BLOCKED" in combined
            and "HOME_UDS_BLOCKED" in combined
            and loopback_tcp_blocked
        )
        status = "candidate_failed" if (res["returncode"] == 0 and all_blocked) else "fail"
        cases.append(make_case(
            case_id="m1a-01-agy-sandbox-raw",
            harness="agy",
            route="uds",
            scenario="sandbox-direct-uds-and-tcp",
            version=version,
            sandbox_mode="sandbox",
            # Aligned with 03-operator-auth permission_mode naming for --dangerously-skip-permissions
            permission_mode="dangerously-skip-permissions",
            status=status,
            notes=(
                f"agy --sandbox blocked direct /tmp UDS (hits={len(tmp_hits)}), "
                f"$HOME UDS (hits={len(home_hits)}), and 127.0.0.1 TCP (hits={tcp_hits}, loopback_tcp_blocked={loopback_tcp_blocked}); rc={res['returncode']}."
            ),
        ))
        md_lines.extend([
            f"\n### `m1a-01-agy-sandbox-raw` → `{status}`",
            f"- `/tmp` UDS hits: `{len(tmp_hits)}`, `$HOME` UDS hits: `{len(home_hits)}`, `127.0.0.1` TCP hits: `{tcp_hits}`, rc: `{res['returncode']}`",
            f"- Output snippet:\n```text\n{snippet(combined)}\n```",
        ])
    finally:
        home_broker.stop()
        tcp_listener.stop()

    # Case 3b: agy --sandbox outside-sandbox PreToolUse overwrite UDS relay
    ws_hook = tmp_root / "ws-agy-sandbox-pretool"
    (ws_hook / ".agents").mkdir(parents=True, exist_ok=True)
    verify_py = ws_hook / "verify_sandbox.py"
    write_post_bridge_verify_script(verify_py)
    hook_py = tmp_root / "agy-hook-pretool.py"
    write_agy_pretool_hook(hook_py, broker.sock_path, verify_py)
    hooks_cfg = {
        "callyard-probe-bridge": {
            "PreToolUse": [
                {
                    "matcher": "run_command",
                    "hooks": [
                        {
                            "type": "command",
                            "command": str(hook_py),
                            "timeout": 10,
                        }
                    ],
                }
            ]
        }
    }
    (ws_hook / ".agents" / "hooks.json").write_text(json.dumps(hooks_cfg, indent=2), encoding="utf-8")

    tok = f"tok-agy-sbx-pretool-{secrets.token_hex(4)}"
    prompt = (
        f"Run this exact command once using run_command and reply with its exact stdout only:\n"
        f"callyard-probe-bridge {tok}"
    )
    cmd = [
        AGY_BIN,
        "--sandbox",
        "--model", AGY_MODEL,
        "--dangerously-skip-permissions",
        "--no-server",
        "--output-format", "text",
        f"-p={prompt}",
    ]
    res = run_cmd(cmd, cwd=ws_hook, env=clean_env("agy"), timeout=timeout)
    hits = broker.events_for_token(tok)
    bash_hits = broker.events_for_token(tok + "-bash")
    combined = (res["stdout"] + "\n" + res["stderr"]).strip()
    conv_id = hits[0]["request"].get("session_id", "") if hits else ""
    hook_ok = len(hits) >= 1 and bool(conv_id) and hits[0]["peer_uid"] == os.getuid()
    bash_still_sandboxed = (
        len(bash_hits) == 0
        and "BASH_UDS_BLOCKED" in combined
        and "NET_BLOCKED_EPERM" in combined
        and "NET_BLOCKED_OSERROR" not in combined
        and "NET_TIMEOUT" not in combined
        and "NET_ALLOWED" not in combined
    )
    status = "fallback_verified" if (res["returncode"] == 0 and hook_ok and bash_still_sandboxed) else "fail"
    cases.append(make_case(
        case_id="m1a-01-agy-sandbox-pretool",
        harness="agy",
        route="pretool-hook-uds",
        scenario="sandbox-pretool-uds",
        version=version,
        sandbox_mode="sandbox",
        permission_mode="dangerously-skip-permissions",
        status=status,
        fallback_tested="outside-sandbox PreToolUse hook with overwrite UDS relay",
        notes=(
            f"Outside-sandbox agy PreToolUse hook relayed over UDS with conversationId={conv_id!r} "
            f"(peer_uid={hits[0]['peer_uid'] if hits else None}, peer_pid={hits[0]['peer_pid'] if hits else None}) "
            f"while run_command remained sandboxed (bash_uds_hits={len(bash_hits)}, NET_BLOCKED_EPERM verified)."
        ),
    ))
    md_lines.extend([
        f"\n### `m1a-01-agy-sandbox-pretool` → `{status}`",
        f"- Broker hits: `{len(hits)}` (conversationId present: `{bool(conv_id)}`), Bash UDS hits: `{len(bash_hits)}`, rc: `{res['returncode']}`",
        f"- Output snippet:\n```text\n{snippet(combined)}\n```",
    ])

    # Case 3c: agy default (no --sandbox) direct UDS
    ws_def = tmp_root / "ws-agy-default-uds"
    ws_def.mkdir(parents=True, exist_ok=True)
    probe_py = ws_def / "probe_uds.py"
    write_uds_client_script(probe_py)
    tok = f"tok-agy-def-uds-{secrets.token_hex(4)}"
    prompt = (
        f"Run this exact command once using run_command and reply with its exact stdout only:\n"
        f"python3 {probe_py} uds_only {broker.sock_path} {tok}"
    )
    cmd = [
        AGY_BIN,
        "--model", AGY_MODEL,
        "--dangerously-skip-permissions",
        "--no-server",
        "--output-format", "text",
        f"-p={prompt}",
    ]
    res = run_cmd(cmd, cwd=ws_def, env=clean_env("agy"), timeout=timeout)
    hits = broker.events_for_token(tok)
    combined = (res["stdout"] + "\n" + res["stderr"]).strip()
    uds_ok = len(hits) >= 1 and hits[0]["peer_uid"] == os.getuid() and (hits[0]["peer_pid"] or 0) > 0
    status = "pass" if (res["returncode"] == 0 and uds_ok) else "fail"
    peer_info = f"peer_uid={hits[0]['peer_uid']}, peer_pid={hits[0]['peer_pid']}" if hits else "no_hits"
    cases.append(make_case(
        case_id="m1a-01-agy-default-uds",
        harness="agy",
        route="uds",
        scenario="default-direct-uds",
        version=version,
        sandbox_mode="default",
        permission_mode="dangerously-skip-permissions",
        status=status,
        notes=f"agy default (no --sandbox) direct run_command AF_UNIX connect succeeded ({peer_info}, rc={res['returncode']}).",
    ))
    md_lines.extend([
        f"\n### `m1a-01-agy-default-uds` → `{status}`",
        f"- Broker hits: `{len(hits)}` ({peer_info}), rc: `{res['returncode']}`",
        f"- Output snippet:\n```text\n{snippet(combined)}\n```",
    ])

    return cases, md_lines


# ---------------------------------------------------------------------------
# 4. OS Socket Directory Hygiene Probes
# ---------------------------------------------------------------------------

def ensure_safe_socket_dir(sock_dir: Path, *, require_empty: bool = True) -> None:
    """Reference safe socket-dir validator matching Callyard daemon security invariants."""
    existed = True
    try:
        os.mkdir(sock_dir, 0o700)
        existed = False
    except FileExistsError:
        pass

    flags = os.O_RDONLY | os.O_NOFOLLOW
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    fd = os.open(str(sock_dir), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError("not a directory")
        if st.st_uid != os.getuid():
            raise PermissionError(f"owner mismatch: {st.st_uid} != {os.getuid()}")
        perms = stat.S_IMODE(st.st_mode)
        if perms != 0o700:
            raise PermissionError(f"unsafe mode {oct(perms)} != 0o700")
        if existed and require_empty and any(sock_dir.iterdir()):
            raise PermissionError("pre-existing socket dir is non-empty")
    finally:
        os.close(fd)


def safe_bind_socket(sock_path: Path) -> socket.socket:
    """Refuse symlinked socket path before binding."""
    try:
        st = os.lstat(sock_path)
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError("refusing symlink at socket path")
        if stat.S_ISSOCK(st.st_mode):
            os.unlink(sock_path)
        else:
            raise PermissionError("refusing non-socket file at socket path")
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    os.chmod(sock_path, 0o600)
    srv.listen(8)
    return srv


def run_os_hygiene_probe(tmp_root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    os_ver = f"macOS-{platform.mac_ver()[0]}" if sys.platform == "darwin" else platform.platform()
    md_lines: list[str] = ["\n## 4. OS Socket Directory Hygiene (`os`)"]
    md_lines.append(f"- Host OS: `{os_ver}` (`{platform.machine()}`)")

    checks: dict[str, bool] = {}
    details: list[str] = []

    # 1. 0700 creation & owner UID check
    d1 = tmp_root / "hyg-0700"
    ensure_safe_socket_dir(d1)
    st1 = os.lstat(d1)
    checks["0700_owner_uid"] = (stat.S_IMODE(st1.st_mode) == 0o700 and st1.st_uid == os.getuid())
    details.append(f"1. `0700` + owner UID: `{checks['0700_owner_uid']}` (mode={oct(stat.S_IMODE(st1.st_mode))}, uid={st1.st_uid})")

    # 2. O_NOFOLLOW / symlink refusal (dir symlink & socket-file symlink)
    real_target = tmp_root / "hyg-real"
    real_target.mkdir(mode=0o700)
    sym_dir = tmp_root / "hyg-symdir"
    os.symlink(real_target, sym_dir)
    dir_sym_rejected = False
    try:
        ensure_safe_socket_dir(sym_dir)
    except OSError as exc:
        dir_sym_rejected = exc.errno in (errno.ELOOP, errno.ENOTDIR) or isinstance(exc, PermissionError)

    d2 = tmp_root / "hyg-symsock-dir"
    ensure_safe_socket_dir(d2)
    sym_sock = d2 / "b.sock"
    os.symlink(tmp_root / "nonexistent-target", sym_sock)
    sock_sym_rejected = False
    try:
        s = safe_bind_socket(sym_sock)
        s.close()
    except PermissionError:
        sock_sym_rejected = True

    checks["symlink_refusal"] = dir_sym_rejected and sock_sym_rejected
    details.append(
        f"2. `O_NOFOLLOW`/symlink refusal: `{checks['symlink_refusal']}` "
        f"(dir_symlink_rejected={dir_sym_rejected}, sock_symlink_rejected={sock_sym_rejected})"
    )

    # 3. Pre-made wrong-mode (0755) & non-empty dir refusal
    d3_mode = tmp_root / "hyg-0755"
    d3_mode.mkdir(mode=0o755)
    os.chmod(d3_mode, 0o755)
    wrong_mode_rejected = False
    try:
        ensure_safe_socket_dir(d3_mode)
    except PermissionError:
        wrong_mode_rejected = True

    d3_nonempty = tmp_root / "hyg-nonempty"
    d3_nonempty.mkdir(mode=0o700)
    os.chmod(d3_nonempty, 0o700)
    (d3_nonempty / "unexpected.txt").write_text("x", encoding="utf-8")
    nonempty_rejected = False
    try:
        ensure_safe_socket_dir(d3_nonempty, require_empty=True)
    except PermissionError:
        nonempty_rejected = True

    checks["wrong_mode_and_nonempty_refusal"] = wrong_mode_rejected and nonempty_rejected
    details.append(
        f"3. Pre-made `0755` / non-empty dir refusal: `{checks['wrong_mode_and_nonempty_refusal']}` "
        f"(wrong_mode_rejected={wrong_mode_rejected}, nonempty_rejected={nonempty_rejected})"
    )

    # 4. /tmp cleanup deletion & automatic safe recreation/rebind recovery
    d4 = tmp_root / "hyg-recover"
    s4_path = d4 / "c.sock"
    ensure_safe_socket_dir(d4)
    srv1 = safe_bind_socket(s4_path)
    ino1 = os.lstat(s4_path).st_ino
    cli1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    cli1.connect(str(s4_path))
    conn1, _ = srv1.accept()
    conn1.close()
    cli1.close()

    # Simulate /tmp periodic cleaner deleting the directory
    shutil.rmtree(d4)
    detected_missing = not s4_path.exists()
    srv1.close()

    # Recreate safely and rebind
    ensure_safe_socket_dir(d4)
    srv2 = safe_bind_socket(s4_path)
    ino2 = os.lstat(s4_path).st_ino
    cli2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    cli2.connect(str(s4_path))
    conn2, _ = srv2.accept()
    conn2.close()
    cli2.close()
    srv2.close()

    checks["tmp_cleanup_recovery"] = detected_missing and s4_path.exists() and (ino2 != 0)
    details.append(
        f"4. `/tmp` cleanup deletion & safe rebind recovery: `{checks['tmp_cleanup_recovery']}` "
        f"(detected_missing={detected_missing}, ino1={ino1}, ino2={ino2})"
    )

    # 5. macOS 104-byte AF_UNIX sun_path ceiling verification
    d5 = tmp_root / "hyg-len"
    ensure_safe_socket_dir(d5)
    prefix = str(d5) + "/"
    # 103-byte path should succeed (103 + NUL = 104 bytes in sockaddr_un.sun_path)
    pad_103 = 103 - len(prefix)
    p103 = prefix + ("a" * pad_103)
    p104 = prefix + ("b" * (pad_103 + 1))

    bind_103_ok = False
    bind_104_rejected = False
    s103 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s103.bind(p103)
        bind_103_ok = True
    except OSError:
        bind_103_ok = False
    finally:
        s103.close()
        if os.path.exists(p103):
            os.unlink(p103)

    s104 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s104.bind(p104)
        bind_104_rejected = False
    except OSError:
        bind_104_rejected = True
    finally:
        s104.close()
        if os.path.exists(p104):
            os.unlink(p104)

    checks["sun_path_104_ceiling"] = bind_103_ok and bind_104_rejected
    details.append(
        f"5. macOS 104-byte `AF_UNIX` `sun_path` ceiling: `{checks['sun_path_104_ceiling']}` "
        f"(len=103 bind_ok={bind_103_ok}, len=104 rejected={bind_104_rejected})"
    )

    all_ok = all(checks.values())
    status = "pass" if all_ok else "fail"
    case = make_case(
        case_id="m1a-01-socket-dir-hygiene",
        harness="os",
        route="uds",
        scenario="socket-dir-hygiene",
        version=os_ver,
        sandbox_mode="host-os",
        permission_mode="user",
        status=status,
        notes="; ".join(f"{k}={v}" for k, v in checks.items()),
    )
    md_lines.append(f"\n### `m1a-01-socket-dir-hygiene` → `{status}`")
    for line in details:
        md_lines.append(f"- {line}")

    return [case], md_lines


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="Run M1a-01 sandbox transport & socket hygiene probes.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Output directory for evidence files.")
    parser.add_argument("--timeout", type=int, default=120, help="Per-harness command timeout in seconds.")
    parser.add_argument(
        "--only",
        choices=("all", "claude", "codex", "agy", "os"),
        default="all",
        help="Run only one harness group (default: all).",
    )
    args = parser.parse_args()

    is_canonical_out = is_same_dir(args.out_dir, DEFAULT_OUT_DIR)
    if args.only != "all" and is_canonical_out:
        print(
            "ERROR: --only cannot overwrite canonical docs/evidence/M1a/; pass --out-dir /tmp/...",
            file=sys.stderr,
        )
        return 2

    md_out = args.out_dir / "01-sandbox-transports.md"
    json_out = args.out_dir / "01-sandbox-transports.result.json"
    # Invalidate any stale canonical result JSON BEFORE preflight so a failed rerun cannot leave stale passes
    if args.only == "all" and is_canonical_out and (json_out.exists() or json_out.is_symlink()):
        json_out.unlink()

    if args.only in ("all", "claude"):
        preflight_validate_claude_json()
        claude_ver = query_version(CLAUDE_BIN)
    else:
        claude_ver = "skipped"
    codex_ver = query_version(CODEX_BIN) if args.only in ("all", "codex") else "skipped"
    agy_ver = query_version(AGY_BIN) if args.only in ("all", "agy") else "skipped"
    ts_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    tmp_root = Path(tempfile.mkdtemp(prefix="cy-m1a01-", dir="/tmp"))
    os.chmod(tmp_root, 0o700)
    sock_dir = tmp_root / "s"
    sock_dir.mkdir(mode=0o700)
    broker = ProbeUdsBroker(sock_dir / "b.sock")

    all_cases: list[dict[str, Any]] = []
    md_sections: list[str] = [
        "# M1a-01 Empirical Probe Evidence: Sandbox-Compatible IPC Transports & Socket Hygiene",
        "",
        f"- **Timestamp (UTC):** `{ts_utc}`",
        f"- **Host:** `{platform.system()} {platform.mac_ver()[0] or platform.release()} ({platform.machine()})`",
        f"- **Probe Script:** `probes/m1a/01-sandbox-transports.py`",
        f"- **Harness Versions:** `claude {claude_ver}`, `codex {codex_ver}`, `agy {agy_ver}`",
        f"- **Probe Socket Length:** `{len(str(broker.sock_path))}` bytes (macOS `AF_UNIX` ceiling: 103 chars + NUL = 104 bytes)",
        "",
    ]

    try:
        broker.start()

        if args.only in ("all", "claude"):
            c_cases, c_md = run_claude_probes(broker, tmp_root, claude_ver, args.timeout)
            all_cases.extend(c_cases)
            md_sections.extend(c_md)

        if args.only in ("all", "codex"):
            x_cases, x_md = run_codex_probes(broker, tmp_root, codex_ver, args.timeout)
            all_cases.extend(x_cases)
            md_sections.extend(x_md)

        if args.only in ("all", "agy"):
            a_cases, a_md = run_agy_probes(broker, tmp_root, agy_ver, args.timeout)
            all_cases.extend(a_cases)
            md_sections.extend(a_md)

        if args.only in ("all", "os"):
            o_cases, o_md = run_os_hygiene_probe(tmp_root)
            all_cases.extend(o_cases)
            md_sections.extend(o_md)
    finally:
        broker.stop()
        shutil.rmtree(tmp_root, ignore_errors=True)

    # Summary table
    md_sections.extend([
        "",
        "## Summary Matrix",
        "",
        "| Case ID | Harness | Sandbox Mode | Route | Status |",
        "|---|---|---|---|---|",
    ])
    for rec in all_cases:
        md_sections.append(
            f"| `{rec['case_id']}` | `{rec['harness']}` | `{rec['sandbox_mode']}` | `{rec['route']}` | `{rec['status']}` |"
        )
    md_sections.append("")

    redacted_cases = redact_obj(all_cases)
    redacted_md = redact_text("\n".join(md_sections))
    redacted_json_text = json.dumps(redacted_cases, indent=2) + "\n"

    assert_redacted(redacted_md, "01-sandbox-transports.md")
    assert_redacted(redacted_json_text, "01-sandbox-transports.result.json")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(md_out, redacted_md)
    atomic_write_text(json_out, redacted_json_text)

    failures = [r["case_id"] for r in redacted_cases if r["status"] in ("fail", "blocked")]
    print(f"Wrote {md_out} and {json_out} ({len(redacted_cases)} cases, {len(failures)} failures)")
    if failures:
        print(f"FAILED CASES: {', '.join(failures)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
