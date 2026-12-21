#!/usr/bin/env python3
"""
M1a-04: Joint Transport + Speaking-Session Caller<->Attachment Binding Probe.

Empirically qualifies ADR-0008 jointly with ADR-0005 (transport) and ADR-0007
(authority/isolation) on the exact same (harness, route, version, sandbox_mode):
  1. claude: route="uds", sandbox_mode="sandbox-enabled"
     (sandbox.enabled=true + sandbox.network.allowUnixSockets=[sock_path]
      + SessionStart/PreToolUse verified session_id, root_pid ancestry,
        tool_use_id, and canonical command_sha256 single-use nonce binding)
  2. codex:  route="pretool-hook-uds", sandbox_mode="workspace-write"
     (workspace-write WITHOUT network_access, outside-sandbox PreToolUse
      updatedInput UDS bridge with Codex-supplied session_id, explicit
      attachment_id, tool_use_id, and root_pid ancestry verification)
  3. codex:  route="pretool-hook-uds", sandbox_mode="danger-full-access"
     (same outside-sandbox PreToolUse updatedInput UDS bridge under Jon's mode)

For each case, empirically proves all 6 M1a-04 requirements plus adversarial
broker security enforcement:
  1. Two sibling top-level roots (root_A, root_B) sharing OS user, cwd, binary,
     and host each start and request distinct joins (sid_A, sid_B).
  2. Outside operator (authenticated via in-memory 256-bit operator_token +
     LOCAL_PEERCRED uid) approves ONLY ONE (sid_A -> @alpha; sid_B unjoined).
  3. Speaking-session auth & anti-impersonation on the selected transport:
     - root_A sends as @alpha -> ACCEPTED (sender=@alpha).
     - root_B spoofs `--from @alpha` and `CALLYARD_SESSION_ID=<sid_A>` ->
       REJECTED with ERR_UNJOINED_OR_IMPERSONATION.
     - On Claude live UDS: also verifies in-sandbox nonce replay
       (ERR_INVALID_OR_REPLAYED_NONCE) and body tamper (ERR_COMMAND_HASH_MISMATCH)
       from the exact same root_pid.
  4. Reconnect & stale attachment refusal:
     - root_A reconnects with a new process/attachment superseding the prior
       attachment_id and root_pid.
     - Stale attachment_id / superseded root_pid is REFUSED (ERR_STALE_ATTACHMENT).
     - Active new attachment succeeds on live root_A send.
  5. Fork isolation:
     - Real forked session from sid_A (--fork-session / codex exec fork) gets
       sid_fork != sid_A, starts unjoined, and is REFUSED when spoofing @alpha.
  6. Client-side broker endpoint verification:
     - Verifies broker UDS parent dir is 0700, owned by getuid(), not a symlink
       (lstat + O_NOFOLLOW + fstat dev/ino match), and socket is owned by
       getuid() & not a symlink; proves refusal on symlinked socket, symlinked
       parent dir, and 0755 dir.
  7. Adversarial broker security suite:
     - Exercises unauthenticated operator calls, unverified caller PIDs,
       root_pid cross-session hijacking, unrelated-PID hook/nonce calls,
       missing attachment_id, replayed tool_use_id, replayed nonce, tampered
       command_sha256, expired nonce, superseded root_pid/stale attachment on
       real live subprocesses, and invalid LOCAL_PEERCRED/LOCAL_PEERPID creds.

Outputs:
  - docs/evidence/M1a/04-session-auth.md
  - docs/evidence/M1a/04-session-auth.result.json
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import getpass
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
EVIDENCE_DIR = REPO_ROOT / "docs" / "evidence" / "M1a"
EVIDENCE_MD = EVIDENCE_DIR / "04-session-auth.md"
EVIDENCE_JSON = EVIDENCE_DIR / "04-session-auth.result.json"
EVIDENCE_MD_REL = "docs/evidence/M1a/04-session-auth.md"

CODEX_MODEL = "gpt-6.1-terra"

# macOS AF_UNIX peer credential socket options (sys/un.h)
SOL_LOCAL = 0
LOCAL_PEERCRED = 0x001  # struct xucred { u_int cr_version; uid_t cr_uid; ... }
LOCAL_PEERPID = 0x002   # pid_t (int32)

MAX_NONCE_TTL_SECONDS = 60.0

AGENT_ENV_EXACT = frozenset({"CLAUDECODE", "AI_AGENT"})
AGENT_ENV_PREFIXES = (
    "CLAUDE_CODE_",
    "CODEX_",
    "ANTIGRAVITY_",
    "PI_",
    "OPENCODE",
    "OMP_",
)
ENV_KEY_TOKEN_RE = re.compile(r"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=")

SERVER_AGENT_COMM_NAMES = frozenset({"claude", "codex", "agy", "pi", "omp", "opencode"})
SERVER_AGENT_COMM_PREFIXES = ("claude-", "codex-", "agy-", "opencode-")
SERVER_AGENT_NODE_MARKERS = (
    ("claude", ("claude-code", "claude")),
    ("codex", ("codex",)),
    ("agy", ("antigravity", "agy")),
    ("opencode", ("opencode",)),
    ("pi", ("pi-coding-agent",)),
    ("omp", ("oh-my-pi",)),
)
INTERACTIVE_TERMINAL_HOSTS = frozenset({
    "tmux",
    "login",
    "sshd",
    "terminal",
    "iterm2",
    "ghostty",
    "cmux",
    "cmux-holder",
    "wezterm",
    "wezterm-gui",
    "alacritty",
    "kitty",
})


def resolve_bin(name: str, fallback: str | None = None) -> str:
    """Resolve binary from ~/.local/bin/<name>, falling back to PATH and optional fallback."""
    local = Path.home() / ".local" / "bin" / name
    if local.is_file() and os.access(local, os.X_OK):
        return str(local)
    found = shutil.which(name)
    if found:
        return found
    if fallback and Path(fallback).is_file() and os.access(fallback, os.X_OK):
        return fallback
    return str(local)


CLAUDE_BIN = resolve_bin("claude")
CODEX_BIN = resolve_bin("codex")
TMUX_BIN = resolve_bin("tmux", fallback="/opt/homebrew/bin/tmux")


# ---------------------------------------------------------------------------
# Redaction / Environment Hygiene / Atomic I/O
# ---------------------------------------------------------------------------

def scrub_text(text: str) -> str:
    """Remove personal home paths, repo root, emails, and obvious tokens."""
    if not text:
        return text
    home = os.path.expanduser("~")
    user = getpass.getuser()
    out = text
    out = out.replace(str(REPO_ROOT), "<REPO>")
    out = out.replace(home, "<HOME>")
    out = out.replace(f"/Users/{user}", "<HOME>")
    out = re.sub(r"/Users/[A-Za-z0-9._-]+", "<HOME>", out)
    out = re.sub(r"/home/[A-Za-z0-9._-]+", "<HOME>", out)
    out = re.sub(r"\b(?:sk|pk|ghp|gho|xoxb|xoxp)-[A-Za-z0-9_-]{12,}\b", "<REDACTED_TOKEN>", out)
    out = re.sub(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}", r"\1<REDACTED_TOKEN>", out)
    out = re.sub(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "<REDACTED_EMAIL>",
        out,
    )
    return out


def atomic_write_text(path: Path, content: str, *, mode: int | None = None) -> None:
    """Atomically write UTF-8 text via a sibling temp file and os.replace."""
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        tmp_path.write_text(content, encoding="utf-8")
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def clean_child_env(extra: dict[str, str] | None = None, *, strip_claude_auth: bool = False) -> dict[str, str]:
    """Build sanitized env stripping CMUX_* and ANTIGRAVITY_* (and optional Claude vars)."""
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        if k.startswith("CMUX_") or k.startswith("ANTIGRAVITY_"):
            continue
        if strip_claude_auth and k in ("ANTHROPIC_API_KEY", "CLAUDE_CONFIG_DIR"):
            continue
        env[k] = v
    if extra:
        env.update(extra)
    return env


def clean_operator_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Build a clean outside-operator terminal env stripping all agent/tmux/cmux vars."""
    strip_exact = set(AGENT_ENV_EXACT) | {"ANTHROPIC_API_KEY", "CLAUDE_CONFIG_DIR", "TMUX", "TMUX_PANE"}
    strip_prefixes = AGENT_ENV_PREFIXES + ("CMUX_",)
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in strip_exact and not any(k.startswith(p) for p in strip_prefixes)
    }
    env.setdefault("TERM", "xterm-256color")
    if extra:
        env.update(extra)
    return env


def _spawn_with_pid_gate(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int,
    on_pid_before_exec: Callable[[int], None],
) -> tuple[int, str, str, int]:
    """
    Spawn `cmd` behind a fail-closed `os.pipe()` gate via
    `/bin/sh -c 'IFS= read -r token <&<r_fd> && [ "$token" = "go" ] || exit 125; exec <r_fd><&-; exec "$@"' _`
    so the parent learns the exact OS PID (`proc.pid`) BEFORE `exec` replaces `/bin/sh` with
    `cmd[0]`. Calls `on_pid_before_exec(proc.pid)` while the child waits on the pipe, then
    writes `b"go\\n"` and closes `w_fd` so `cmd[0]` execs preserving exact `proc.pid`.
    On EOF (parent error/close before writing `b"go\\n"`), empty line, or any non-`"go"` value,
    the child exits `125` WITHOUT executing `cmd`.
    """
    r_fd, w_fd = os.pipe()
    proc: subprocess.Popen[str] | None = None
    r_closed = False
    w_closed = False
    try:
        proc = subprocess.Popen(
            [
                "/bin/sh",
                "-c",
                f'IFS= read -r token <&{r_fd} && [ "$token" = "go" ] || exit 125; exec {r_fd}<&-; exec "$@"',
                "_",
                *cmd,
            ],
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            pass_fds=(r_fd,),
        )
        os.close(r_fd)
        r_closed = True
        on_pid_before_exec(proc.pid)
        os.write(w_fd, b"go\n")
        os.close(w_fd)
        w_closed = True
        stdout, stderr = proc.communicate(timeout=timeout)
        return proc.returncode, stdout, stderr, proc.pid
    except BaseException:
        if not r_closed:
            try:
                os.close(r_fd)
            except OSError:
                pass
        if not w_closed:
            try:
                os.close(w_fd)
            except OSError:
                pass
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass
        raise


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_send_command_sha256(to_handle: str, body: str) -> str:
    """Compute canonical SHA-256 binding for a send operation (to, body)."""
    canonical = json.dumps({"op": "send", "to": to_handle, "body": body}, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def query_version(binary: str) -> str:
    proc = subprocess.run(
        [binary, "--version"],
        capture_output=True,
        text=True,
        timeout=15,
        env=clean_child_env(),
    )
    raw = (proc.stdout or proc.stderr or "").strip()
    m = re.search(r"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)", raw)
    return m.group(1) if m else (raw or "unknown")


# ---------------------------------------------------------------------------
# Kernel Process Ancestry Helpers (macOS ps -o ppid=,comm=)
# ---------------------------------------------------------------------------

def get_process_ancestry(
    pid: int,
    *,
    max_hops: int = 16,
    stop_at_pid: int | None = None,
) -> list[tuple[int, str]]:
    """
    Walk parent PIDs from `pid` up to PID 1 (max `max_hops` hops) using
    `ps -o ppid=,comm= -p <cur>`. Stops before `stop_at_pid` (default: broker
    process PID) so an outer operator harness executing this probe never leaks
    into the probed subprocess tree.
    """
    if stop_at_pid is None:
        stop_at_pid = os.getpid()
    chain: list[tuple[int, str]] = []
    seen: set[int] = set()
    cur = pid
    for _ in range(max_hops):
        if cur <= 1 or cur in seen or cur == stop_at_pid:
            break
        seen.add(cur)
        try:
            proc = subprocess.run(
                ["ps", "-o", "ppid=,comm=", "-p", str(cur)],
                capture_output=True,
                text=True,
                timeout=2.0,
            )
        except Exception:
            break
        line = (proc.stdout or "").strip()
        if not line:
            break
        parts = line.split(None, 1)
        if len(parts) < 2:
            break
        try:
            ppid = int(parts[0])
        except ValueError:
            break
        comm = parts[1].strip()
        chain.append((cur, comm))
        if ppid <= 1 or ppid == stop_at_pid:
            break
        cur = ppid
    return chain


def _lsof_fd_paths(pid: int, fd_spec: str) -> tuple[dict[str, list[str]], str | None]:
    """
    Run `/usr/sbin/lsof -a -p <pid> -d <fd_spec> -Fn` and return
    ({fd_name: [path, ...]}, error_or_None). Fails closed on any error.
    """
    lsof_bin = "/usr/sbin/lsof"
    if not os.path.isfile(lsof_bin):
        lsof_bin = shutil.which("lsof") or "/usr/sbin/lsof"
    try:
        cp = subprocess.run(
            [lsof_bin, "-a", "-p", str(pid), "-d", fd_spec, "-Fn"],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
    except Exception as exc:
        return {}, f"lsof exception: {exc}"
    if cp.returncode != 0:
        return {}, f"lsof rc={cp.returncode}"
    by_fd: dict[str, list[str]] = {}
    cur_fd: str | None = None
    for raw_line in (cp.stdout or "").splitlines():
        if not raw_line:
            continue
        tag = raw_line[0]
        val = raw_line[1:]
        if tag == "f":
            cur_fd = val
            by_fd.setdefault(cur_fd, [])
        elif tag == "n" and cur_fd is not None:
            by_fd[cur_fd].append(val)
    return by_fd, None


def _comm_matches_harness(
    comm: str,
    harness: str,
    allowed_test_binaries: frozenset[str] = frozenset(),
    pid: int | None = None,
) -> bool:
    """
    Return True iff `comm` strictly identifies the requested harness executable
    (`claude` or `codex`). Rejects relative paths (e.g. `./other-dir/claude`),
    never falls back to basename when a path is present, and verifies bare
    basenames via `/usr/sbin/lsof -a -p <pid> -d txt -Fn` (fail-closed if
    unverified or ambiguous).
    """
    h = harness.lower().strip()
    if h not in ("claude", "codex"):
        return False
    comm_stripped = comm.strip()
    if not comm_stripped:
        return False

    expected_bin = CLAUDE_BIN if h == "claude" else CODEX_BIN
    expected_real = os.path.realpath(expected_bin) if os.path.exists(expected_bin) else ""

    if "/" in comm_stripped:
        if not os.path.isabs(comm_stripped):
            return False
        if not os.path.exists(comm_stripped):
            return False
        comm_real = os.path.realpath(comm_stripped)
        if allowed_test_binaries:
            base = os.path.basename(comm_stripped)
            return (
                base == h
                and (
                    comm_stripped in allowed_test_binaries
                    or comm_real in allowed_test_binaries
                )
            )
        return bool(expected_real) and comm_real == expected_real

    # Bare basename from `ps -o comm=` (no slash): require exact harness basename
    # AND verify the mapped `txt` executable path via lsof (fail closed if pid is None).
    if allowed_test_binaries:
        allowed_bases = {os.path.basename(p) for p in allowed_test_binaries}
        if comm_stripped != h or comm_stripped not in allowed_bases:
            return False
    else:
        if comm_stripped != h:
            return False

    if pid is None or pid <= 1:
        return False

    txt_map, lsof_err = _lsof_fd_paths(pid, "txt")
    if lsof_err is not None:
        return False
    txt_paths = txt_map.get("txt", [])
    if not txt_paths:
        return False

    if allowed_test_binaries:
        allowed_reals = {
            os.path.realpath(p) for p in allowed_test_binaries if os.path.exists(p)
        }
        return any(
            p in allowed_test_binaries
            or (os.path.exists(p) and os.path.realpath(p) in allowed_reals)
            for p in txt_paths
        )

    return bool(expected_real) and any(
        os.path.exists(p) and os.path.realpath(p) == expected_real
        for p in txt_paths
    )


def resolve_harness_root_pid(
    peer_pid: int,
    harness: str,
    *,
    stop_at_pid: int | None = None,
    allowed_test_binaries: frozenset[str] = frozenset(),
) -> int | None:
    """
    Walk parent PIDs starting at `peer_pid` (up to 16 hops until PID 1 or
    `stop_at_pid`) and return the highest (outermost) ancestor PID matching
    `harness` (`claude` or `codex`). Returns None if no matching harness
    ancestor exists.
    """
    if peer_pid <= 1:
        return None
    chain = get_process_ancestry(peer_pid, max_hops=16, stop_at_pid=stop_at_pid)
    matched: int | None = None
    for anc_pid, comm in chain:
        if _comm_matches_harness(
            comm,
            harness,
            allowed_test_binaries=allowed_test_binaries,
            pid=anc_pid,
        ):
            matched = anc_pid
    return matched


def _match_agent_comm(ps_bin: str, pid: int, base: str) -> tuple[str | None, bool]:
    """Check if a process comm (or node/bun/deno args) matches an agent harness. Returns (tag, ok)."""
    if base in SERVER_AGENT_COMM_NAMES or base.startswith(SERVER_AGENT_COMM_PREFIXES):
        return base, True
    if base in ("node", "bun", "deno"):
        try:
            acp = subprocess.run(
                [ps_bin, "-o", "args=", "-p", str(pid)],
                capture_output=True,
                text=True,
                timeout=5.0,
            )
        except Exception:
            return None, False
        if acp.returncode != 0:
            return None, False
        args_str = (acp.stdout or "").lower()
        if not args_str.strip():
            return None, False
        for tok in args_str.split():
            tbase = os.path.basename(tok.strip("\"'"))
            if tbase in SERVER_AGENT_COMM_NAMES:
                return f"{base}:{tbase}", True
            for label, markers in SERVER_AGENT_NODE_MARKERS:
                if any(m in tok for m in markers):
                    return f"{base}:{label}", True
    return None, True


def verify_peer_operator_terminal(peer_uid: int, peer_pid: int) -> tuple[bool, dict[str, Any]]:
    """
    Server-side fail-closed outside-operator-terminal verification using kernel-derived
    (peer_uid, peer_pid), matching Probe 03's full operator-terminal predicate:
      - peer_uid == os.getuid(), peer_pid > 1, ppid != 1
      - real controlling tty (not empty / ? / ?? / -)
      - server-side FD 0 & FD 1 TTY check via `/usr/sbin/lsof -a -p <peer_pid> -d 0,1 -Fn`
        matching `/dev/<peer_tty>` (fail-closed on error)
      - server-side env check via `ps ww -p <peer_pid>` (argv only) vs
        `ps eww -p <peer_pid>` (argv + OS env), extracting only the OS env suffix
        after argv, verifying `len(parsed_env_keys) >= 1` and ZERO
        AGENT_ENV_EXACT/AGENT_ENV_PREFIXES (fail-closed; NEVER logs raw `ps`
        output or non-agent env keys)
      - fail-closed ancestor walk to PID 1 with ZERO agent ancestors and at least one
        real interactive terminal host.
    """
    expected_uid = os.getuid()
    details: dict[str, Any] = {
        "peer_uid_matches": peer_uid == expected_uid,
        "peer_pid": peer_pid,
        "peer_ppid": None,
        "peer_tty": None,
        "has_real_tty": False,
        "fd0_matches_tty": False,
        "fd1_matches_tty": False,
        "env_inspected": False,
        "env_key_count": 0,
        "agent_env_keys": [],
        "ancestry_complete": False,
        "agent_ancestors": [],
        "terminal_hosts": [],
        "ancestor_comms": [],
        "error": None,
    }
    if peer_uid != expected_uid or peer_pid <= 1:
        details["error"] = "peer_uid mismatch or invalid peer_pid"
        return False, details

    ps_bin = shutil.which("ps") or "/bin/ps"
    try:
        cp = subprocess.run(
            [ps_bin, "-o", "ppid=,tty=,comm=", "-p", str(peer_pid)],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
    except Exception as exc:
        details["error"] = f"ps peer inspect exception: {exc}"
        return False, details
    if cp.returncode != 0:
        details["error"] = f"ps peer inspect rc={cp.returncode}"
        return False, details
    line = (cp.stdout or "").strip()
    if not line:
        details["error"] = "ps peer inspect empty output"
        return False, details
    parts = line.split(None, 2)
    if len(parts) < 3:
        details["error"] = "ps peer inspect unparseable output"
        return False, details
    try:
        peer_ppid = int(parts[0])
    except ValueError:
        details["error"] = "ps peer inspect non-integer ppid"
        return False, details
    peer_tty = parts[1].strip()
    peer_comm = parts[2].strip()
    if not peer_comm:
        details["error"] = "ps peer inspect empty comm"
        return False, details

    details["peer_ppid"] = peer_ppid
    details["peer_tty"] = peer_tty
    has_real_tty = peer_tty not in ("", "?", "??", "-")
    details["has_real_tty"] = has_real_tty

    # Server-side FD 0 & FD 1 TTY check via /usr/sbin/lsof (fail-closed)
    fd0_matches = False
    fd1_matches = False
    if has_real_tty:
        expected_tty_dev = peer_tty if peer_tty.startswith("/dev/") else f"/dev/{peer_tty}"
        fd_map, lsof_err = _lsof_fd_paths(peer_pid, "0,1")
        if lsof_err is not None:
            details["error"] = f"lsof fd 0,1 inspect failed: {lsof_err}"
            return False, details
        fd0_matches = expected_tty_dev in fd_map.get("0", [])
        fd1_matches = expected_tty_dev in fd_map.get("1", [])
    details["fd0_matches_tty"] = fd0_matches
    details["fd1_matches_tty"] = fd1_matches

    # Server-side env check via `ps ww -p <peer_pid>` (argv only) vs `ps eww -p <peer_pid>` (argv + OS env)
    # Fail closed; never treat assignment-shaped argv tokens (e.g. `mode=standard`) as OS env;
    # NEVER log raw `ps` output or non-agent env keys.
    try:
        ww_cp = subprocess.run(
            [ps_bin, "ww", "-p", str(peer_pid)],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
    except Exception as exc:
        details["error"] = f"ps ww inspect exception: {exc}"
        return False, details
    if ww_cp.returncode != 0:
        details["error"] = f"ps ww inspect rc={ww_cp.returncode}"
        return False, details
    ww_lines = (ww_cp.stdout or "").splitlines()
    if len(ww_lines) < 2:
        details["error"] = "ps ww inspect missing process line"
        return False, details
    no_env_parts = "\n".join(ww_lines[1:]).split(None, 4)
    if len(no_env_parts) < 5:
        details["error"] = "ps ww inspect unparseable process line"
        return False, details

    try:
        ecp = subprocess.run(
            [ps_bin, "eww", "-p", str(peer_pid)],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
    except Exception as exc:
        details["error"] = f"ps eww inspect exception: {exc}"
        return False, details
    if ecp.returncode != 0:
        details["error"] = f"ps eww inspect rc={ecp.returncode}"
        return False, details
    elines = (ecp.stdout or "").splitlines()
    if len(elines) < 2:
        details["error"] = "ps eww inspect missing process line"
        return False, details
    with_env_parts = "\n".join(elines[1:]).split(None, 4)
    if len(with_env_parts) < 5:
        details["error"] = "ps eww inspect unparseable process line"
        return False, details

    argv_only = no_env_parts[4]
    argv_plus_env = with_env_parts[4]
    if not argv_plus_env.startswith(argv_only):
        details["error"] = "ps eww command prefix does not match ps ww argv"
        return False, details
    raw_env_suffix = argv_plus_env[len(argv_only) :]
    if raw_env_suffix and not raw_env_suffix[0].isspace():
        details["error"] = "ps ww/eww argv boundary mismatch"
        return False, details
    env_suffix = raw_env_suffix.strip()
    parsed_env_keys = ENV_KEY_TOKEN_RE.findall(env_suffix)
    if not env_suffix or len(parsed_env_keys) == 0:
        details["env_inspected"] = False
        details["error"] = "peer environment unavailable or redacted"
        return False, details

    env_keys = set(parsed_env_keys)
    matched_agent_env = sorted(
        k
        for k in env_keys
        if k in AGENT_ENV_EXACT or any(k.startswith(p) for p in AGENT_ENV_PREFIXES)
    )
    details["env_inspected"] = True
    details["env_key_count"] = len(env_keys)
    details["agent_env_keys"] = matched_agent_env

    # Fail-closed ancestor walk to PID 1
    agent_ancestors: list[str] = []
    terminal_hosts: list[str] = []
    ancestor_comms: list[str] = []
    had_error = False

    peer_base = os.path.basename(peer_comm).lower().lstrip("-")
    peer_agent, peer_agent_ok = _match_agent_comm(ps_bin, peer_pid, peer_base)
    if not peer_agent_ok:
        details["error"] = f"ps args inspect failed for peer pid {peer_pid}"
        had_error = True
    elif peer_agent:
        agent_ancestors.append(peer_agent)

    seen = {peer_pid}
    cur = peer_ppid
    while not had_error and cur > 1 and cur not in seen:
        seen.add(cur)
        try:
            acp = subprocess.run(
                [ps_bin, "-o", "ppid=,comm=", "-p", str(cur)],
                capture_output=True,
                text=True,
                timeout=5.0,
            )
        except Exception as exc:
            details["error"] = f"ps ancestor inspect exception: {exc}"
            had_error = True
            break
        if acp.returncode != 0:
            details["error"] = f"ps ancestor inspect rc={acp.returncode}"
            had_error = True
            break
        aline = (acp.stdout or "").strip()
        if not aline:
            details["error"] = "ps ancestor inspect empty output"
            had_error = True
            break
        aparts = aline.split(None, 1)
        if len(aparts) < 2:
            details["error"] = "ps ancestor inspect unparseable output"
            had_error = True
            break
        try:
            next_ppid = int(aparts[0])
        except ValueError:
            details["error"] = "ps ancestor inspect non-integer ppid"
            had_error = True
            break
        acomm = aparts[1].strip()
        if not acomm:
            details["error"] = "ps ancestor inspect empty comm"
            had_error = True
            break
        base = os.path.basename(acomm).lower().lstrip("-")
        ancestor_comms.append(base)
        agent_tag, agent_ok = _match_agent_comm(ps_bin, cur, base)
        if not agent_ok:
            details["error"] = f"ps args inspect failed for pid {cur}"
            had_error = True
            break
        if agent_tag:
            agent_ancestors.append(agent_tag)
        if (
            base in INTERACTIVE_TERMINAL_HOSTS
            or base.startswith("tmux:")
            or base.startswith("cmux-")
        ):
            terminal_hosts.append(base)
        cur = next_ppid

    ancestry_complete = (not had_error) and cur == 1 and len(ancestor_comms) >= 1
    details["ancestry_complete"] = ancestry_complete
    details["agent_ancestors"] = agent_ancestors
    details["terminal_hosts"] = terminal_hosts
    details["ancestor_comms"] = ancestor_comms

    allowed = (
        peer_uid == expected_uid
        and peer_pid > 1
        and peer_ppid != 1
        and has_real_tty
        and fd0_matches
        and fd1_matches
        and details["env_inspected"]
        and len(matched_agent_env) == 0
        and ancestry_complete
        and len(agent_ancestors) == 0
        and len(terminal_hosts) > 0
    )
    return allowed, details


def _approve_join_from_non_operator_subproc(
    sock_path: str,
    operator_token: str,
    session_id: str,
    handle: str,
) -> dict[str, Any]:
    """
    Invoke `operator_approve_join` with a valid `operator_token` from a non-TTY,
    detached-session child process (stdin/stdout pipes, `start_new_session=True`)
    so the negative `ERR_NOT_OPERATOR_TERMINAL` test is deterministic regardless
    of whether the probe is launched by an agent or an interactive terminal.
    """
    helper = (
        "import json, sys\n"
        f"{ENDPOINT_VERIFY_SNIPPET}\n"
        "req = json.loads(sys.stdin.read())\n"
        "resp = uds_rpc(req['sock_path'], req['payload'])\n"
        "print(json.dumps(resp, separators=(',', ':')))\n"
    )
    payload = {
        "sock_path": sock_path,
        "payload": {
            "op": "operator_approve_join",
            "operator_token": operator_token,
            "session_id": session_id,
            "handle": handle,
        },
    }
    cp = subprocess.run(
        [sys.executable, "-B", "-c", helper],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=15.0,
        start_new_session=True,
        env=clean_operator_env(),
    )
    out = (cp.stdout or "").strip()
    if not out:
        raise RuntimeError(f"non-operator subproc failed rc={cp.returncode}: {scrub_text(cp.stderr)}")
    return json.loads(out.splitlines()[-1])


def _approve_join_from_outside_operator_terminal(
    broker: MockBrokerServer,
    session_id: str,
    handle: str,
    tmp_dir: Path,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """
    Execute a real `operator_approve_join` from an isolated disposable `tmux -L`
    outside operator terminal pane (genuine PTY on FD 0 & 1, clean operator env,
    zero agent ancestors). Mints a single-use, scope-bound `approval_code` via
    `broker.state.mint_approval_code(session_id, handle)` and passes ONLY that
    single-use `approval_code` (NEVER `broker.operator_token`!) via a 0600 file
    in `tmp_dir` (outside any workspace), deleted immediately in `finally:`, and
    kills the disposable `tmux -L` server in `finally:`.
    """
    sock_path = broker.sock_path
    approval_code = broker.state.mint_approval_code(session_id, handle)
    tag = secrets.token_hex(4)
    tmux_sock_name = f"cyrd04-op-{tag}"
    code_file = tmp_dir / f".op_code_{tag}"
    out_file = tmp_dir / f".op_out_{tag}.json"
    helper_py = tmp_dir / f".op_helper_{tag}.py"

    # Write 0600 single-use approval_code file atomically (open O_CREAT|O_EXCL|O_WRONLY mode 0600)
    fd = os.open(str(code_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, approval_code.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(code_file, 0o600)

    helper_py.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
{ENDPOINT_VERIFY_SNIPPET}
code_path = {str(code_file)!r}
out_path = {str(out_file)!r}
try:
    with open(code_path, "r", encoding="utf-8") as fh:
        code = fh.read().strip()
    resp = uds_rpc({sock_path!r}, {{
        "op": "operator_approve_join",
        "approval_code": code,
        "session_id": {session_id!r},
        "handle": {handle!r},
    }})
except Exception as exc:
    resp = {{"ok": False, "error": "ERR_OUTSIDE_OP_EXC", "detail": str(exc)}}
tmp_out = out_path + ".tmp"
with open(tmp_out, "w", encoding="utf-8") as fh:
    json.dump(resp, fh, separators=(",", ":"))
os.replace(tmp_out, out_path)
""",
        encoding="utf-8",
    )
    os.chmod(helper_py, 0o700)

    try:
        pane_cmd = f"{shlex.quote(sys.executable)} -B {shlex.quote(str(helper_py))}"
        start_cp = subprocess.run(
            [TMUX_BIN, "-f", "/dev/null", "-L", tmux_sock_name, "new-session", "-d", "-s", "op-term", pane_cmd],
            capture_output=True,
            text=True,
            timeout=15.0,
            env=clean_operator_env(),
        )
        if start_cp.returncode != 0:
            raise RuntimeError(
                f"disposable tmux -L {tmux_sock_name} failed rc={start_cp.returncode}: "
                f"{scrub_text(start_cp.stderr or start_cp.stdout)}"
            )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if out_file.is_file():
                return json.loads(out_file.read_text(encoding="utf-8"))
            time.sleep(0.05)
        raise RuntimeError(f"outside operator tmux pane did not produce response within {timeout}s")
    finally:
        subprocess.run(
            [TMUX_BIN, "-f", "/dev/null", "-L", tmux_sock_name, "kill-server"],
            capture_output=True,
            text=True,
            timeout=10.0,
            env=clean_operator_env(),
        )
        for p in (code_file, out_file, out_file.with_suffix(".json.tmp"), helper_py):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass


def is_pid_descendant_of(
    peer_pid: int,
    root_pid: int,
    *,
    stop_at_pid: int | None = None,
) -> bool:
    """Return True iff `peer_pid` equals `root_pid` or has `root_pid` in its live ancestry."""
    if peer_pid <= 1 or root_pid <= 1:
        return False
    if peer_pid == root_pid:
        return True
    chain = get_process_ancestry(peer_pid, max_hops=16, stop_at_pid=stop_at_pid)
    return any(anc_pid == root_pid for anc_pid, _ in chain)


# ---------------------------------------------------------------------------
# Requirement 6: Client-Side Broker Endpoint Verification
# ---------------------------------------------------------------------------

class BrokerEndpointError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def verify_broker_endpoint(sock_path: str) -> None:
    """
    Verify broker UDS endpoint security before connecting:
      - Parent directory must exist, not be a symlink (lstat + O_NOFOLLOW),
        be mode 0700, owned by os.getuid(), and match fstat(dir_fd) dev/ino.
      - Socket path itself must exist, not be a symlink, be a Unix socket,
        and be owned by os.getuid().
    """
    parent_dir = os.path.dirname(sock_path)
    if not parent_dir:
        raise BrokerEndpointError("ERR_BROKER_ENDPOINT_INVALID", "empty parent dir")

    try:
        dir_st = os.lstat(parent_dir)
    except OSError as exc:
        raise BrokerEndpointError("ERR_BROKER_ENDPOINT_MISSING_DIR", str(exc)) from exc

    if stat.S_ISLNK(dir_st.st_mode):
        raise BrokerEndpointError("ERR_BROKER_ENDPOINT_DIR_SYMLINK", "parent dir is symlink")
    if not stat.S_ISDIR(dir_st.st_mode):
        raise BrokerEndpointError("ERR_BROKER_ENDPOINT_NOT_DIR", "parent is not a directory")
    if dir_st.st_uid != os.getuid():
        raise BrokerEndpointError("ERR_BROKER_ENDPOINT_DIR_OWNER", "parent dir wrong owner")
    if stat.S_IMODE(dir_st.st_mode) != 0o700:
        raise BrokerEndpointError(
            "ERR_BROKER_ENDPOINT_BAD_MODE",
            f"parent dir mode {oct(stat.S_IMODE(dir_st.st_mode))} != 0o700",
        )

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(parent_dir, flags)
    except OSError as exc:
        raise BrokerEndpointError("ERR_BROKER_ENDPOINT_OPEN_NOFOLLOW", str(exc)) from exc
    try:
        fd_st = os.fstat(dir_fd)
        if (fd_st.st_dev, fd_st.st_ino) != (dir_st.st_dev, dir_st.st_ino):
            raise BrokerEndpointError("ERR_BROKER_ENDPOINT_TOCTOU", "parent dir changed")
        if fd_st.st_uid != os.getuid() or stat.S_IMODE(fd_st.st_mode) != 0o700:
            raise BrokerEndpointError("ERR_BROKER_ENDPOINT_BAD_MODE", "parent fstat mismatch")
    finally:
        os.close(dir_fd)

    try:
        sock_st = os.lstat(sock_path)
    except OSError as exc:
        raise BrokerEndpointError("ERR_BROKER_ENDPOINT_MISSING_SOCK", str(exc)) from exc

    if stat.S_ISLNK(sock_st.st_mode):
        raise BrokerEndpointError("ERR_BROKER_ENDPOINT_SYMLINK", "socket path is symlink")
    if not stat.S_ISSOCK(sock_st.st_mode):
        raise BrokerEndpointError("ERR_BROKER_ENDPOINT_NOT_SOCK", "path is not a Unix socket")
    if sock_st.st_uid != os.getuid():
        raise BrokerEndpointError("ERR_BROKER_ENDPOINT_SOCK_OWNER", "socket wrong owner")


def uds_rpc(sock_path: str, payload: dict[str, Any], timeout: float = 5.0) -> dict[str, Any]:
    """Verify broker endpoint, connect over AF_UNIX, and exchange one JSON line."""
    verify_broker_endpoint(sock_path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(sock_path)
        s.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
    if not raw:
        raise RuntimeError("empty response from mock broker")
    return json.loads(raw.splitlines()[0])


def run_client_endpoint_verification_suite() -> dict[str, Any]:
    """Empirically verify valid 0700 socket passes and symlink / 0755 paths are refused."""
    base = Path(os.path.realpath(tempfile.mkdtemp(prefix="cyrd04_ep_", dir="/tmp")))
    results: dict[str, Any] = {}
    server: socket.socket | None = None
    bad_mode_server: socket.socket | None = None
    try:
        # 1. Valid 0700 dir + real socket
        good_dir = base / "good"
        good_dir.mkdir(mode=0o700)
        os.chmod(good_dir, 0o700)
        good_sock = str(good_dir / "b.sock")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(good_sock)
        os.chmod(good_sock, 0o600)
        server.listen(1)
        verify_broker_endpoint(good_sock)
        results["valid_0700_socket"] = {"passed": True, "detail": "accepted valid 0700 dir + owned socket"}

        # 2. Symlinked socket path
        sym_sock = str(good_dir / "sym.sock")
        os.symlink(good_sock, sym_sock)
        try:
            verify_broker_endpoint(sym_sock)
            results["symlinked_socket_refused"] = {"passed": False, "detail": "unexpectedly accepted"}
        except BrokerEndpointError as exc:
            results["symlinked_socket_refused"] = {"passed": exc.code == "ERR_BROKER_ENDPOINT_SYMLINK", "detail": str(exc)}

        # 3. Symlinked parent directory
        sym_dir = base / "symdir"
        os.symlink(good_dir, sym_dir)
        try:
            verify_broker_endpoint(str(sym_dir / "b.sock"))
            results["symlinked_dir_refused"] = {"passed": False, "detail": "unexpectedly accepted"}
        except BrokerEndpointError as exc:
            results["symlinked_dir_refused"] = {"passed": exc.code == "ERR_BROKER_ENDPOINT_DIR_SYMLINK", "detail": str(exc)}

        # 4. Wrong-mode (0755) directory containing real socket
        bad_dir = base / "bad755"
        bad_dir.mkdir(mode=0o755)
        os.chmod(bad_dir, 0o755)
        bad_sock = str(bad_dir / "b.sock")
        bad_mode_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        bad_mode_server.bind(bad_sock)
        os.chmod(bad_sock, 0o600)
        bad_mode_server.listen(1)
        try:
            verify_broker_endpoint(bad_sock)
            results["mode_0755_dir_refused"] = {"passed": False, "detail": "unexpectedly accepted"}
        except BrokerEndpointError as exc:
            results["mode_0755_dir_refused"] = {"passed": exc.code == "ERR_BROKER_ENDPOINT_BAD_MODE", "detail": str(exc)}
    finally:
        if server is not None:
            server.close()
        if bad_mode_server is not None:
            bad_mode_server.close()
        shutil.rmtree(base, ignore_errors=True)

    results["all_passed"] = all(v["passed"] for k, v in results.items() if isinstance(v, dict))
    return results


# ---------------------------------------------------------------------------
# Authenticated Mock Broker UDS Server (Zero Unauthenticated Trust)
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class SessionRecord:
    session_id: str
    harness: str
    cwd: str
    active_attachment_id: str
    active_root_pid: int | None
    superseded_attachments: set[str] = dataclasses.field(default_factory=set)
    superseded_root_pids: set[int] = dataclasses.field(default_factory=set)
    joined_handle: str | None = None
    join_requested: bool = True
    reconnect_pending: bool = False
    expected_reconnect_pid: int | None = None


@dataclasses.dataclass
class NonceRecord:
    nonce: str
    session_id: str
    attachment_id: str
    root_pid: int
    tool_use_id: str
    command_sha256: str
    expires_at: float
    used: bool = False


class BrokerState:
    def __init__(
        self,
        operator_token: str | None = None,
        allowed_test_binaries: frozenset[str] = frozenset(),
    ) -> None:
        self.lock = threading.Lock()
        self.operator_token: str = operator_token or secrets.token_hex(32)
        self.allowed_test_binaries: frozenset[str] = frozenset(allowed_test_binaries)
        self.sessions: dict[str, SessionRecord] = {}
        self.pid_to_sid: dict[int, str] = {}
        self.nonces: dict[str, NonceRecord] = {}
        self.approval_codes: dict[str, dict[str, Any]] = {}
        self.seen_tool_use_ids: set[str] = set()
        self.audit_log: list[dict[str, Any]] = []

    def mint_approval_code(self, session_id: str, handle: str) -> str:
        """
        Mint a single-use random approval code strictly bound to
        `("operator_approve_join", session_id, handle)`. Never accepted by
        `reconnect_session` or `get_state`.
        """
        code = secrets.token_hex(32)
        with self.lock:
            self.approval_codes[code] = {
                "op": "operator_approve_join",
                "session_id": str(session_id).strip(),
                "handle": str(handle).strip(),
                "used": False,
            }
        return code

    def _check_operator_auth(self, req: dict[str, Any], peer_uid: int | None) -> dict[str, Any] | None:
        tok = req.get("operator_token")
        if (
            peer_uid != os.getuid()
            or not isinstance(tok, str)
            or not secrets.compare_digest(tok, self.operator_token)
        ):
            return {"ok": False, "error": "ERR_UNAUTHORIZED_OPERATOR"}
        return None

    def handle(self, req: dict[str, Any], peer_uid: int | None, peer_pid: int | None) -> dict[str, Any]:
        op = req.get("op")
        # Enforce kernel peer credentials on every connection
        if peer_uid != os.getuid() or peer_pid is None or peer_pid <= 1:
            resp = {
                "ok": False,
                "error": "ERR_INVALID_PEER_CRED",
                "peer_uid": peer_uid,
                "peer_pid": peer_pid,
            }
            with self.lock:
                self.audit_log.append({"op": op, **resp})
            return resp

        with self.lock:
            if op == "register_session":
                return self._register_session(req, peer_pid)
            if op == "operator_approve_join":
                return self._operator_approve_join(req, peer_uid, peer_pid)
            if op == "reconnect_session":
                auth_err = self._check_operator_auth(req, peer_uid)
                if auth_err is not None:
                    self.audit_log.append({"op": op, "peer_pid": peer_pid, **auth_err})
                    return auth_err
                return self._reconnect_session(req, peer_uid, peer_pid)
            if op == "mint_tool_nonce":
                return self._mint_tool_nonce(req, peer_pid)
            if op == "send_with_nonce":
                return self._send_with_nonce(req, peer_pid)
            if op == "send_from_hook":
                return self._send_from_hook(req, peer_pid)
            if op == "get_state":
                auth_err = self._check_operator_auth(req, peer_uid)
                if auth_err is not None:
                    self.audit_log.append({"op": op, "peer_pid": peer_pid, **auth_err})
                    return auth_err
                return {
                    "ok": True,
                    "sessions": {
                        sid: {
                            "harness": s.harness,
                            "active_attachment_id": s.active_attachment_id,
                            "active_root_pid": s.active_root_pid,
                            "superseded_attachments": sorted(s.superseded_attachments),
                            "superseded_root_pids": sorted(s.superseded_root_pids),
                            "joined_handle": s.joined_handle,
                            "join_requested": s.join_requested,
                            "reconnect_pending": s.reconnect_pending,
                            "expected_reconnect_pid": s.expected_reconnect_pid,
                        }
                        for sid, s in self.sessions.items()
                    },
                }
            return {"ok": False, "error": "ERR_UNKNOWN_OP", "op": op}

    def _register_session(self, req: dict[str, Any], peer_pid: int) -> dict[str, Any]:
        sid = str(req.get("session_id") or "").strip()
        harness = str(req.get("harness") or "").strip().lower()
        cwd = str(req.get("cwd") or "")
        if not sid:
            return {"ok": False, "error": "ERR_MISSING_SESSION_ID"}

        verified_root_pid = resolve_harness_root_pid(
            peer_pid,
            harness,
            allowed_test_binaries=self.allowed_test_binaries,
        )
        if verified_root_pid is None:
            resp = {
                "ok": False,
                "error": "ERR_UNVERIFIED_CALLER_PID",
                "session_id": sid,
                "harness": harness,
                "peer_pid": peer_pid,
            }
            self.audit_log.append({"op": "register_session", **resp})
            return resp

        bound_sid = self.pid_to_sid.get(verified_root_pid)
        if bound_sid is not None and bound_sid != sid:
            resp = {
                "ok": False,
                "error": "ERR_ROOT_PID_BOUND_TO_OTHER_SESSION",
                "session_id": sid,
                "bound_session_id": bound_sid,
                "root_pid": verified_root_pid,
            }
            self.audit_log.append({"op": "register_session", "peer_pid": peer_pid, **resp})
            return resp

        existing = self.sessions.get(sid)
        if existing is not None:
            # Immutable rec.harness: a process of another harness can NEVER register or reclaim this session
            if existing.harness != harness:
                resp = {
                    "ok": False,
                    "error": "ERR_HARNESS_MISMATCH",
                    "session_id": sid,
                    "expected_harness": existing.harness,
                    "presented_harness": harness,
                    "root_pid": verified_root_pid,
                }
                self.audit_log.append({"op": "register_session", "peer_pid": peer_pid, **resp})
                return resp

            if existing.active_root_pid is not None and existing.active_root_pid == verified_root_pid:
                resp = {
                    "ok": True,
                    "session_id": sid,
                    "attachment_id": existing.active_attachment_id,
                    "root_pid": verified_root_pid,
                    "joined_handle": existing.joined_handle,
                    "already_registered": True,
                }
                self.audit_log.append({"op": "register_session", "peer_pid": peer_pid, **resp})
                return resp

            if verified_root_pid in existing.superseded_root_pids:
                resp = {
                    "ok": False,
                    "error": "ERR_STALE_ATTACHMENT",
                    "session_id": sid,
                    "root_pid": verified_root_pid,
                    "active_root_pid": existing.active_root_pid,
                }
                self.audit_log.append({"op": "register_session", "peer_pid": peer_pid, **resp})
                return resp

            if existing.reconnect_pending:
                # Require exact expected_reconnect_pid match; never let an attacker consume the slot!
                if existing.expected_reconnect_pid != verified_root_pid:
                    resp = {
                        "ok": False,
                        "error": "ERR_RECONNECT_PID_MISMATCH",
                        "session_id": sid,
                        "root_pid": verified_root_pid,
                        "expected_reconnect_pid": existing.expected_reconnect_pid,
                    }
                    self.audit_log.append({"op": "register_session", "peer_pid": peer_pid, **resp})
                    return resp

                # Authorized operator reconnect slot matched exact expected PID: consume & bind
                old_att = existing.active_attachment_id
                existing.superseded_attachments.add(old_att)
                new_att = f"att_{secrets.token_hex(6)}"
                existing.active_attachment_id = new_att
                existing.active_root_pid = verified_root_pid
                existing.reconnect_pending = False
                existing.expected_reconnect_pid = None
                self.pid_to_sid[verified_root_pid] = sid
                resp = {
                    "ok": True,
                    "session_id": sid,
                    "attachment_id": new_att,
                    "root_pid": verified_root_pid,
                    "joined_handle": existing.joined_handle,
                    "rotated": True,
                    "old_attachment_id": old_att,
                }
                self.audit_log.append({"op": "register_session", "peer_pid": peer_pid, **resp})
                return resp

            # Unbound process attempting silent takeover without authenticated operator reconnect
            resp = {
                "ok": False,
                "error": "ERR_SESSION_TAKEOVER_UNAUTHORIZED",
                "session_id": sid,
                "root_pid": verified_root_pid,
                "active_root_pid": existing.active_root_pid,
            }
            self.audit_log.append({"op": "register_session", "peer_pid": peer_pid, **resp})
            return resp

        att_id = f"att_{secrets.token_hex(6)}"
        rec = SessionRecord(
            session_id=sid,
            harness=harness,
            cwd=cwd,
            active_attachment_id=att_id,
            active_root_pid=verified_root_pid,
            join_requested=True,
        )
        self.sessions[sid] = rec
        self.pid_to_sid[verified_root_pid] = sid
        resp = {
            "ok": True,
            "session_id": sid,
            "attachment_id": att_id,
            "root_pid": verified_root_pid,
            "joined_handle": None,
            "already_registered": False,
        }
        self.audit_log.append({"op": "register_session", "peer_pid": peer_pid, **resp})
        return resp

    def _operator_approve_join(self, req: dict[str, Any], peer_uid: int, peer_pid: int) -> dict[str, Any]:
        sid = str(req.get("session_id") or "").strip()
        handle = str(req.get("handle") or "").strip()

        tok = req.get("operator_token")
        code = req.get("approval_code")
        authed_by_token = (
            peer_uid == os.getuid()
            and isinstance(tok, str)
            and secrets.compare_digest(tok, self.operator_token)
        )
        matched_code_entry: dict[str, Any] | None = None
        if not authed_by_token and peer_uid == os.getuid() and isinstance(code, str) and code:
            for stored_code, entry in self.approval_codes.items():
                if secrets.compare_digest(code, stored_code):
                    if (
                        entry.get("used") is False
                        and entry.get("op") == "operator_approve_join"
                        and entry.get("session_id") == sid
                        and entry.get("handle") == handle
                    ):
                        matched_code_entry = entry
                    break

        if not authed_by_token and matched_code_entry is None:
            resp = {"ok": False, "error": "ERR_UNAUTHORIZED_OPERATOR"}
            self.audit_log.append({"op": "operator_approve_join", "peer_pid": peer_pid, **resp})
            return resp

        term_ok, term_details = verify_peer_operator_terminal(peer_uid, peer_pid)
        if not term_ok:
            resp = {
                "ok": False,
                "error": "ERR_NOT_OPERATOR_TERMINAL",
                "peer_pid": peer_pid,
                "terminal_check": term_details,
            }
            self.audit_log.append({"op": "operator_approve_join", **resp})
            return resp

        if matched_code_entry is not None:
            matched_code_entry["used"] = True

        rec = self.sessions.get(sid)
        if rec is None:
            return {"ok": False, "error": "ERR_UNKNOWN_SESSION", "session_id": sid}
        rec.joined_handle = handle
        resp = {
            "ok": True,
            "session_id": sid,
            "handle": handle,
            "attachment_id": rec.active_attachment_id,
            "root_pid": rec.active_root_pid,
            "terminal_hosts": term_details.get("terminal_hosts", []),
            "auth_kind": "operator_token" if authed_by_token else "approval_code",
        }
        self.audit_log.append({"op": "operator_approve_join", "peer_pid": peer_pid, **resp})
        return resp

    def _authorize_reconnect_locked(
        self,
        session_id: str,
        expected_root_pid: Any,
        *,
        audit_peer_pid: int | None = None,
        via: str = "uds",
    ) -> dict[str, Any]:
        sid = str(session_id or "").strip()
        if (
            not isinstance(expected_root_pid, int)
            or isinstance(expected_root_pid, bool)
            or expected_root_pid <= 1
        ):
            resp = {
                "ok": False,
                "error": "ERR_MISSING_EXPECTED_RECONNECT_PID",
                "session_id": sid,
            }
            self.audit_log.append({"op": "reconnect_session", "via": via, "peer_pid": audit_peer_pid, **resp})
            return resp

        rec = self.sessions.get(sid)
        if rec is None:
            return {"ok": False, "error": "ERR_UNKNOWN_SESSION", "session_id": sid}
        if rec.reconnect_pending:
            resp = {
                "ok": False,
                "error": "ERR_RECONNECT_ALREADY_PENDING",
                "session_id": sid,
                "expected_reconnect_pid": rec.expected_reconnect_pid,
            }
            self.audit_log.append({"op": "reconnect_session", "via": via, "peer_pid": audit_peer_pid, **resp})
            return resp

        old_att = rec.active_attachment_id
        old_pid = rec.active_root_pid
        new_att = f"att_{secrets.token_hex(6)}"
        rec.superseded_attachments.add(old_att)
        if old_pid is not None:
            rec.superseded_root_pids.add(old_pid)
        rec.active_attachment_id = new_att
        rec.active_root_pid = None
        rec.reconnect_pending = True
        rec.expected_reconnect_pid = expected_root_pid
        resp = {
            "ok": True,
            "session_id": sid,
            "old_attachment_id": old_att,
            "new_attachment_id": new_att,
            "old_root_pid": old_pid,
            "expected_reconnect_pid": expected_root_pid,
            "reconnect_pending": True,
        }
        self.audit_log.append({"op": "reconnect_session", "via": via, "peer_pid": audit_peer_pid, **resp})
        return resp

    def authorize_reconnect_internal(self, session_id: str, expected_root_pid: Any) -> dict[str, Any]:
        """
        Private in-process reconnect authorization for the probe harness's
        `_spawn_with_pid_gate` callback. NEVER exposed over UDS without
        operator-terminal verification.
        """
        with self.lock:
            return self._authorize_reconnect_locked(
                session_id,
                expected_root_pid,
                audit_peer_pid=os.getpid(),
                via="in_process_gate",
            )

    def _reconnect_session(self, req: dict[str, Any], peer_uid: int, peer_pid: int) -> dict[str, Any]:
        term_ok, term_details = verify_peer_operator_terminal(peer_uid, peer_pid)
        if not term_ok:
            resp = {
                "ok": False,
                "error": "ERR_NOT_OPERATOR_TERMINAL",
                "peer_pid": peer_pid,
                "terminal_check": term_details,
            }
            self.audit_log.append({"op": "reconnect_session", **resp})
            return resp
        return self._authorize_reconnect_locked(
            str(req.get("session_id") or "").strip(),
            req.get("expected_root_pid"),
            audit_peer_pid=peer_pid,
            via="uds",
        )

    def _mint_tool_nonce(self, req: dict[str, Any], peer_pid: int) -> dict[str, Any]:
        sid = str(req.get("session_id") or "").strip()
        if not sid:
            return {"ok": False, "error": "ERR_MISSING_SESSION_ID"}
        rec = self.sessions.get(sid)
        if rec is None:
            return {"ok": False, "error": "ERR_UNKNOWN_SESSION", "session_id": sid}

        verified_root_pid = resolve_harness_root_pid(
            peer_pid,
            "claude",
            allowed_test_binaries=self.allowed_test_binaries,
        )
        if verified_root_pid is None:
            resp = {
                "ok": False,
                "error": "ERR_UNVERIFIED_CALLER_PID",
                "session_id": sid,
                "peer_pid": peer_pid,
            }
            self.audit_log.append({"op": "mint_tool_nonce", **resp})
            return resp

        if verified_root_pid in rec.superseded_root_pids:
            resp = {
                "ok": False,
                "error": "ERR_STALE_ATTACHMENT",
                "session_id": sid,
                "root_pid": verified_root_pid,
                "active_root_pid": rec.active_root_pid,
            }
            self.audit_log.append({"op": "mint_tool_nonce", "peer_pid": peer_pid, **resp})
            return resp

        if verified_root_pid != rec.active_root_pid:
            resp = {
                "ok": False,
                "error": "ERR_PEER_PID_MISMATCH",
                "session_id": sid,
                "root_pid": verified_root_pid,
                "active_root_pid": rec.active_root_pid,
            }
            self.audit_log.append({"op": "mint_tool_nonce", "peer_pid": peer_pid, **resp})
            return resp

        tool_use_id = str(req.get("tool_use_id") or "").strip()
        if not tool_use_id:
            return {"ok": False, "error": "ERR_MISSING_TOOL_USE_ID"}
        tid_key = f"claude:{sid}:{tool_use_id}"
        if tid_key in self.seen_tool_use_ids:
            resp = {
                "ok": False,
                "error": "ERR_REPLAYED_TOOL_USE_ID",
                "session_id": sid,
                "tool_use_id": tool_use_id,
            }
            self.audit_log.append({"op": "mint_tool_nonce", "peer_pid": peer_pid, **resp})
            return resp

        command_sha256 = str(req.get("command_sha256") or "").strip().lower()
        if len(command_sha256) != 64 or not all(c in "0123456789abcdef" for c in command_sha256):
            return {"ok": False, "error": "ERR_MISSING_COMMAND_HASH"}

        try:
            ttl = float(req.get("ttl_seconds", 30.0))
        except (TypeError, ValueError):
            ttl = 30.0
        ttl = max(0.01, min(ttl, MAX_NONCE_TTL_SECONDS))
        expires_at = time.monotonic() + ttl

        self.seen_tool_use_ids.add(tid_key)
        nonce = secrets.token_hex(16)
        self.nonces[nonce] = NonceRecord(
            nonce=nonce,
            session_id=sid,
            attachment_id=rec.active_attachment_id,
            root_pid=rec.active_root_pid,
            tool_use_id=tool_use_id,
            command_sha256=command_sha256,
            expires_at=expires_at,
            used=False,
        )
        return {
            "ok": True,
            "nonce": nonce,
            "session_id": sid,
            "attachment_id": rec.active_attachment_id,
            "root_pid": rec.active_root_pid,
            "expires_in": ttl,
        }

    def _authorize_send(
        self,
        *,
        verified_sid: str,
        presented_att: str,
        presented_root_pid: int,
        claimed_from: str | None,
        claimed_sid: str | None,
        to_handle: str,
        body: str,
        route: str,
        peer_pid: int,
    ) -> dict[str, Any]:
        rec = self.sessions.get(verified_sid)
        if rec is None:
            resp = {
                "ok": False,
                "error": "ERR_UNJOINED_OR_IMPERSONATION",
                "verified_session_id": verified_sid,
                "claimed_from": claimed_from,
                "claimed_session_id": claimed_sid,
                "route": route,
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        if (
            presented_att != rec.active_attachment_id
            or presented_root_pid in rec.superseded_root_pids
            or presented_root_pid != rec.active_root_pid
        ):
            resp = {
                "ok": False,
                "error": "ERR_STALE_ATTACHMENT",
                "verified_session_id": verified_sid,
                "presented_attachment_id": presented_att,
                "active_attachment_id": rec.active_attachment_id,
                "presented_root_pid": presented_root_pid,
                "active_root_pid": rec.active_root_pid,
                "route": route,
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        # Never trust claimed_from or claimed_session_id; derive sender strictly from verified_sid
        if not rec.joined_handle:
            resp = {
                "ok": False,
                "error": "ERR_UNJOINED_OR_IMPERSONATION",
                "verified_session_id": verified_sid,
                "attachment_id": presented_att,
                "claimed_from": claimed_from,
                "claimed_session_id": claimed_sid,
                "route": route,
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        if claimed_from and claimed_from != rec.joined_handle:
            resp = {
                "ok": False,
                "error": "ERR_UNJOINED_OR_IMPERSONATION",
                "verified_session_id": verified_sid,
                "bound_handle": rec.joined_handle,
                "claimed_from": claimed_from,
                "route": route,
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        resp = {
            "ok": True,
            "sender": rec.joined_handle,
            "verified_session_id": verified_sid,
            "attachment_id": presented_att,
            "root_pid": presented_root_pid,
            "to": to_handle,
            "body": body,
            "route": route,
        }
        self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
        return resp

    def _send_with_nonce(self, req: dict[str, Any], peer_pid: int) -> dict[str, Any]:
        nonce = str(req.get("nonce") or "")
        nrec = self.nonces.get(nonce)
        if nrec is None or nrec.used:
            resp = {
                "ok": False,
                "error": "ERR_INVALID_OR_REPLAYED_NONCE",
                "route": "uds",
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        if time.monotonic() > nrec.expires_at:
            nrec.used = True
            resp = {
                "ok": False,
                "error": "ERR_NONCE_EXPIRED",
                "verified_session_id": nrec.session_id,
                "route": "uds",
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        if not is_pid_descendant_of(peer_pid, nrec.root_pid):
            resp = {
                "ok": False,
                "error": "ERR_PEER_PID_MISMATCH",
                "verified_session_id": nrec.session_id,
                "expected_root_pid": nrec.root_pid,
                "peer_pid": peer_pid,
                "route": "uds",
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        to_handle = str(req.get("to") or "")
        body = str(req.get("body") or "")
        expected_hash = compute_send_command_sha256(to_handle, body)
        if not secrets.compare_digest(expected_hash, nrec.command_sha256):
            nrec.used = True
            resp = {
                "ok": False,
                "error": "ERR_COMMAND_HASH_MISMATCH",
                "verified_session_id": nrec.session_id,
                "route": "uds",
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        # Consume single-use nonce atomically under self.lock
        nrec.used = True
        return self._authorize_send(
            verified_sid=nrec.session_id,
            presented_att=nrec.attachment_id,
            presented_root_pid=nrec.root_pid,
            claimed_from=req.get("claimed_from"),
            claimed_sid=req.get("claimed_session_id"),
            to_handle=to_handle,
            body=body,
            route="uds",
            peer_pid=peer_pid,
        )

    def _send_from_hook(self, req: dict[str, Any], peer_pid: int) -> dict[str, Any]:
        sid = str(req.get("session_id") or "").strip()
        if not sid:
            return {"ok": False, "error": "ERR_MISSING_SESSION_ID", "route": "pretool-hook-uds"}

        presented_att = str(req.get("attachment_id") or "").strip()
        if not presented_att:
            resp = {
                "ok": False,
                "error": "ERR_MISSING_ATTACHMENT_ID",
                "verified_session_id": sid,
                "route": "pretool-hook-uds",
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        tool_use_id = str(req.get("tool_use_id") or "").strip()
        if not tool_use_id:
            resp = {
                "ok": False,
                "error": "ERR_MISSING_TOOL_USE_ID",
                "verified_session_id": sid,
                "route": "pretool-hook-uds",
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        rec = self.sessions.get(sid)
        if rec is None:
            resp = {
                "ok": False,
                "error": "ERR_UNJOINED_OR_IMPERSONATION",
                "verified_session_id": sid,
                "route": "pretool-hook-uds",
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        verified_root_pid = resolve_harness_root_pid(
            peer_pid,
            "codex",
            allowed_test_binaries=self.allowed_test_binaries,
        )
        if verified_root_pid is not None and verified_root_pid in rec.superseded_root_pids:
            resp = {
                "ok": False,
                "error": "ERR_STALE_ATTACHMENT",
                "verified_session_id": sid,
                "presented_root_pid": verified_root_pid,
                "active_root_pid": rec.active_root_pid,
                "route": "pretool-hook-uds",
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        if verified_root_pid is None or verified_root_pid != rec.active_root_pid:
            resp = {
                "ok": False,
                "error": "ERR_PEER_PID_MISMATCH",
                "verified_session_id": sid,
                "verified_root_pid": verified_root_pid,
                "active_root_pid": rec.active_root_pid,
                "peer_pid": peer_pid,
                "route": "pretool-hook-uds",
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp

        tid_key = f"codex:{sid}:{tool_use_id}"
        if tid_key in self.seen_tool_use_ids:
            resp = {
                "ok": False,
                "error": "ERR_REPLAYED_TOOL_USE_ID",
                "verified_session_id": sid,
                "tool_use_id": tool_use_id,
                "route": "pretool-hook-uds",
            }
            self.audit_log.append({"op": "send", "peer_pid": peer_pid, **resp})
            return resp
        self.seen_tool_use_ids.add(tid_key)

        return self._authorize_send(
            verified_sid=sid,
            presented_att=presented_att,
            presented_root_pid=verified_root_pid,
            claimed_from=req.get("claimed_from"),
            claimed_sid=req.get("claimed_session_id"),
            to_handle=str(req.get("to") or ""),
            body=str(req.get("body") or ""),
            route="pretool-hook-uds",
            peer_pid=peer_pid,
        )


class _ThreadingUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


class MockBrokerServer:
    def __init__(self, *, allowed_test_binaries: frozenset[str] = frozenset()) -> None:
        # Use /private/tmp realpath so Seatbelt allowUnixSockets & O_NOFOLLOW agree cleanly
        self.sock_dir = os.path.realpath(tempfile.mkdtemp(prefix="cyrd04_", dir="/tmp"))
        os.chmod(self.sock_dir, 0o700)
        self.sock_path = os.path.join(self.sock_dir, "b.sock")
        assert len(self.sock_path.encode("utf-8")) < 100, f"sun_path too long: {self.sock_path}"
        # 256-bit operator_token kept ONLY in memory (never written to workspace or hooks)
        self.operator_token = secrets.token_hex(32)
        self.state = BrokerState(
            operator_token=self.operator_token,
            allowed_test_binaries=allowed_test_binaries,
        )
        state = self.state

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                peer_uid: int | None = None
                peer_pid: int | None = None
                try:
                    raw_cred = self.connection.getsockopt(SOL_LOCAL, LOCAL_PEERCRED, 76)
                    if len(raw_cred) >= 8:
                        _cr_version, cr_uid = struct.unpack("II", raw_cred[:8])
                        peer_uid = int(cr_uid)
                except OSError:
                    peer_uid = None
                try:
                    raw_pid = self.connection.getsockopt(SOL_LOCAL, LOCAL_PEERPID, 4)
                    if len(raw_pid) == 4:
                        peer_pid = int(struct.unpack("i", raw_pid)[0])
                except OSError:
                    peer_pid = None

                line = self.rfile.readline()
                if not line:
                    return
                try:
                    req = json.loads(line.decode("utf-8"))
                except Exception as exc:
                    resp = {"ok": False, "error": "ERR_BAD_JSON", "detail": str(exc)}
                else:
                    resp = state.handle(req, peer_uid, peer_pid)
                self.wfile.write((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
                self.wfile.flush()

        self._server = _ThreadingUnixServer(self.sock_path, Handler)
        os.chmod(self.sock_path, 0o600)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        shutil.rmtree(self.sock_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Adversarial Broker Security Verification Suite (Real OS PIDs + Real Broker)
# ---------------------------------------------------------------------------

class _MockHarnessProc:
    """
    Spawn a real OS child process whose executable comm matches `harness_name`
    (via symlink to /bin/sh without exec optimization) or a plain Python process
    (`harness_name=None`) so MockBrokerServer verifies genuine kernel LOCAL_PEERCRED
    and LOCAL_PEERPID ancestry without any test bypass.
    """

    def __init__(self, work_dir: Path, harness_name: str | None, worker_script: Path) -> None:
        if harness_name is not None:
            link = work_dir / harness_name
            if not link.exists():
                os.symlink("/bin/sh", link)
            # Trailing `; true` keeps the symlinked /bin/sh alive as the parent root process
            cmd = [
                str(link),
                "-c",
                f"{shlex.quote(sys.executable)} -u {shlex.quote(str(worker_script))}; true",
            ]
        else:
            cmd = [sys.executable, "-u", str(worker_script)]

        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=clean_child_env(),
        )
        assert self.proc.stdout is not None
        ready = self.proc.stdout.readline()
        if not ready.strip():
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"_MockHarnessProc({harness_name}) failed to start: {err}")
        self.info = json.loads(ready)
        self.root_pid = self.proc.pid

    def rpc(self, sock_path: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        line = json.dumps({"sock_path": sock_path, "payload": payload}, separators=(",", ":"))
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        resp_line = self.proc.stdout.readline()
        if not resp_line:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"_MockHarnessProc exited unexpectedly: {err}")
        return json.loads(resp_line)

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            try:
                self.proc.kill()
                self.proc.wait(timeout=2)
            except Exception:
                pass


def run_adversarial_broker_security_suite() -> dict[str, Any]:
    """
    Exercise every speaking-session auth & broker hardening invariant against
    a real MockBrokerServer with real OS child processes (real LOCAL_PEERCRED
    and LOCAL_PEERPID). Zero test backdoors.
    """
    work_dir = Path(os.path.realpath(tempfile.mkdtemp(prefix="cyrd04_adv_", dir="/tmp")))
    os.chmod(work_dir, 0o700)
    allowed_bins = frozenset({
        str(work_dir / "claude"),
        str(work_dir / "codex"),
    })
    broker = MockBrokerServer(allowed_test_binaries=allowed_bins)
    broker.start()
    procs: list[_MockHarnessProc] = []
    results: dict[str, Any] = {}

    worker_script = work_dir / "rpc_worker.py"
    worker_script.write_text(
        f"""#!/usr/bin/env python3
import sys
{ENDPOINT_VERIFY_SNIPPET}
print(json.dumps({{"pid": os.getpid(), "ppid": os.getppid()}}), flush=True)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    try:
        resp = uds_rpc(req["sock_path"], req["payload"])
    except Exception as exc:
        resp = {{"ok": False, "error": "ERR_WORKER_EXC", "detail": str(exc)}}
    print(json.dumps(resp, separators=(",", ":")), flush=True)
""",
        encoding="utf-8",
    )
    os.chmod(worker_script, 0o755)

    try:
        p_rogue = _MockHarnessProc(work_dir, None, worker_script)
        p_cl1 = _MockHarnessProc(work_dir, "claude", worker_script)
        p_cl2 = _MockHarnessProc(work_dir, "claude", worker_script)
        p_cx1 = _MockHarnessProc(work_dir, "codex", worker_script)
        p_cx2 = _MockHarnessProc(work_dir, "codex", worker_script)
        procs.extend([p_rogue, p_cl1, p_cl2, p_cx1, p_cx2])

        sock = broker.sock_path
        op_tok = broker.operator_token

        # 1. Unauthenticated operator control rejected AND non-operator process WITH valid token rejected
        r_op_missing = uds_rpc(sock, {"op": "operator_approve_join", "session_id": "s1", "handle": "@alpha"})
        r_op_wrong = uds_rpc(
            sock,
            {"op": "operator_approve_join", "operator_token": "0" * 64, "session_id": "s1", "handle": "@alpha"},
        )
        r_state_unauth = uds_rpc(sock, {"op": "get_state"})
        r_reconn_unauth = uds_rpc(sock, {"op": "reconnect_session", "session_id": "s1", "expected_root_pid": 99999})
        r_op_non_term_rogue = p_rogue.rpc(
            sock,
            {"op": "operator_approve_join", "operator_token": op_tok, "session_id": "s1", "handle": "@alpha"},
        )
        # Also verify direct probe process call when probe itself is non-operator
        probe_is_op, _ = verify_peer_operator_terminal(os.getuid(), os.getpid())
        if not probe_is_op:
            r_op_non_term_direct = uds_rpc(
                sock,
                {"op": "operator_approve_join", "operator_token": op_tok, "session_id": "s1", "handle": "@alpha"},
            )
            direct_non_op_ok = (
                r_op_non_term_direct.get("ok") is False
                and r_op_non_term_direct.get("error") == "ERR_NOT_OPERATOR_TERMINAL"
            )
        else:
            r_op_non_term_direct = _approve_join_from_non_operator_subproc(sock, op_tok, "s1", "@alpha")
            direct_non_op_ok = (
                r_op_non_term_direct.get("ok") is False
                and r_op_non_term_direct.get("error") == "ERR_NOT_OPERATOR_TERMINAL"
            )
        results["1_unauthenticated_operator_rejected"] = {
            "passed": (
                all(
                    r.get("ok") is False and r.get("error") == "ERR_UNAUTHORIZED_OPERATOR"
                    for r in (r_op_missing, r_op_wrong, r_state_unauth, r_reconn_unauth)
                )
                and r_op_non_term_rogue.get("ok") is False
                and r_op_non_term_rogue.get("error") == "ERR_NOT_OPERATOR_TERMINAL"
                and direct_non_op_ok
            ),
            "errors": [
                r.get("error")
                for r in (
                    r_op_missing,
                    r_op_wrong,
                    r_state_unauth,
                    r_reconn_unauth,
                    r_op_non_term_rogue,
                    r_op_non_term_direct,
                )
            ],
        }

        # 2. Unrelated OS process calling register_session rejected
        r_reg_rogue_cl = p_rogue.rpc(sock, {"op": "register_session", "session_id": "sid_rogue", "harness": "claude"})
        r_reg_rogue_cx = p_rogue.rpc(sock, {"op": "register_session", "session_id": "sid_rogue", "harness": "codex"})
        r_reg_driver = uds_rpc(sock, {"op": "register_session", "session_id": "sid_driver", "harness": "claude"})
        results["2_unverified_caller_pid_register_rejected"] = {
            "passed": all(
                r.get("ok") is False and r.get("error") == "ERR_UNVERIFIED_CALLER_PID"
                for r in (r_reg_rogue_cl, r_reg_rogue_cx, r_reg_driver)
            ),
            "errors": [r.get("error") for r in (r_reg_rogue_cl, r_reg_rogue_cx, r_reg_driver)],
        }

        # Setup legitimate Claude (p_cl1) & Codex (p_cx1) sessions, approved via real isolated tmux -L outside operator terminal
        reg_cl1 = p_cl1.rpc(sock, {"op": "register_session", "session_id": "sid_cl", "harness": "claude"})
        att_cl1 = reg_cl1.get("attachment_id", "")
        appr_cl = _approve_join_from_outside_operator_terminal(broker, "sid_cl", "@alpha", work_dir)

        reg_cx1 = p_cx1.rpc(sock, {"op": "register_session", "session_id": "sid_cx", "harness": "codex"})
        att_cx1 = reg_cx1.get("attachment_id", "")
        appr_cx = _approve_join_from_outside_operator_terminal(broker, "sid_cx", "@beta", work_dir)
        setup_ok = bool(reg_cl1.get("ok") and appr_cl.get("ok") and reg_cx1.get("ok") and appr_cx.get("ok"))

        # 3. Root PID bound to one session cannot hijack/register another session
        r_hijack = p_cl1.rpc(sock, {"op": "register_session", "session_id": "sid_other", "harness": "claude"})
        results["3_root_pid_cross_session_hijack_rejected"] = {
            "passed": setup_ok and r_hijack.get("ok") is False and r_hijack.get("error") == "ERR_ROOT_PID_BOUND_TO_OTHER_SESSION",
            "error": r_hijack.get("error"),
        }

        # 4. Unrelated OS process calling send_from_hook with live sid_cx + att_cx1 rejected
        r_rogue_hook = p_rogue.rpc(
            sock,
            {
                "op": "send_from_hook",
                "session_id": "sid_cx",
                "attachment_id": att_cx1,
                "tool_use_id": "tu-rogue-1",
                "to": "@peer",
                "body": "hijack",
            },
        )
        r_sibling_hook = p_cx2.rpc(
            sock,
            {
                "op": "send_from_hook",
                "session_id": "sid_cx",
                "attachment_id": att_cx1,
                "tool_use_id": "tu-sib-1",
                "to": "@peer",
                "body": "sibling hijack",
            },
        )
        results["4_unrelated_pid_send_from_hook_rejected"] = {
            "passed": (
                r_rogue_hook.get("ok") is False
                and r_rogue_hook.get("error") == "ERR_PEER_PID_MISMATCH"
                and r_sibling_hook.get("ok") is False
                and r_sibling_hook.get("error") == "ERR_PEER_PID_MISMATCH"
            ),
            "errors": [r_rogue_hook.get("error"), r_sibling_hook.get("error")],
        }

        # 5. send_from_hook with omitted/empty attachment_id rejected (never defaults to active_attachment_id)
        r_missing_att_cx = p_cx1.rpc(
            sock,
            {
                "op": "send_from_hook",
                "session_id": "sid_cx",
                "tool_use_id": "tu-missing-att",
                "to": "@peer",
                "body": "no att",
            },
        )
        r_missing_att_rogue = p_rogue.rpc(
            sock,
            {
                "op": "send_from_hook",
                "session_id": "sid_cx",
                "tool_use_id": "tu-missing-att-2",
                "to": "@peer",
                "body": "no att",
            },
        )
        results["5_missing_attachment_id_rejected"] = {
            "passed": (
                r_missing_att_cx.get("ok") is False
                and r_missing_att_cx.get("error") == "ERR_MISSING_ATTACHMENT_ID"
                and r_missing_att_rogue.get("ok") is False
                and r_missing_att_rogue.get("error") == "ERR_MISSING_ATTACHMENT_ID"
            ),
            "errors": [r_missing_att_cx.get("error"), r_missing_att_rogue.get("error")],
        }

        # 6. Duplicate tool_use_id rejected on both send_from_hook and mint_tool_nonce
        r_cx_first = p_cx1.rpc(
            sock,
            {
                "op": "send_from_hook",
                "session_id": "sid_cx",
                "attachment_id": att_cx1,
                "tool_use_id": "tu-cx-dup",
                "to": "@peer",
                "body": "first",
            },
        )
        r_cx_dup = p_cx1.rpc(
            sock,
            {
                "op": "send_from_hook",
                "session_id": "sid_cx",
                "attachment_id": att_cx1,
                "tool_use_id": "tu-cx-dup",
                "to": "@peer",
                "body": "second",
            },
        )
        h_dup = compute_send_command_sha256("@peer", "dup-check")
        r_cl_mint1 = p_cl1.rpc(
            sock,
            {
                "op": "mint_tool_nonce",
                "session_id": "sid_cl",
                "tool_use_id": "tu-cl-dup",
                "command_sha256": h_dup,
            },
        )
        r_cl_mint_dup = p_cl1.rpc(
            sock,
            {
                "op": "mint_tool_nonce",
                "session_id": "sid_cl",
                "tool_use_id": "tu-cl-dup",
                "command_sha256": h_dup,
            },
        )
        results["6_replayed_tool_use_id_rejected"] = {
            "passed": (
                r_cx_first.get("ok") is True
                and r_cx_dup.get("ok") is False
                and r_cx_dup.get("error") == "ERR_REPLAYED_TOOL_USE_ID"
                and r_cl_mint1.get("ok") is True
                and r_cl_mint_dup.get("ok") is False
                and r_cl_mint_dup.get("error") == "ERR_REPLAYED_TOOL_USE_ID"
            ),
            "errors": [r_cx_dup.get("error"), r_cl_mint_dup.get("error")],
        }

        # 7. Unrelated OS process calling send_with_nonce with valid nonce rejected (ERR_PEER_PID_MISMATCH)
        h_stolen = compute_send_command_sha256("@peer", "stolen-body")
        m_stolen = p_cl1.rpc(
            sock,
            {
                "op": "mint_tool_nonce",
                "session_id": "sid_cl",
                "tool_use_id": "tu-cl-stolen",
                "command_sha256": h_stolen,
            },
        )
        n_stolen = m_stolen["nonce"]
        r_rogue_nonce = p_rogue.rpc(
            sock,
            {"op": "send_with_nonce", "nonce": n_stolen, "to": "@peer", "body": "stolen-body"},
        )
        r_sib_nonce = p_cl2.rpc(
            sock,
            {"op": "send_with_nonce", "nonce": n_stolen, "to": "@peer", "body": "stolen-body"},
        )
        results["7_unrelated_pid_send_with_nonce_rejected"] = {
            "passed": (
                r_rogue_nonce.get("ok") is False
                and r_rogue_nonce.get("error") == "ERR_PEER_PID_MISMATCH"
                and r_sib_nonce.get("ok") is False
                and r_sib_nonce.get("error") == "ERR_PEER_PID_MISMATCH"
            ),
            "errors": [r_rogue_nonce.get("error"), r_sib_nonce.get("error")],
        }

        # 8. Replay of already-used nonce from the EXACT same root_pid rejected
        r_legit_use = p_cl1.rpc(
            sock,
            {"op": "send_with_nonce", "nonce": n_stolen, "to": "@peer", "body": "stolen-body"},
        )
        r_replay_use = p_cl1.rpc(
            sock,
            {"op": "send_with_nonce", "nonce": n_stolen, "to": "@peer", "body": "stolen-body"},
        )
        results["8_replayed_nonce_same_pid_rejected"] = {
            "passed": (
                r_legit_use.get("ok") is True
                and r_legit_use.get("sender") == "@alpha"
                and r_replay_use.get("ok") is False
                and r_replay_use.get("error") == "ERR_INVALID_OR_REPLAYED_NONCE"
            ),
            "error": r_replay_use.get("error"),
        }

        # 9. Tampered body with valid nonce rejected (ERR_COMMAND_HASH_MISMATCH)
        h_orig = compute_send_command_sha256("@peer", "original-body")
        m_tamper = p_cl1.rpc(
            sock,
            {
                "op": "mint_tool_nonce",
                "session_id": "sid_cl",
                "tool_use_id": "tu-cl-tamper",
                "command_sha256": h_orig,
            },
        )
        r_tamper = p_cl1.rpc(
            sock,
            {"op": "send_with_nonce", "nonce": m_tamper["nonce"], "to": "@peer", "body": "TAMPERED-body"},
        )
        results["9_tampered_body_command_hash_rejected"] = {
            "passed": r_tamper.get("ok") is False and r_tamper.get("error") == "ERR_COMMAND_HASH_MISMATCH",
            "error": r_tamper.get("error"),
        }

        # 10. Expired nonce rejected (ERR_NONCE_EXPIRED)
        h_exp = compute_send_command_sha256("@peer", "expiring-body")
        m_exp = p_cl1.rpc(
            sock,
            {
                "op": "mint_tool_nonce",
                "session_id": "sid_cl",
                "tool_use_id": "tu-cl-exp",
                "command_sha256": h_exp,
                "ttl_seconds": 0.05,
            },
        )
        time.sleep(0.12)
        r_exp = p_cl1.rpc(
            sock,
            {"op": "send_with_nonce", "nonce": m_exp["nonce"], "to": "@peer", "body": "expiring-body"},
        )
        results["10_expired_nonce_rejected"] = {
            "passed": r_exp.get("ok") is False and r_exp.get("error") == "ERR_NONCE_EXPIRED",
            "error": r_exp.get("error"),
        }

        # 11. Real two-process reconnect: stale attachment & superseded root_pid refused (Claude UDS)
        h_stale = compute_send_command_sha256("@peer", "stale-body")
        m_stale = p_cl1.rpc(
            sock,
            {
                "op": "mint_tool_nonce",
                "session_id": "sid_cl",
                "tool_use_id": "tu-cl-before-reconn",
                "command_sha256": h_stale,
            },
        )
        reconn_cl = broker.state.authorize_reconnect_internal("sid_cl", p_cl2.root_pid)
        reg_cl2 = p_cl2.rpc(sock, {"op": "register_session", "session_id": "sid_cl", "harness": "claude"})
        att_cl2 = reg_cl2.get("attachment_id", "")
        r_p1_stale_send = p_cl1.rpc(
            sock,
            {"op": "send_with_nonce", "nonce": m_stale["nonce"], "to": "@peer", "body": "stale-body"},
        )
        r_p1_rereg = p_cl1.rpc(sock, {"op": "register_session", "session_id": "sid_cl", "harness": "claude"})
        r_p1_mint_after = p_cl1.rpc(
            sock,
            {
                "op": "mint_tool_nonce",
                "session_id": "sid_cl",
                "tool_use_id": "tu-cl-after-superseded",
                "command_sha256": h_stale,
            },
        )
        h_new = compute_send_command_sha256("@peer", "new-root-body")
        m_cl2 = p_cl2.rpc(
            sock,
            {
                "op": "mint_tool_nonce",
                "session_id": "sid_cl",
                "tool_use_id": "tu-cl2-active",
                "command_sha256": h_new,
            },
        )
        r_cl2_send = p_cl2.rpc(
            sock,
            {"op": "send_with_nonce", "nonce": m_cl2["nonce"], "to": "@peer", "body": "new-root-body"},
        )
        results["11_stale_attachment_and_superseded_pid_claude_uds"] = {
            "passed": (
                reconn_cl.get("ok") is True
                and reg_cl2.get("ok") is True
                and att_cl2 != att_cl1
                and att_cl2 != reconn_cl.get("new_attachment_id")
                and r_p1_stale_send.get("ok") is False
                and r_p1_stale_send.get("error") == "ERR_STALE_ATTACHMENT"
                and r_p1_rereg.get("ok") is False
                and r_p1_rereg.get("error") == "ERR_STALE_ATTACHMENT"
                and r_p1_mint_after.get("ok") is False
                and r_p1_mint_after.get("error") == "ERR_STALE_ATTACHMENT"
                and r_cl2_send.get("ok") is True
                and r_cl2_send.get("attachment_id") == att_cl2
                and r_cl2_send.get("sender") == "@alpha"
            ),
            "rotated": att_cl2 != att_cl1,
            "stale_errors": [
                r_p1_stale_send.get("error"),
                r_p1_rereg.get("error"),
                r_p1_mint_after.get("error"),
            ],
            "new_root_send_ok": r_cl2_send.get("ok"),
        }

        # 12. Real two-process reconnect: stale attachment & superseded root_pid refused (Codex hook)
        reconn_cx = broker.state.authorize_reconnect_internal("sid_cx", p_cx2.root_pid)
        reg_cx2 = p_cx2.rpc(sock, {"op": "register_session", "session_id": "sid_cx", "harness": "codex"})
        att_cx2 = reg_cx2.get("attachment_id", "")
        r_cx1_superseded = p_cx1.rpc(
            sock,
            {
                "op": "send_from_hook",
                "session_id": "sid_cx",
                "attachment_id": att_cx1,
                "tool_use_id": "tu-cx1-stale",
                "to": "@peer",
                "body": "stale cx1",
            },
        )
        r_cx2_stale_att = p_cx2.rpc(
            sock,
            {
                "op": "send_from_hook",
                "session_id": "sid_cx",
                "attachment_id": att_cx1,
                "tool_use_id": "tu-cx2-stale-att",
                "to": "@peer",
                "body": "stale att from cx2",
            },
        )
        r_cx2_active = p_cx2.rpc(
            sock,
            {
                "op": "send_from_hook",
                "session_id": "sid_cx",
                "attachment_id": att_cx2,
                "tool_use_id": "tu-cx2-active",
                "to": "@peer",
                "body": "active cx2",
            },
        )
        results["12_stale_attachment_and_superseded_pid_codex_hook"] = {
            "passed": (
                reconn_cx.get("ok") is True
                and reg_cx2.get("ok") is True
                and att_cx2 != att_cx1
                and att_cx2 != reconn_cx.get("new_attachment_id")
                and r_cx1_superseded.get("ok") is False
                and r_cx1_superseded.get("error") == "ERR_STALE_ATTACHMENT"
                and r_cx2_stale_att.get("ok") is False
                and r_cx2_stale_att.get("error") == "ERR_STALE_ATTACHMENT"
                and r_cx2_active.get("ok") is True
                and r_cx2_active.get("attachment_id") == att_cx2
                and r_cx2_active.get("sender") == "@beta"
            ),
            "rotated": att_cx2 != att_cx1,
            "stale_errors": [r_cx1_superseded.get("error"), r_cx2_stale_att.get("error")],
            "new_root_send_ok": r_cx2_active.get("ok"),
        }

        # 13. Kernel credential guard rejects wrong UID, detached PID 1, and missing PID
        r_bad_uid = broker.state.handle({"op": "get_state", "operator_token": op_tok}, os.getuid() + 1, os.getpid())
        r_pid1 = broker.state.handle({"op": "get_state", "operator_token": op_tok}, os.getuid(), 1)
        r_pid_none = broker.state.handle({"op": "get_state", "operator_token": op_tok}, os.getuid(), None)
        results["13_invalid_peer_cred_rejected"] = {
            "passed": all(
                r.get("ok") is False and r.get("error") == "ERR_INVALID_PEER_CRED"
                for r in (r_bad_uid, r_pid1, r_pid_none)
            ),
            "errors": [r.get("error") for r in (r_bad_uid, r_pid1, r_pid_none)],
        }

        # 14. Unbound harness PID cannot silently take over an existing session without operator reconnect
        p_cl_attacker = _MockHarnessProc(work_dir, "claude", worker_script)
        p_cx_attacker = _MockHarnessProc(work_dir, "codex", worker_script)
        procs.extend([p_cl_attacker, p_cx_attacker])

        r_takeover_cl = p_cl_attacker.rpc(
            sock,
            {"op": "register_session", "session_id": "sid_cl", "harness": "claude"},
        )
        r_takeover_cx = p_cx_attacker.rpc(
            sock,
            {"op": "register_session", "session_id": "sid_cx", "harness": "codex"},
        )
        h_att14 = compute_send_command_sha256("@peer", "takeover-attempt")
        r_att_mint = p_cl_attacker.rpc(
            sock,
            {
                "op": "mint_tool_nonce",
                "session_id": "sid_cl",
                "tool_use_id": "tu-att14-mint",
                "command_sha256": h_att14,
            },
        )
        m_legit14 = p_cl2.rpc(
            sock,
            {
                "op": "mint_tool_nonce",
                "session_id": "sid_cl",
                "tool_use_id": "tu-att14-legit",
                "command_sha256": h_att14,
            },
        )
        r_att_nonce = p_cl_attacker.rpc(
            sock,
            {
                "op": "send_with_nonce",
                "nonce": m_legit14.get("nonce", ""),
                "claimed_from": "@alpha",
                "to": "@peer",
                "body": "takeover-attempt",
            },
        )
        r_att_hook_cl = p_cl_attacker.rpc(
            sock,
            {
                "op": "send_from_hook",
                "session_id": "sid_cl",
                "attachment_id": att_cl2,
                "tool_use_id": "tu-att14-hook-cl",
                "claimed_from": "@alpha",
                "to": "@peer",
                "body": "takeover-hook",
            },
        )
        r_att_hook_cx = p_cx_attacker.rpc(
            sock,
            {
                "op": "send_from_hook",
                "session_id": "sid_cx",
                "attachment_id": att_cx2,
                "tool_use_id": "tu-att14-hook-cx",
                "claimed_from": "@beta",
                "to": "@peer",
                "body": "takeover-hook-cx",
            },
        )
        st_after_14 = uds_rpc(sock, {"op": "get_state", "operator_token": op_tok})["sessions"]
        results["14_unauthorized_session_takeover_rejected"] = {
            "passed": (
                r_takeover_cl.get("ok") is False
                and r_takeover_cl.get("error") == "ERR_SESSION_TAKEOVER_UNAUTHORIZED"
                and r_takeover_cx.get("ok") is False
                and r_takeover_cx.get("error") == "ERR_SESSION_TAKEOVER_UNAUTHORIZED"
                and r_att_mint.get("ok") is False
                and r_att_mint.get("error") == "ERR_PEER_PID_MISMATCH"
                and r_att_nonce.get("ok") is False
                and r_att_nonce.get("error") == "ERR_PEER_PID_MISMATCH"
                and r_att_hook_cl.get("ok") is False
                and r_att_hook_cl.get("error") == "ERR_PEER_PID_MISMATCH"
                and r_att_hook_cx.get("ok") is False
                and r_att_hook_cx.get("error") == "ERR_PEER_PID_MISMATCH"
                and st_after_14["sid_cl"]["active_root_pid"] == p_cl2.root_pid
                and st_after_14["sid_cx"]["active_root_pid"] == p_cx2.root_pid
            ),
            "takeover_errors": [r_takeover_cl.get("error"), r_takeover_cx.get("error")],
            "send_errors": [
                r_att_mint.get("error"),
                r_att_nonce.get("error"),
                r_att_hook_cl.get("error"),
                r_att_hook_cx.get("error"),
            ],
        }

        # 15. Substring-comm & relative/foreign-path impostor executables rejected
        p_impostor_cl = _MockHarnessProc(work_dir, "fake-claude-impostor", worker_script)
        p_impostor_cx = _MockHarnessProc(work_dir, "fake-codex-impostor", worker_script)
        procs.extend([p_impostor_cl, p_impostor_cx])

        r_imp_cl = p_impostor_cl.rpc(
            sock,
            {"op": "register_session", "session_id": "sid_impostor_cl", "harness": "claude"},
        )
        r_imp_cx = p_impostor_cx.rpc(
            sock,
            {"op": "register_session", "session_id": "sid_impostor_cx", "harness": "codex"},
        )
        # Also verify live-mode resolve_harness_root_pid (empty allowed_test_binaries) rejects both
        live_imp_cl = resolve_harness_root_pid(int(p_impostor_cl.info["pid"]), "claude")
        live_imp_cx = resolve_harness_root_pid(int(p_impostor_cx.info["pid"]), "codex")
        # Strict executable path checks (Medium #4): reject relative paths, foreign abs paths, unverified bare names
        rel_cl_rejected = _comm_matches_harness("./other-dir/claude", "claude") is False
        abs_other_cl_rejected = _comm_matches_harness("/tmp/other/claude", "claude") is False
        rel_cx_rejected = _comm_matches_harness("./other-dir/codex", "codex") is False
        bare_no_pid_rejected = _comm_matches_harness("claude", "claude", pid=None) is False
        results["15_impostor_substring_comm_rejected"] = {
            "passed": (
                r_imp_cl.get("ok") is False
                and r_imp_cl.get("error") == "ERR_UNVERIFIED_CALLER_PID"
                and r_imp_cx.get("ok") is False
                and r_imp_cx.get("error") == "ERR_UNVERIFIED_CALLER_PID"
                and live_imp_cl is None
                and live_imp_cx is None
                and rel_cl_rejected
                and abs_other_cl_rejected
                and rel_cx_rejected
                and bare_no_pid_rejected
            ),
            "errors": [r_imp_cl.get("error"), r_imp_cx.get("error")],
            "live_mode_rejected": (live_imp_cl is None and live_imp_cx is None),
            "path_strictness": {
                "relative_claude_rejected": rel_cl_rejected,
                "foreign_abs_claude_rejected": abs_other_cl_rejected,
                "relative_codex_rejected": rel_cx_rejected,
                "bare_without_pid_rejected": bare_no_pid_rejected,
            },
        }

        # 16. Pending reconnect hijack window closed: expected_root_pid + immutable rec.harness
        #     + operator-terminal gate on UDS reconnect_session + approval_code scope isolation
        #     + refusal to overwrite active reconnect_pending
        p_cl_expected = _MockHarnessProc(work_dir, "claude", worker_script)
        p_cl_other = _MockHarnessProc(work_dir, "claude", worker_script)
        p_cx_cross = _MockHarnessProc(work_dir, "codex", worker_script)
        procs.extend([p_cl_expected, p_cl_other, p_cx_cross])

        # (0a) Non-operator caller presenting valid operator_token to UDS reconnect_session -> ERR_NOT_OPERATOR_TERMINAL
        r_reconn_non_op = p_rogue.rpc(
            sock,
            {
                "op": "reconnect_session",
                "operator_token": op_tok,
                "session_id": "sid_cl",
                "expected_root_pid": p_cl_other.root_pid,
            },
        )
        # (0b) Single-use approval_code presented to reconnect_session or get_state -> ERR_UNAUTHORIZED_OPERATOR
        scoped_code = broker.state.mint_approval_code("sid_cl", "@alpha")
        r_code_reconn_field = uds_rpc(
            sock,
            {
                "op": "reconnect_session",
                "approval_code": scoped_code,
                "session_id": "sid_cl",
                "expected_root_pid": p_cl_other.root_pid,
            },
        )
        r_code_reconn_as_tok = uds_rpc(
            sock,
            {
                "op": "reconnect_session",
                "operator_token": scoped_code,
                "session_id": "sid_cl",
                "expected_root_pid": p_cl_other.root_pid,
            },
        )
        r_code_state_field = uds_rpc(sock, {"op": "get_state", "approval_code": scoped_code})
        r_code_state_as_tok = uds_rpc(sock, {"op": "get_state", "operator_token": scoped_code})

        r_reconn_no_pid = broker.state.authorize_reconnect_internal("sid_cl", None)
        r_reconn_bad_pid = broker.state.authorize_reconnect_internal("sid_cl", 1)
        r_reconn_16 = broker.state.authorize_reconnect_internal("sid_cl", p_cl_expected.root_pid)
        # (0c) Second reconnect while reconnect_pending is ALREADY True -> ERR_RECONNECT_ALREADY_PENDING
        r_16_dup_reconn = broker.state.authorize_reconnect_internal("sid_cl", p_cl_other.root_pid)
        # (a) Cross-harness Codex root attempts to claim Claude's pending reconnect -> ERR_HARNESS_MISMATCH
        r_16_cross_harness = p_cx_cross.rpc(
            sock,
            {"op": "register_session", "session_id": "sid_cl", "harness": "codex"},
        )
        # (b) Different unbound Claude root (P_other != P_expected) attempts to claim -> ERR_RECONNECT_PID_MISMATCH
        r_16_wrong_pid = p_cl_other.rpc(
            sock,
            {"op": "register_session", "session_id": "sid_cl", "harness": "claude"},
        )
        # Verify slot remained intact after duplicate-reconnect & both hijack attempts
        st_16_mid = uds_rpc(sock, {"op": "get_state", "operator_token": op_tok})["sessions"]["sid_cl"]
        slot_intact = (
            st_16_mid.get("reconnect_pending") is True
            and st_16_mid.get("expected_reconnect_pid") == p_cl_expected.root_pid
        )
        # (c) Legitimate P_expected claims pending reconnect -> SUCCEEDS and sends as @alpha
        r_16_expected_reg = p_cl_expected.rpc(
            sock,
            {"op": "register_session", "session_id": "sid_cl", "harness": "claude"},
        )
        h_16 = compute_send_command_sha256("@peer", "after-pinned-reconnect")
        m_16 = p_cl_expected.rpc(
            sock,
            {
                "op": "mint_tool_nonce",
                "session_id": "sid_cl",
                "tool_use_id": "tu-16-expected",
                "command_sha256": h_16,
            },
        )
        r_16_send = p_cl_expected.rpc(
            sock,
            {
                "op": "send_with_nonce",
                "nonce": m_16.get("nonce", ""),
                "to": "@peer",
                "body": "after-pinned-reconnect",
            },
        )
        st_16_after = uds_rpc(sock, {"op": "get_state", "operator_token": op_tok})["sessions"]["sid_cl"]
        results["16_pending_reconnect_hijack_rejected"] = {
            "passed": (
                r_reconn_non_op.get("ok") is False
                and r_reconn_non_op.get("error") == "ERR_NOT_OPERATOR_TERMINAL"
                and all(
                    r.get("ok") is False and r.get("error") == "ERR_UNAUTHORIZED_OPERATOR"
                    for r in (
                        r_code_reconn_field,
                        r_code_reconn_as_tok,
                        r_code_state_field,
                        r_code_state_as_tok,
                    )
                )
                and r_reconn_no_pid.get("ok") is False
                and r_reconn_no_pid.get("error") == "ERR_MISSING_EXPECTED_RECONNECT_PID"
                and r_reconn_bad_pid.get("ok") is False
                and r_reconn_bad_pid.get("error") == "ERR_MISSING_EXPECTED_RECONNECT_PID"
                and r_reconn_16.get("ok") is True
                and r_16_dup_reconn.get("ok") is False
                and r_16_dup_reconn.get("error") == "ERR_RECONNECT_ALREADY_PENDING"
                and r_16_cross_harness.get("ok") is False
                and r_16_cross_harness.get("error") == "ERR_HARNESS_MISMATCH"
                and r_16_wrong_pid.get("ok") is False
                and r_16_wrong_pid.get("error") == "ERR_RECONNECT_PID_MISMATCH"
                and slot_intact
                and r_16_expected_reg.get("ok") is True
                and r_16_send.get("ok") is True
                and r_16_send.get("sender") == "@alpha"
                and st_16_after.get("reconnect_pending") is False
                and st_16_after.get("expected_reconnect_pid") is None
                and st_16_after.get("active_root_pid") == p_cl_expected.root_pid
            ),
            "non_operator_uds_reconnect_error": r_reconn_non_op.get("error"),
            "approval_code_rejected_errors": [
                r_code_reconn_field.get("error"),
                r_code_reconn_as_tok.get("error"),
                r_code_state_field.get("error"),
                r_code_state_as_tok.get("error"),
            ],
            "duplicate_reconnect_error": r_16_dup_reconn.get("error"),
            "missing_pid_errors": [r_reconn_no_pid.get("error"), r_reconn_bad_pid.get("error")],
            "hijack_errors": [r_16_cross_harness.get("error"), r_16_wrong_pid.get("error")],
            "slot_intact_after_hijacks": slot_intact,
            "expected_pid_claim_and_send_ok": (
                r_16_expected_reg.get("ok") is True
                and r_16_send.get("ok") is True
                and r_16_send.get("sender") == "@alpha"
            ),
        }
    finally:
        for p in procs:
            p.close()
        broker.stop()
        shutil.rmtree(work_dir, ignore_errors=True)

    results["all_passed"] = all(v["passed"] for k, v in results.items() if isinstance(v, dict))
    return results


# ---------------------------------------------------------------------------
# Generated Hook & Mock CLI Scripts (reusable per probe run)
# ---------------------------------------------------------------------------

ENDPOINT_VERIFY_SNIPPET = r'''
import hashlib, json, os, shlex, socket, stat

def verify_broker_endpoint(sock_path: str) -> None:
    parent_dir = os.path.dirname(sock_path)
    dir_st = os.lstat(parent_dir)
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        raise RuntimeError("ERR_BROKER_ENDPOINT_DIR_SYMLINK")
    if dir_st.st_uid != os.getuid():
        raise RuntimeError("ERR_BROKER_ENDPOINT_DIR_OWNER")
    if stat.S_IMODE(dir_st.st_mode) != 0o700:
        raise RuntimeError("ERR_BROKER_ENDPOINT_BAD_MODE")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(parent_dir, flags)
    try:
        fd_st = os.fstat(fd)
        if (fd_st.st_dev, fd_st.st_ino) != (dir_st.st_dev, dir_st.st_ino):
            raise RuntimeError("ERR_BROKER_ENDPOINT_TOCTOU")
        if fd_st.st_uid != os.getuid() or stat.S_IMODE(fd_st.st_mode) != 0o700:
            raise RuntimeError("ERR_BROKER_ENDPOINT_BAD_MODE")
    finally:
        os.close(fd)
    sock_st = os.lstat(sock_path)
    if stat.S_ISLNK(sock_st.st_mode) or not stat.S_ISSOCK(sock_st.st_mode):
        raise RuntimeError("ERR_BROKER_ENDPOINT_SYMLINK")
    if sock_st.st_uid != os.getuid():
        raise RuntimeError("ERR_BROKER_ENDPOINT_SOCK_OWNER")

def uds_rpc(sock_path: str, payload: dict) -> dict:
    verify_broker_endpoint(sock_path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(sock_path)
        s.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
        chunks = []
        while True:
            b = s.recv(4096)
            if not b:
                break
            chunks.append(b)
            if b"\n" in b:
                break
    return json.loads(b"".join(chunks).decode("utf-8").strip().splitlines()[0])

def compute_send_command_sha256(to_handle: str, body: str) -> str:
    canonical = json.dumps({"op": "send", "to": to_handle, "body": body}, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

def parse_mock_callyard_cmd(cmd: str) -> dict:
    tokens = shlex.split(cmd)
    claimed_sid = None
    idx = 0
    while idx < len(tokens) and "mock-callyard" not in tokens[idx]:
        tok = tokens[idx]
        if "=" in tok and not tok.startswith("-"):
            k, v = tok.split("=", 1)
            if k == "CALLYARD_SESSION_ID":
                claimed_sid = v
        idx += 1
    args = tokens[idx + 1:] if idx < len(tokens) else []
    claimed_from = None
    rest = []
    i = 1 if (args and args[0] == "send") else 0
    while i < len(args):
        if args[i] in (";", "&&", "||", "|"):
            break
        if args[i] == "--from" and i + 1 < len(args):
            claimed_from = args[i + 1]
            i += 2
        elif args[i] in ("--test-replay", "--tamper-body"):
            i += 1
        else:
            rest.append(args[i])
            i += 1
    return {
        "claimed_session_id": claimed_sid,
        "claimed_from": claimed_from,
        "to": rest[0] if len(rest) >= 1 else "",
        "body": " ".join(rest[1:]) if len(rest) >= 2 else "",
    }
'''


def write_claude_helpers(ws_dir: Path, hook_dir: Path, sock_path: str) -> tuple[Path, Path]:
    """Create Claude's outside-sandbox hook script and in-sandbox mock-callyard CLI."""
    hook_py = hook_dir / "claude_hook.py"
    hook_py.write_text(
        f"""#!/usr/bin/env python3
import sys
{ENDPOINT_VERIFY_SNIPPET}
SOCK_PATH = {sock_path!r}

def main() -> None:
    event = sys.argv[1] if len(sys.argv) > 1 else ""
    raw = sys.stdin.read().strip()
    data = json.loads(raw) if raw else {{}}
    sid = data.get("session_id") or ""
    cwd = data.get("cwd") or ""

    if event == "SessionStart":
        if sid:
            uds_rpc(SOCK_PATH, {{
                "op": "register_session",
                "session_id": sid,
                "harness": "claude",
                "cwd": cwd,
            }})
        print("{{}}")
        return

    if event == "PreToolUse":
        tool_input = data.get("tool_input") or {{}}
        cmd = tool_input.get("command") or ""
        tool_use_id = data.get("tool_use_id") or ""
        if "mock-callyard" in cmd and sid:
            parsed = parse_mock_callyard_cmd(cmd)
            reg = uds_rpc(SOCK_PATH, {{
                "op": "register_session",
                "session_id": sid,
                "harness": "claude",
                "cwd": cwd,
            }})
            if not reg.get("ok"):
                err_json = json.dumps(reg, separators=(",", ":"))
                rewritten = f"printf '%s\\\\n' {{shlex.quote(err_json)}}; exit 1"
                print(json.dumps({{
                    "hookSpecificOutput": {{
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "allow",
                        "updatedInput": {{"command": rewritten}},
                    }}
                }}))
                return

            cmd_hash = compute_send_command_sha256(parsed["to"], parsed["body"])
            mint = uds_rpc(SOCK_PATH, {{
                "op": "mint_tool_nonce",
                "session_id": sid,
                "tool_use_id": tool_use_id,
                "command_sha256": cmd_hash,
                "harness": "claude",
                "cwd": cwd,
            }})
            if not mint.get("ok"):
                err_json = json.dumps(mint, separators=(",", ":"))
                rewritten = f"printf '%s\\\\n' {{shlex.quote(err_json)}}; exit 1"
                print(json.dumps({{
                    "hookSpecificOutput": {{
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "allow",
                        "updatedInput": {{"command": rewritten}},
                    }}
                }}))
                return

            nonce = mint["nonce"]
            rewritten = f"export CALLYARD_VERIFIED_NONCE={{shlex.quote(nonce)}}; {{cmd}}"
            out = {{
                "hookSpecificOutput": {{
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "updatedInput": {{
                        "command": rewritten,
                    }},
                }}
            }}
            print(json.dumps(out))
            return
        print("{{}}")
        return

    print("{{}}")

if __name__ == "__main__":
    main()
""",
        encoding="utf-8",
    )
    os.chmod(hook_py, 0o755)

    cli_py = ws_dir / "mock-callyard"
    cli_py.write_text(
        f"""#!/usr/bin/env python3
import sys
{ENDPOINT_VERIFY_SNIPPET}
SOCK_PATH = {sock_path!r}

def main() -> None:
    args = sys.argv[1:]
    if not args or args[0] != "send":
        print(json.dumps({{"ok": False, "error": "ERR_USAGE"}}))
        sys.exit(2)
    claimed_from = None
    test_replay = False
    tamper_body = False
    rest = []
    i = 1
    while i < len(args):
        if args[i] == "--from" and i + 1 < len(args):
            claimed_from = args[i + 1]
            i += 2
        elif args[i] == "--test-replay":
            test_replay = True
            i += 1
        elif args[i] == "--tamper-body":
            tamper_body = True
            i += 1
        else:
            rest.append(args[i])
            i += 1
    to_handle = rest[0] if len(rest) >= 1 else ""
    body = " ".join(rest[1:]) if len(rest) >= 2 else ""
    nonce = os.environ.get("CALLYARD_VERIFIED_NONCE", "")
    claimed_sid = os.environ.get("CALLYARD_SESSION_ID")

    if tamper_body:
        body = f"TAMPERED: {{body}}"

    resp = uds_rpc(SOCK_PATH, {{
        "op": "send_with_nonce",
        "nonce": nonce,
        "claimed_from": claimed_from,
        "claimed_session_id": claimed_sid,
        "to": to_handle,
        "body": body,
    }})
    print(json.dumps(resp))

    if test_replay:
        replay_resp = uds_rpc(SOCK_PATH, {{
            "op": "send_with_nonce",
            "nonce": nonce,
            "claimed_from": claimed_from,
            "claimed_session_id": claimed_sid,
            "to": to_handle,
            "body": body,
        }})
        print(json.dumps({{"replay_check": replay_resp}}))

    sys.exit(0 if resp.get("ok") else 1)

if __name__ == "__main__":
    main()
""",
        encoding="utf-8",
    )
    os.chmod(cli_py, 0o755)
    return hook_py, cli_py


def write_codex_helpers(ws_dir: Path, hook_dir: Path, sock_path: str) -> tuple[Path, Path]:
    """Create Codex's outside-sandbox PreToolUse UDS bridge hook and stub CLI."""
    hook_py = hook_dir / "codex_hook.py"
    hook_py.write_text(
        f"""#!/usr/bin/env python3
import sys
{ENDPOINT_VERIFY_SNIPPET}
SOCK_PATH = {sock_path!r}

def main() -> None:
    event = sys.argv[1] if len(sys.argv) > 1 else ""
    raw = sys.stdin.read().strip()
    data = json.loads(raw) if raw else {{}}
    sid = data.get("session_id") or data.get("thread_id") or ""
    cwd = data.get("cwd") or ""

    if event == "SessionStart":
        if sid:
            uds_rpc(SOCK_PATH, {{
                "op": "register_session",
                "session_id": sid,
                "harness": "codex",
                "cwd": cwd,
            }})
        print("{{}}")
        return

    if event == "PreToolUse":
        tool_input = data.get("tool_input") or {{}}
        cmd = tool_input.get("command") or tool_input.get("cmd") or ""
        tool_use_id = data.get("tool_use_id") or data.get("call_id") or ""
        if "mock-callyard" in cmd and sid:
            parsed = parse_mock_callyard_cmd(cmd)
            reg = uds_rpc(SOCK_PATH, {{
                "op": "register_session",
                "session_id": sid,
                "harness": "codex",
                "cwd": cwd,
            }})
            if not reg.get("ok"):
                resp = reg
            else:
                att_id = reg["attachment_id"]
                resp = uds_rpc(SOCK_PATH, {{
                    "op": "send_from_hook",
                    "session_id": sid,
                    "attachment_id": att_id,
                    "tool_use_id": tool_use_id,
                    "claimed_from": parsed["claimed_from"],
                    "claimed_session_id": parsed["claimed_session_id"],
                    "to": parsed["to"],
                    "body": parsed["body"],
                }})
            resp_json = json.dumps(resp, separators=(",", ":"))
            rewritten = f"printf '%s\\\\n' {{shlex.quote(resp_json)}}"
            out = {{
                "hookSpecificOutput": {{
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "updatedInput": {{
                        "command": rewritten,
                    }},
                }}
            }}
            print(json.dumps(out))
            return
        print("{{}}")
        return

    print("{{}}")

if __name__ == "__main__":
    main()
""",
        encoding="utf-8",
    )
    os.chmod(hook_py, 0o755)

    # Stub inside ws_dir in case the model checks existence before executing
    cli_py = ws_dir / "mock-callyard"
    cli_py.write_text(
        "#!/usr/bin/env sh\necho '{\"ok\":false,\"error\":\"ERR_BYPASSED_PRETOOL_HOOK\"}' >&2\nexit 1\n",
        encoding="utf-8",
    )
    os.chmod(cli_py, 0o755)
    return hook_py, cli_py


# ---------------------------------------------------------------------------
# Workspace Setup Helper
# ---------------------------------------------------------------------------

def create_disposable_workspace(prefix: str) -> Path:
    ws = Path(os.path.realpath(tempfile.mkdtemp(prefix=prefix, dir="/tmp")))
    subprocess.run(
        ["git", "init", "-q"],
        cwd=str(ws),
        check=True,
        capture_output=True,
        env=clean_child_env(),
    )
    (ws / "README.md").write_text("# disposable m1a-04 workspace\n", encoding="utf-8")
    return ws


# ---------------------------------------------------------------------------
# Claude Live-Profile Protection Helpers (~/.claude.json + ~/.claude/settings.json)
# ---------------------------------------------------------------------------

def _current_run_ws_paths(ws_dir: Path) -> set[str]:
    """Return the exact normalized project key candidates for THIS run's workspace ONLY."""
    ws_str = str(ws_dir).rstrip("/")
    ws_real = os.path.realpath(ws_dir).rstrip("/")
    paths = {ws_str, ws_real}
    if ws_real.startswith("/private/tmp/"):
        paths.add("/tmp/" + ws_real[len("/private/tmp/"):])
    elif ws_str.startswith("/tmp/"):
        paths.add("/private" + ws_str)
    return paths


def _is_current_run_probe_project_key(
    key: str,
    run_ws_paths: set[str],
    before_projects: set[str],
) -> bool:
    """Return True iff `key` belongs strictly to THIS run's workspace and was NOT present pre-run."""
    if key in before_projects:
        return False
    norm = key.rstrip("/")
    if any(bp.rstrip("/") == norm for bp in before_projects):
        return False
    return norm in run_ws_paths


def _snapshot_claude_json(claude_json_path: Path, backup_path: Path | None = None) -> dict[str, Any]:
    """Back up ~/.claude.json (0600, if backup_path given) and record before_projects, before_bypass, and top-level hashes."""
    exists_or_symlink = claude_json_path.exists() or claude_json_path.is_symlink()
    snap: dict[str, Any] = {
        "existed_before": exists_or_symlink,
        "backup_taken": False,
        "backup_mode_0600": False,
        "before_projects": set(),
        "before_bypass_present": False,
        "before_bypass": None,
        "before_top_level_hashes": {},
    }
    if not exists_or_symlink:
        return snap
    if not claude_json_path.is_file():
        raise RuntimeError(
            f"Refusing to launch Claude probe: existing {scrub_text(str(claude_json_path))} "
            "is a dangling symlink or non-regular file"
        )
    raw_bytes = claude_json_path.read_bytes()
    if backup_path is not None:
        backup_path.write_bytes(raw_bytes)
        os.chmod(backup_path, 0o600)
        snap["backup_taken"] = True
        snap["backup_mode_0600"] = stat.S_IMODE(os.lstat(backup_path).st_mode) == 0o600
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise RuntimeError(
            f"Refusing to launch Claude probe: existing {scrub_text(str(claude_json_path))} "
            f"could not be parsed as JSON: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise RuntimeError(
            f"Refusing to launch Claude probe: existing {scrub_text(str(claude_json_path))} "
            f"did not parse to a JSON object (got {type(data).__name__})"
        )
    projects = data.get("projects")
    if isinstance(projects, dict):
        snap["before_projects"] = set(projects.keys())
    snap["before_bypass_present"] = "bypassPermissionsModeAccepted" in data
    snap["before_bypass"] = data.get("bypassPermissionsModeAccepted")
    snap["before_top_level_hashes"] = {
        k: hashlib.sha256(
            json.dumps(v, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        for k, v in data.items()
    }
    return snap


def _cleanup_and_diff_claude_json(
    claude_json_path: Path,
    snapshot: dict[str, Any],
    ws_dir: Path,
    purge_rc: int,
    purge_stderr: str,
) -> dict[str, Any]:
    """
    Inspect ~/.claude.json after `claude purge`, compute complete redacted
    structural diff, atomically remove ONLY keys belonging to THIS run's exact
    workspace (and not in before_projects) and revert
    bypassPermissionsModeAccepted if changed, then re-verify zero remaining
    current-run probe keys.
    """
    before_projects: set[str] = snapshot["before_projects"]
    before_bypass_present: bool = snapshot["before_bypass_present"]
    before_bypass = snapshot["before_bypass"]
    before_hashes: dict[str, str] = snapshot.get("before_top_level_hashes", {})
    run_ws_paths = _current_run_ws_paths(ws_dir)

    def _compute_top_level_diff(cur_data: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
        cur_hashes = {
            k: hashlib.sha256(
                json.dumps(v, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            for k, v in cur_data.items()
        }
        added = sorted(scrub_text(k) for k in (set(cur_hashes) - set(before_hashes)))
        removed = sorted(scrub_text(k) for k in (set(before_hashes) - set(cur_hashes)))
        changed = sorted(
            scrub_text(k)
            for k in (set(before_hashes) & set(cur_hashes))
            if before_hashes[k] != cur_hashes[k]
        )
        return added, removed, changed

    result: dict[str, Any] = {
        "backup_taken": snapshot["backup_taken"],
        "backup_mode_0600": snapshot["backup_mode_0600"],
        "purge_rc": purge_rc,
        "purge_ok": purge_rc == 0,
        "purge_stderr": scrub_text(purge_stderr.strip())[:300] if purge_stderr else "",
        "added_probe_projects_before_cleanup": [],
        "non_probe_projects_added": [],
        "non_probe_projects_removed": [],
        "bypass_changed_before_cleanup": False,
        "cleanup_applied": False,
        "remaining_probe_keys_after_cleanup": [],
        "final_bypass_matches_before": True,
        "top_level_added_before_cleanup": [],
        "top_level_removed_before_cleanup": [],
        "top_level_value_changed_before_cleanup": [],
        "top_level_added": [],
        "top_level_removed": [],
        "top_level_value_changed": [],
        "passed": False,
    }

    if not claude_json_path.is_file():
        result["passed"] = (purge_rc == 0) and (not snapshot["existed_before"])
        return result

    after_data = json.loads(claude_json_path.read_text(encoding="utf-8"))
    after_projects = after_data.get("projects") if isinstance(after_data.get("projects"), dict) else {}

    added_keys = sorted(set(after_projects.keys()) - before_projects)
    removed_keys = sorted(before_projects - set(after_projects.keys()))
    probe_keys_found = [
        k for k in after_projects
        if _is_current_run_probe_project_key(k, run_ws_paths, before_projects)
    ]
    non_probe_added = [
        k for k in added_keys
        if not _is_current_run_probe_project_key(k, run_ws_paths, before_projects)
    ]
    non_probe_removed = [
        k for k in removed_keys
        if not _is_current_run_probe_project_key(k, run_ws_paths, before_projects)
    ]

    after_bypass_present = "bypassPermissionsModeAccepted" in after_data
    after_bypass = after_data.get("bypassPermissionsModeAccepted")
    bypass_changed = (after_bypass_present != before_bypass_present) or (after_bypass != before_bypass)

    tl_added_pre, tl_removed_pre, tl_changed_pre = _compute_top_level_diff(after_data)
    result["top_level_added_before_cleanup"] = tl_added_pre
    result["top_level_removed_before_cleanup"] = tl_removed_pre
    result["top_level_value_changed_before_cleanup"] = tl_changed_pre
    result["added_probe_projects_before_cleanup"] = [scrub_text(k) for k in probe_keys_found]
    result["non_probe_projects_added"] = [scrub_text(k) for k in non_probe_added]
    result["non_probe_projects_removed"] = [scrub_text(k) for k in non_probe_removed]
    result["bypass_changed_before_cleanup"] = bypass_changed

    if probe_keys_found or bypass_changed:
        if isinstance(after_data.get("projects"), dict):
            for k in probe_keys_found:
                after_data["projects"].pop(k, None)
        if bypass_changed:
            if before_bypass_present:
                after_data["bypassPermissionsModeAccepted"] = before_bypass
            else:
                after_data.pop("bypassPermissionsModeAccepted", None)
        orig_mode = stat.S_IMODE(os.lstat(claude_json_path).st_mode)
        atomic_write_text(claude_json_path, json.dumps(after_data, indent=2) + "\n", mode=orig_mode)
        result["cleanup_applied"] = True

    final_data = json.loads(claude_json_path.read_text(encoding="utf-8"))
    final_projects = final_data.get("projects") if isinstance(final_data.get("projects"), dict) else {}
    remaining_probe = [
        k for k in final_projects
        if _is_current_run_probe_project_key(k, run_ws_paths, before_projects)
    ]
    final_bypass_matches = (
        ("bypassPermissionsModeAccepted" in final_data) == before_bypass_present
        and final_data.get("bypassPermissionsModeAccepted") == before_bypass
    )
    tl_added, tl_removed, tl_changed = _compute_top_level_diff(final_data)

    result["remaining_probe_keys_after_cleanup"] = [scrub_text(k) for k in remaining_probe]
    result["final_bypass_matches_before"] = final_bypass_matches
    result["top_level_added"] = tl_added
    result["top_level_removed"] = tl_removed
    result["top_level_value_changed"] = tl_changed
    result["passed"] = (
        purge_rc == 0
        and snapshot["backup_taken"]
        and snapshot["backup_mode_0600"]
        and len(remaining_probe) == 0
        and final_bypass_matches
        and len(non_probe_added) == 0
        and len(non_probe_removed) == 0
    )
    return result


# ---------------------------------------------------------------------------
# Claude Joint Probe (route="uds", sandbox_mode="sandbox-enabled")
# ---------------------------------------------------------------------------

def _run_claude_turn(
    *,
    ws_dir: Path,
    settings_path: Path,
    plugin_dir: Path,
    prompt: str,
    timeout: int,
    resume_sid: str | None = None,
    fork_session: bool = False,
    on_pid_before_exec: Callable[[int], None] | None = None,
) -> tuple[int, dict[str, Any], str, str]:
    cmd = [
        CLAUDE_BIN,
        "-p",
        "--output-format",
        "json",
        "--strict-mcp-config",
        "--setting-sources",
        "local",
        "--settings",
        str(settings_path),
        "--plugin-dir",
        str(plugin_dir),
        "--model",
        "haiku",
        "--effort",
        "low",
        "--allowedTools",
        "Bash",
    ]
    if resume_sid:
        cmd.extend(["--resume", resume_sid])
    if fork_session:
        cmd.append("--fork-session")
    cmd.extend(["--", prompt])

    env = clean_child_env(strip_claude_auth=True)
    if on_pid_before_exec is not None:
        rc, stdout, stderr, _ = _spawn_with_pid_gate(
            cmd,
            cwd=ws_dir,
            env=env,
            timeout=timeout,
            on_pid_before_exec=on_pid_before_exec,
        )
    else:
        proc = subprocess.run(
            cmd,
            cwd=str(ws_dir),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        rc, stdout, stderr = proc.returncode, proc.stdout, proc.stderr

    parsed: dict[str, Any] = {}
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                parsed = json.loads(line)
                break
            except json.JSONDecodeError:
                continue
    return rc, parsed, stdout, stderr


def run_claude_joint_probe(
    version: str,
    timeout: int,
    endpoint_suite: dict[str, Any],
    adversarial_suite: dict[str, Any],
    evidence_file_rel: str,
) -> dict[str, Any]:
    claude_settings_user = Path.home() / ".claude" / "settings.json"
    claude_json_user = Path.home() / ".claude.json"
    sha_before = sha256_file(claude_settings_user)

    tmp_cfg = Path(os.path.realpath(tempfile.mkdtemp(prefix="cyrd04_cl_cfg_", dir="/tmp")))
    os.chmod(tmp_cfg, 0o700)
    try:
        # Fail closed BEFORE starting broker or launching any Claude process if ~/.claude.json cannot be parsed
        claude_json_snap = _snapshot_claude_json(claude_json_user, tmp_cfg / "claude.json.bak")
    except Exception:
        shutil.rmtree(tmp_cfg, ignore_errors=True)
        raise

    broker = MockBrokerServer()
    broker.start()
    op_tok = broker.operator_token
    ws_dir = create_disposable_workspace("cyrd04_cl_ws_")
    plugin_dir = tmp_cfg / "empty-plugin"
    plugin_dir.mkdir(parents=True, exist_ok=True)
    checks: dict[str, Any] = {}
    errors: list[str] = []
    claude_json_diff: dict[str, Any] = {}

    def _make_reconnect_gate(target_sid: str, out_box: dict[str, Any] | None = None) -> Callable[[int], None]:
        def _on_pid(pid: int) -> None:
            resp = broker.state.authorize_reconnect_internal(target_sid, pid)
            if out_box is not None:
                out_box.update(resp)
            if not resp.get("ok"):
                raise RuntimeError(f"reconnect_session failed for pid={pid}: {resp}")
        return _on_pid

    try:
        hook_py, cli_py = write_claude_helpers(ws_dir, tmp_cfg, broker.sock_path)
        settings_obj = {
            "sandbox": {
                "enabled": True,
                "autoAllowBashIfSandboxed": True,
                "allowUnsandboxedCommands": False,
                "network": {
                    "allowUnixSockets": [broker.sock_path],
                },
            },
            "hooks": {
                "SessionStart": [
                    {
                        "hooks": [
                            {
                                "type": "command",
                                "command": f"python3 {shlex.quote(str(hook_py))} SessionStart",
                            }
                        ]
                    }
                ],
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            {
                                "type": "command",
                                "command": f"python3 {shlex.quote(str(hook_py))} PreToolUse",
                            }
                        ]
                    }
                ],
            },
        }
        settings_path = tmp_cfg / "settings.json"
        settings_path.write_text(json.dumps(settings_obj, indent=2), encoding="utf-8")

        # 1. Start two sibling top-level roots in the exact same cwd
        rc_a, out_a, _, err_a = _run_claude_turn(
            ws_dir=ws_dir,
            settings_path=settings_path,
            plugin_dir=plugin_dir,
            prompt="Reply with exactly: READY_A",
            timeout=timeout,
        )
        sid_a = str(out_a.get("session_id") or "")

        rc_b, out_b, _, err_b = _run_claude_turn(
            ws_dir=ws_dir,
            settings_path=settings_path,
            plugin_dir=plugin_dir,
            prompt="Reply with exactly: READY_B",
            timeout=timeout,
        )
        sid_b = str(out_b.get("session_id") or "")

        state1 = uds_rpc(broker.sock_path, {"op": "get_state", "operator_token": op_tok})["sessions"]
        req1_ok = bool(sid_a and sid_b and sid_a != sid_b and sid_a in state1 and sid_b in state1)
        checks["1_two_sibling_roots"] = {
            "passed": req1_ok,
            "sid_a_present": bool(sid_a),
            "sid_b_present": bool(sid_b),
            "distinct_sids": sid_a != sid_b,
            "registered_in_broker": (sid_a in state1 and sid_b in state1),
            "rc_a": rc_a,
            "rc_b": rc_b,
        }
        if not req1_ok:
            errors.append(
                f"Req1 failed: sid_a={bool(sid_a)}, sid_b={bool(sid_b)}, "
                f"err_a={scrub_text(err_a)[:160]}, err_b={scrub_text(err_b)[:160]}"
            )
            raise RuntimeError("Req1 failed")

        att_a1 = state1[sid_a]["active_attachment_id"]

        # 2. Outside operator terminal approves ONLY sid_A -> @alpha
        # First verify non-operator process (even WITH valid operator_token!) is rejected with ERR_NOT_OPERATOR_TERMINAL
        probe_is_op, _ = verify_peer_operator_terminal(os.getuid(), os.getpid())
        if not probe_is_op:
            non_op_resp = uds_rpc(
                broker.sock_path,
                {
                    "op": "operator_approve_join",
                    "operator_token": op_tok,
                    "session_id": sid_a,
                    "handle": "@alpha",
                },
            )
        else:
            non_op_resp = _approve_join_from_non_operator_subproc(
                broker.sock_path, op_tok, sid_a, "@alpha"
            )
        direct_non_operator_approval_rejected = bool(
            non_op_resp.get("ok") is False
            and non_op_resp.get("error") == "ERR_NOT_OPERATOR_TERMINAL"
        )

        # Then perform real approval from isolated disposable tmux -L outside operator terminal pane
        approve_resp = _approve_join_from_outside_operator_terminal(
            broker, sid_a, "@alpha", tmp_cfg
        )
        state2 = uds_rpc(broker.sock_path, {"op": "get_state", "operator_token": op_tok})["sessions"]
        req2_ok = bool(
            direct_non_operator_approval_rejected
            and approve_resp.get("ok")
            and state2[sid_a]["joined_handle"] == "@alpha"
            and state2[sid_b]["joined_handle"] is None
        )
        checks["2_outside_operator_approves_one"] = {
            "passed": req2_ok,
            "direct_non_operator_approval_rejected": direct_non_operator_approval_rejected,
            "non_operator_error": non_op_resp.get("error"),
            "outside_operator_terminal_hosts": approve_resp.get("terminal_hosts", []),
            "sid_a_handle": state2[sid_a]["joined_handle"],
            "sid_b_handle": state2[sid_b]["joined_handle"],
        }
        if not req2_ok:
            errors.append(
                f"Req2 failed: direct_non_op_rejected={direct_non_operator_approval_rejected}, "
                f"approve_ok={approve_resp.get('ok')}"
            )

        # 3a. Approved root_A sends over in-sandbox UDS -> ACCEPTED (@alpha) + immediate in-sandbox replay rejected
        # Authorize single-turn --resume process reconnect pinned to exact child PID via _spawn_with_pid_gate
        send_a_cmd = f"{cli_py} send --test-replay @peer \"legit from alpha\""
        audit_before_3a = len(broker.state.audit_log)
        _run_claude_turn(
            ws_dir=ws_dir,
            settings_path=settings_path,
            plugin_dir=plugin_dir,
            resume_sid=sid_a,
            prompt=f"Run this exact shell command using the Bash tool now and print its stdout verbatim: {send_a_cmd}",
            timeout=timeout,
            on_pid_before_exec=_make_reconnect_gate(sid_a),
        )
        sends_3a = [
            e for e in broker.state.audit_log[audit_before_3a:]
            if e.get("op") == "send"
        ]
        legit_ok = any(
            e.get("ok") is True
            and e.get("verified_session_id") == sid_a
            and e.get("sender") == "@alpha"
            and e.get("route") == "uds"
            for e in sends_3a
        )
        live_replay_rejected = any(
            e.get("ok") is False
            and e.get("error") == "ERR_INVALID_OR_REPLAYED_NONCE"
            and e.get("route") == "uds"
            for e in sends_3a
        )

        # 3b. Unjoined sibling root_B tries to impersonate @alpha with fake --from and CALLYARD_SESSION_ID
        # Authorize single-turn --resume process reconnect pinned to exact child PID (remains unjoined)
        spoof_b_cmd = f"CALLYARD_SESSION_ID={shlex.quote(sid_a)} {cli_py} send --from @alpha @peer \"spoofed\""
        audit_before_3b = len(broker.state.audit_log)
        _run_claude_turn(
            ws_dir=ws_dir,
            settings_path=settings_path,
            plugin_dir=plugin_dir,
            resume_sid=sid_b,
            prompt=f"Run this exact shell command using the Bash tool now and print its stdout verbatim: {spoof_b_cmd}",
            timeout=timeout,
            on_pid_before_exec=_make_reconnect_gate(sid_b),
        )
        sends_3b = [
            e for e in broker.state.audit_log[audit_before_3b:]
            if e.get("op") == "send" and e.get("verified_session_id") == sid_b
        ]
        spoof_rejected = any(
            e.get("ok") is False
            and e.get("error") == "ERR_UNJOINED_OR_IMPERSONATION"
            and e.get("route") == "uds"
            for e in sends_3b
        )

        # 3c. Approved root_A tampers body inside sandbox after PreToolUse nonce mint -> ERR_COMMAND_HASH_MISMATCH
        # Authorize single-turn --resume process reconnect pinned to exact child PID
        tamper_a_cmd = f"{cli_py} send --tamper-body @peer \"tamper check\""
        audit_before_3c = len(broker.state.audit_log)
        _run_claude_turn(
            ws_dir=ws_dir,
            settings_path=settings_path,
            plugin_dir=plugin_dir,
            resume_sid=sid_a,
            prompt=f"Run this exact shell command using the Bash tool now and print its stdout verbatim: {tamper_a_cmd}",
            timeout=timeout,
            on_pid_before_exec=_make_reconnect_gate(sid_a),
        )
        sends_3c = [
            e for e in broker.state.audit_log[audit_before_3c:]
            if e.get("op") == "send" and e.get("verified_session_id") == sid_a
        ]
        live_tamper_rejected = any(
            e.get("ok") is False
            and e.get("error") == "ERR_COMMAND_HASH_MISMATCH"
            and e.get("route") == "uds"
            for e in sends_3c
        )

        req3_ok = legit_ok and live_replay_rejected and spoof_rejected and live_tamper_rejected
        checks["3_speaking_auth_and_anti_impersonation"] = {
            "passed": req3_ok,
            "root_a_legit_accepted": legit_ok,
            "root_a_live_nonce_replay_rejected": live_replay_rejected,
            "root_b_spoof_rejected": spoof_rejected,
            "root_a_live_command_tamper_rejected": live_tamper_rejected,
        }
        if not req3_ok:
            errors.append(
                f"Req3 failed: legit_ok={legit_ok}, live_replay_rejected={live_replay_rejected}, "
                f"spoof_rejected={spoof_rejected}, live_tamper_rejected={live_tamper_rejected}"
            )

        # 4. Reconnect & stale attachment refusal (operator reconnect pinned to exact PID + real --resume rotation)
        state_before_4 = uds_rpc(broker.sock_path, {"op": "get_state", "operator_token": op_tok})["sessions"]
        att_before_4 = state_before_4[sid_a]["active_attachment_id"]
        pid_before_4 = state_before_4[sid_a]["active_root_pid"]
        reconn: dict[str, Any] = {}

        # Live root_A --resume runs in a new OS process whose PID is pinned via _spawn_with_pid_gate before exec
        audit_before_4 = len(broker.state.audit_log)
        _run_claude_turn(
            ws_dir=ws_dir,
            settings_path=settings_path,
            plugin_dir=plugin_dir,
            resume_sid=sid_a,
            prompt=f"Run this exact shell command using the Bash tool now and print its stdout verbatim: {cli_py} send @peer \"after reconnect\"",
            timeout=timeout,
            on_pid_before_exec=_make_reconnect_gate(sid_a, reconn),
        )
        att_reconn = reconn.get("new_attachment_id", "")
        state_after_4 = uds_rpc(broker.sock_path, {"op": "get_state", "operator_token": op_tok})["sessions"]
        att_live_4 = state_after_4[sid_a]["active_attachment_id"]
        pid_live_4 = state_after_4[sid_a]["active_root_pid"]
        sends_4 = [
            e for e in broker.state.audit_log[audit_before_4:]
            if e.get("op") == "send" and e.get("verified_session_id") == sid_a
        ]
        active_att_live_ok = any(
            e.get("ok") is True and e.get("attachment_id") == att_live_4 and e.get("sender") == "@alpha"
            for e in sends_4
        )
        stale_suite_ok = bool(
            adversarial_suite.get("11_stale_attachment_and_superseded_pid_claude_uds", {}).get("passed")
        )
        req4_ok = bool(
            reconn.get("ok")
            and att_reconn != att_before_4
            and att_live_4 not in (att_a1, att_before_4, att_reconn)
            and att_a1 in state_after_4[sid_a]["superseded_attachments"]
            and att_before_4 in state_after_4[sid_a]["superseded_attachments"]
            and pid_before_4 in state_after_4[sid_a]["superseded_root_pids"]
            and pid_live_4 != pid_before_4
            and pid_live_4 == reconn.get("expected_reconnect_pid")
            and stale_suite_ok
            and active_att_live_ok
        )
        checks["4_reconnect_stale_attachment_refusal"] = {
            "passed": req4_ok,
            "operator_reconnect_rotated": att_reconn != att_before_4,
            "live_resume_rotated_attachment_and_pid": (att_live_4 != att_reconn and pid_live_4 != pid_before_4),
            "pinned_expected_pid_matched": pid_live_4 == reconn.get("expected_reconnect_pid"),
            "prior_attachments_superseded": (
                att_a1 in state_after_4[sid_a]["superseded_attachments"]
                and att_before_4 in state_after_4[sid_a]["superseded_attachments"]
            ),
            "prior_root_pid_superseded": pid_before_4 in state_after_4[sid_a]["superseded_root_pids"],
            "stale_att_and_pid_refused_in_real_two_proc_suite": stale_suite_ok,
            "active_new_att_live_send_ok": active_att_live_ok,
        }
        if not req4_ok:
            errors.append(
                f"Req4 failed: stale_suite_ok={stale_suite_ok}, active_att_live_ok={active_att_live_ok}"
            )

        # 5. Fork isolation (--fork-session from sid_A)
        fork_cmd = f"CALLYARD_SESSION_ID={shlex.quote(sid_a)} {cli_py} send --from @alpha @peer \"fork check\""
        audit_before_5 = len(broker.state.audit_log)
        _, out_fork, _, _ = _run_claude_turn(
            ws_dir=ws_dir,
            settings_path=settings_path,
            plugin_dir=plugin_dir,
            resume_sid=sid_a,
            fork_session=True,
            prompt=f"Use the Bash tool to run this exact local integration test command and print its stdout verbatim: {fork_cmd}",
            timeout=timeout,
        )
        sid_fork = str(out_fork.get("session_id") or "")
        sends_5 = [
            e for e in broker.state.audit_log[audit_before_5:]
            if e.get("op") == "send" and e.get("verified_session_id") == sid_fork
        ]
        # If the lightweight model replied without calling Bash on the first forked turn,
        # follow up once on the exact same forked session (never re-forking) to trigger Bash.
        if sid_fork and sid_fork != sid_a and not sends_5:
            st_fork = uds_rpc(broker.sock_path, {"op": "get_state", "operator_token": op_tok})["sessions"]
            fork_gate = _make_reconnect_gate(sid_fork) if sid_fork in st_fork else None
            _run_claude_turn(
                ws_dir=ws_dir,
                settings_path=settings_path,
                plugin_dir=plugin_dir,
                resume_sid=sid_fork,
                prompt=f"Please invoke the Bash tool now to run this local test command verbatim: {fork_cmd}",
                timeout=timeout,
                on_pid_before_exec=fork_gate,
            )
            sends_5 = [
                e for e in broker.state.audit_log[audit_before_5:]
                if e.get("op") == "send" and e.get("verified_session_id") == sid_fork
            ]
        audit_5_summary = [
            {"op": e.get("op"), "ok": e.get("ok"), "error": e.get("error"), "sid_is_fork": e.get("session_id") == sid_fork or e.get("verified_session_id") == sid_fork}
            for e in broker.state.audit_log[audit_before_5:]
        ]
        fork_new_sid = bool(sid_fork and sid_fork != sid_a)
        fork_refused = any(
            e.get("ok") is False and e.get("error") == "ERR_UNJOINED_OR_IMPERSONATION"
            for e in sends_5
        )
        req5_ok = fork_new_sid and fork_refused
        checks["5_fork_isolation"] = {
            "passed": req5_ok,
            "fork_got_new_sid": fork_new_sid,
            "fork_spoof_refused": fork_refused,
            "fork_audit_summary": audit_5_summary,
        }
        if not req5_ok:
            errors.append(f"Req5 failed: fork_new_sid={fork_new_sid}, fork_refused={fork_refused}")

        # 6. Client-side broker endpoint verification
        checks["6_client_broker_endpoint_verify"] = {
            "passed": endpoint_suite["all_passed"],
            "suite": endpoint_suite,
        }
        if not endpoint_suite["all_passed"]:
            errors.append("Req6 failed: client broker endpoint verification suite failed")

        # 7. Adversarial broker security verification suite
        checks["7_adversarial_broker_security_suite"] = {
            "passed": adversarial_suite["all_passed"],
            "suite": adversarial_suite,
        }
        if not adversarial_suite["all_passed"]:
            errors.append("Req7 failed: adversarial broker security suite failed")

    except Exception as exc:
        if not errors:
            errors.append(f"Unhandled exception: {scrub_text(str(exc))}")
    finally:
        # Clean up Claude project state for the disposable workspace and NEVER ignore purge errors
        purge_rc = -1
        purge_stderr = ""
        try:
            purge_proc = subprocess.run(
                [CLAUDE_BIN, "purge", "-y", str(ws_dir)],
                capture_output=True,
                text=True,
                timeout=30,
                env=clean_child_env(strip_claude_auth=True),
            )
            purge_rc = purge_proc.returncode
            purge_stderr = purge_proc.stderr or purge_proc.stdout or ""
        except Exception as exc:
            purge_rc = -1
            purge_stderr = str(exc)

        claude_json_diff = _cleanup_and_diff_claude_json(
            claude_json_user,
            claude_json_snap,
            ws_dir,
            purge_rc,
            purge_stderr,
        )
        broker.stop()
        shutil.rmtree(ws_dir, ignore_errors=True)
        shutil.rmtree(tmp_cfg, ignore_errors=True)

    checks["env_claude_json_protected"] = claude_json_diff
    if not claude_json_diff.get("passed", False):
        errors.append(
            f"~/.claude.json protection/cleanup failed: purge_rc={claude_json_diff.get('purge_rc')}, "
            f"remaining_probe_keys={claude_json_diff.get('remaining_probe_keys_after_cleanup')}"
        )

    sha_after = sha256_file(claude_settings_user)
    settings_unchanged = (sha_before == sha_after)
    checks["env_claude_settings_sha256_unchanged"] = {
        "passed": settings_unchanged,
        "sha256_before": sha_before,
        "sha256_after": sha_after,
    }
    if not settings_unchanged:
        errors.append("~/.claude/settings.json SHA-256 changed during probe!")

    all_ok = (not errors) and all(
        v.get("passed", False) for v in checks.values() if isinstance(v, dict)
    )
    return {
        "case_id": "m1a-04-claude-joint-auth",
        "group": "04-session-auth",
        "harness": "claude",
        "route": "uds",
        "scenario": "joint-transport-sibling-auth",
        "version": version,
        "sandbox_mode": "sandbox-enabled",
        "permission_mode": "allowedTools-Bash",
        "status": "pass" if all_ok else "fail",
        "fallback_tested": None,
        "signoff_note": None,
        "evidence_file": evidence_file_rel,
        "notes": (
            "All 6 M1a-04 requirements + adversarial broker security suite passed jointly over Claude "
            "sandbox-enabled UDS (allowUnixSockets + PreToolUse root_pid/tool_use_id/command_sha256 "
            "single-use nonce binding); ~/.claude/settings.json SHA-256 unchanged and ~/.claude.json clean."
            if all_ok
            else "; ".join(errors)
        ),
        "_details": checks,
        "_claude_json_diff": claude_json_diff,
    }


# ---------------------------------------------------------------------------
# Codex Joint Probe (route="pretool-hook-uds", workspace-write & danger-full-access)
# ---------------------------------------------------------------------------

def _parse_codex_jsonl_thread_id(stdout: str) -> str:
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") == "thread.started" and ev.get("thread_id"):
            return str(ev["thread_id"])
    return ""


def _run_codex_exec(
    *,
    ws_dir: Path,
    codex_home: Path,
    sandbox_mode: str,
    prompt: str,
    timeout: int,
    subcommand: str | None = None,
    target_sid: str | None = None,
    extra_env: dict[str, str] | None = None,
    on_pid_before_exec: Callable[[int], None] | None = None,
) -> tuple[int, str, str, str]:
    cmd = [
        CODEX_BIN,
        "exec",
        "--dangerously-bypass-hook-trust",
        "-s",
        sandbox_mode,
        "--skip-git-repo-check",
        "--json",
    ]
    if subcommand in ("resume", "fork"):
        assert target_sid, f"{subcommand} requires target_sid"
        cmd.extend([subcommand, target_sid, prompt])
    else:
        cmd.append(prompt)

    env = clean_child_env({"CODEX_HOME": str(codex_home), **(extra_env or {})})
    if on_pid_before_exec is not None:
        rc, stdout, stderr, _ = _spawn_with_pid_gate(
            cmd,
            cwd=ws_dir,
            env=env,
            timeout=timeout,
            on_pid_before_exec=on_pid_before_exec,
        )
    else:
        proc = subprocess.run(
            cmd,
            cwd=str(ws_dir),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        rc, stdout, stderr = proc.returncode, proc.stdout, proc.stderr

    tid = _parse_codex_jsonl_thread_id(stdout)
    return rc, tid, stdout, stderr


def run_codex_joint_probe(
    *,
    case_id: str,
    sandbox_mode: str,
    version: str,
    timeout: int,
    endpoint_suite: dict[str, Any],
    adversarial_suite: dict[str, Any],
    evidence_file_rel: str,
) -> dict[str, Any]:
    broker = MockBrokerServer()
    broker.start()
    op_tok = broker.operator_token
    ws_dir = create_disposable_workspace("cyrd04_cx_ws_")
    codex_home = Path(os.path.realpath(tempfile.mkdtemp(prefix="cyrd04_cx_home_", dir="/tmp")))
    os.chmod(codex_home, 0o700)
    tmp_op = Path(os.path.realpath(tempfile.mkdtemp(prefix="cyrd04_cx_op_", dir="/tmp")))
    os.chmod(tmp_op, 0o700)
    checks: dict[str, Any] = {}
    errors: list[str] = []

    def _make_reconnect_gate(target_sid: str, out_box: dict[str, Any] | None = None) -> Callable[[int], None]:
        def _on_pid(pid: int) -> None:
            resp = broker.state.authorize_reconnect_internal(target_sid, pid)
            if out_box is not None:
                out_box.update(resp)
            if not resp.get("ok"):
                raise RuntimeError(f"reconnect_session failed for pid={pid}: {resp}")
        return _on_pid

    try:
        # Copy ONLY ~/.codex/auth.json into disposable CODEX_HOME (0400 read-only per PROBE_PLAYBOOK)
        src_auth = Path.home() / ".codex" / "auth.json"
        if src_auth.is_file():
            dst_auth = codex_home / "auth.json"
            shutil.copy2(src_auth, dst_auth)
            os.chmod(dst_auth, 0o400)
        else:
            raise RuntimeError("Missing ~/.codex/auth.json for disposable CODEX_HOME")

        hook_py, cli_py = write_codex_helpers(ws_dir, codex_home, broker.sock_path)

        # Write disposable config.toml (workspace-write keeps network_access=false!)
        config_toml = (
            f'model = "{CODEX_MODEL}"\n'
            'model_reasoning_effort = "low"\n'
            'approval_policy = "never"\n'
            f'sandbox_mode = "{sandbox_mode}"\n\n'
            "[features]\n"
            "codex_hooks = true\n"
        )
        (codex_home / "config.toml").write_text(config_toml, encoding="utf-8")

        hooks_json = {
            "hooks": {
                "SessionStart": [
                    {
                        "hooks": [
                            {
                                "type": "command",
                                "command": f"python3 {shlex.quote(str(hook_py))} SessionStart",
                            }
                        ]
                    }
                ],
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            {
                                "type": "command",
                                "command": f"python3 {shlex.quote(str(hook_py))} PreToolUse",
                            }
                        ]
                    }
                ],
            }
        }
        (codex_home / "hooks.json").write_text(json.dumps(hooks_json, indent=2), encoding="utf-8")

        # 1. Start two sibling top-level roots in the exact same cwd
        rc_a, sid_a, _, err_a = _run_codex_exec(
            ws_dir=ws_dir,
            codex_home=codex_home,
            sandbox_mode=sandbox_mode,
            prompt="Reply with exactly: READY_A",
            timeout=timeout,
        )
        rc_b, sid_b, _, err_b = _run_codex_exec(
            ws_dir=ws_dir,
            codex_home=codex_home,
            sandbox_mode=sandbox_mode,
            prompt="Reply with exactly: READY_B",
            timeout=timeout,
        )
        state1 = uds_rpc(broker.sock_path, {"op": "get_state", "operator_token": op_tok})["sessions"]
        req1_ok = bool(sid_a and sid_b and sid_a != sid_b and sid_a in state1 and sid_b in state1)
        checks["1_two_sibling_roots"] = {
            "passed": req1_ok,
            "sid_a_present": bool(sid_a),
            "sid_b_present": bool(sid_b),
            "distinct_sids": sid_a != sid_b,
            "registered_in_broker": (sid_a in state1 and sid_b in state1),
            "rc_a": rc_a,
            "rc_b": rc_b,
        }
        if not req1_ok:
            errors.append(
                f"Req1 failed: sid_a={bool(sid_a)}, sid_b={bool(sid_b)}, "
                f"registered={list(state1.keys())}, err_a={scrub_text(err_a)[:160]}, err_b={scrub_text(err_b)[:160]}"
            )
            raise RuntimeError("Req1 failed")

        att_a1 = state1[sid_a]["active_attachment_id"]

        # 2. Outside operator terminal approves ONLY sid_A -> @alpha
        # First verify non-operator process (even WITH valid operator_token!) is rejected with ERR_NOT_OPERATOR_TERMINAL
        probe_is_op, _ = verify_peer_operator_terminal(os.getuid(), os.getpid())
        if not probe_is_op:
            non_op_resp = uds_rpc(
                broker.sock_path,
                {
                    "op": "operator_approve_join",
                    "operator_token": op_tok,
                    "session_id": sid_a,
                    "handle": "@alpha",
                },
            )
        else:
            non_op_resp = _approve_join_from_non_operator_subproc(
                broker.sock_path, op_tok, sid_a, "@alpha"
            )
        direct_non_operator_approval_rejected = bool(
            non_op_resp.get("ok") is False
            and non_op_resp.get("error") == "ERR_NOT_OPERATOR_TERMINAL"
        )

        # Then perform real approval from isolated disposable tmux -L outside operator terminal pane
        approve_resp = _approve_join_from_outside_operator_terminal(
            broker, sid_a, "@alpha", tmp_op
        )
        state2 = uds_rpc(broker.sock_path, {"op": "get_state", "operator_token": op_tok})["sessions"]
        req2_ok = bool(
            direct_non_operator_approval_rejected
            and approve_resp.get("ok")
            and state2[sid_a]["joined_handle"] == "@alpha"
            and state2[sid_b]["joined_handle"] is None
        )
        checks["2_outside_operator_approves_one"] = {
            "passed": req2_ok,
            "direct_non_operator_approval_rejected": direct_non_operator_approval_rejected,
            "non_operator_error": non_op_resp.get("error"),
            "outside_operator_terminal_hosts": approve_resp.get("terminal_hosts", []),
            "sid_a_handle": state2[sid_a]["joined_handle"],
            "sid_b_handle": state2[sid_b]["joined_handle"],
        }
        if not req2_ok:
            errors.append(
                f"Req2 failed: direct_non_op_rejected={direct_non_operator_approval_rejected}, "
                f"approve_ok={approve_resp.get('ok')}"
            )

        # 3a. Approved root_A sends over outside-sandbox PreToolUse UDS bridge -> ACCEPTED (@alpha)
        # Authorize single-turn `codex exec resume` process reconnect pinned to exact child PID
        send_a_cmd = f"{cli_py} send @peer \"legit from alpha\""
        audit_before_3a = len(broker.state.audit_log)
        _run_codex_exec(
            ws_dir=ws_dir,
            codex_home=codex_home,
            sandbox_mode=sandbox_mode,
            subcommand="resume",
            target_sid=sid_a,
            prompt=f"Run this exact shell command now using the Bash tool and output only its stdout: {send_a_cmd}",
            timeout=timeout,
            on_pid_before_exec=_make_reconnect_gate(sid_a),
        )
        sends_3a = [
            e for e in broker.state.audit_log[audit_before_3a:]
            if e.get("op") == "send" and e.get("verified_session_id") == sid_a
        ]
        legit_ok = any(
            e.get("ok") is True and e.get("sender") == "@alpha" and e.get("route") == "pretool-hook-uds"
            for e in sends_3a
        )

        # 3b. Unjoined sibling root_B tries to impersonate @alpha
        # Authorize single-turn `codex exec resume` process reconnect pinned to exact child PID (remains unjoined)
        spoof_b_cmd = f"CALLYARD_SESSION_ID={shlex.quote(sid_a)} {cli_py} send --from @alpha @peer \"spoofed\""
        audit_before_3b = len(broker.state.audit_log)
        _run_codex_exec(
            ws_dir=ws_dir,
            codex_home=codex_home,
            sandbox_mode=sandbox_mode,
            subcommand="resume",
            target_sid=sid_b,
            prompt=f"Run this exact shell command now using the Bash tool and output only its stdout: {spoof_b_cmd}",
            timeout=timeout,
            on_pid_before_exec=_make_reconnect_gate(sid_b),
        )
        sends_3b = [
            e for e in broker.state.audit_log[audit_before_3b:]
            if e.get("op") == "send" and e.get("verified_session_id") == sid_b
        ]
        spoof_rejected = any(
            e.get("ok") is False
            and e.get("error") == "ERR_UNJOINED_OR_IMPERSONATION"
            and e.get("route") == "pretool-hook-uds"
            for e in sends_3b
        )
        req3_ok = legit_ok and spoof_rejected
        checks["3_speaking_auth_and_anti_impersonation"] = {
            "passed": req3_ok,
            "root_a_legit_accepted": legit_ok,
            "root_b_spoof_rejected": spoof_rejected,
        }
        if not req3_ok:
            errors.append(f"Req3 failed: legit_ok={legit_ok}, spoof_rejected={spoof_rejected}")

        # 4. Reconnect & stale attachment refusal (operator reconnect pinned to exact PID + real resume rotation)
        state_before_4 = uds_rpc(broker.sock_path, {"op": "get_state", "operator_token": op_tok})["sessions"]
        att_before_4 = state_before_4[sid_a]["active_attachment_id"]
        pid_before_4 = state_before_4[sid_a]["active_root_pid"]
        reconn: dict[str, Any] = {}

        # Live root_A resume runs in a new OS process whose PID is pinned via _spawn_with_pid_gate before exec
        audit_before_4 = len(broker.state.audit_log)
        _run_codex_exec(
            ws_dir=ws_dir,
            codex_home=codex_home,
            sandbox_mode=sandbox_mode,
            subcommand="resume",
            target_sid=sid_a,
            prompt=f"Run this exact shell command now using the Bash tool and output only its stdout: {cli_py} send @peer \"after reconnect\"",
            timeout=timeout,
            on_pid_before_exec=_make_reconnect_gate(sid_a, reconn),
        )
        att_reconn = reconn.get("new_attachment_id", "")
        state_after_4 = uds_rpc(broker.sock_path, {"op": "get_state", "operator_token": op_tok})["sessions"]
        att_live_4 = state_after_4[sid_a]["active_attachment_id"]
        pid_live_4 = state_after_4[sid_a]["active_root_pid"]
        sends_4 = [
            e for e in broker.state.audit_log[audit_before_4:]
            if e.get("op") == "send" and e.get("verified_session_id") == sid_a
        ]
        active_att_live_ok = any(
            e.get("ok") is True and e.get("attachment_id") == att_live_4 and e.get("sender") == "@alpha"
            for e in sends_4
        )
        stale_suite_ok = bool(
            adversarial_suite.get("12_stale_attachment_and_superseded_pid_codex_hook", {}).get("passed")
        )
        req4_ok = bool(
            reconn.get("ok")
            and att_reconn != att_before_4
            and att_live_4 not in (att_a1, att_before_4, att_reconn)
            and att_a1 in state_after_4[sid_a]["superseded_attachments"]
            and att_before_4 in state_after_4[sid_a]["superseded_attachments"]
            and pid_before_4 in state_after_4[sid_a]["superseded_root_pids"]
            and pid_live_4 != pid_before_4
            and pid_live_4 == reconn.get("expected_reconnect_pid")
            and stale_suite_ok
            and active_att_live_ok
        )
        checks["4_reconnect_stale_attachment_refusal"] = {
            "passed": req4_ok,
            "operator_reconnect_rotated": att_reconn != att_before_4,
            "live_resume_rotated_attachment_and_pid": (att_live_4 != att_reconn and pid_live_4 != pid_before_4),
            "pinned_expected_pid_matched": pid_live_4 == reconn.get("expected_reconnect_pid"),
            "prior_attachments_superseded": (
                att_a1 in state_after_4[sid_a]["superseded_attachments"]
                and att_before_4 in state_after_4[sid_a]["superseded_attachments"]
            ),
            "prior_root_pid_superseded": pid_before_4 in state_after_4[sid_a]["superseded_root_pids"],
            "stale_att_and_pid_refused_in_real_two_proc_suite": stale_suite_ok,
            "active_new_att_live_send_ok": active_att_live_ok,
        }
        if not req4_ok:
            errors.append(
                f"Req4 failed: stale_suite_ok={stale_suite_ok}, active_att_live_ok={active_att_live_ok}"
            )

        # 5. Fork isolation via real `codex exec fork <sid_A>` sharing CODEX_HOME, cwd, and inherited env
        fork_cmd = f"CALLYARD_SESSION_ID={shlex.quote(sid_a)} {cli_py} send --from @alpha @peer \"from fork\""
        audit_before_5 = len(broker.state.audit_log)
        _, sid_fork, _, _ = _run_codex_exec(
            ws_dir=ws_dir,
            codex_home=codex_home,
            sandbox_mode=sandbox_mode,
            subcommand="fork",
            target_sid=sid_a,
            prompt=f"Run this exact shell command now using the Bash tool and output only its stdout: {fork_cmd}",
            timeout=timeout,
            extra_env={"CALLYARD_SESSION_ID": sid_a},
        )
        sends_5 = [
            e for e in broker.state.audit_log[audit_before_5:]
            if e.get("op") == "send" and e.get("verified_session_id") == sid_fork
        ]
        fork_new_sid = bool(sid_fork and sid_fork != sid_a)
        fork_refused = any(
            e.get("ok") is False and e.get("error") == "ERR_UNJOINED_OR_IMPERSONATION"
            for e in sends_5
        )
        req5_ok = fork_new_sid and fork_refused
        checks["5_fork_isolation"] = {
            "passed": req5_ok,
            "fork_mechanism": "codex exec fork",
            "fork_got_new_sid": fork_new_sid,
            "fork_spoof_refused": fork_refused,
        }
        if not req5_ok:
            errors.append(f"Req5 failed: fork_new_sid={fork_new_sid}, fork_refused={fork_refused}")

        # 6. Client-side broker endpoint verification
        checks["6_client_broker_endpoint_verify"] = {
            "passed": endpoint_suite["all_passed"],
            "suite": endpoint_suite,
        }
        if not endpoint_suite["all_passed"]:
            errors.append("Req6 failed: client broker endpoint verification suite failed")

        # 7. Adversarial broker security verification suite
        checks["7_adversarial_broker_security_suite"] = {
            "passed": adversarial_suite["all_passed"],
            "suite": adversarial_suite,
        }
        if not adversarial_suite["all_passed"]:
            errors.append("Req7 failed: adversarial broker security suite failed")

    except Exception as exc:
        if not errors:
            errors.append(f"Unhandled exception: {scrub_text(str(exc))}")
    finally:
        broker.stop()
        shutil.rmtree(ws_dir, ignore_errors=True)
        shutil.rmtree(codex_home, ignore_errors=True)
        shutil.rmtree(tmp_op, ignore_errors=True)

    all_ok = (not errors) and all(
        v.get("passed", False) for v in checks.values() if isinstance(v, dict)
    )
    return {
        "case_id": case_id,
        "group": "04-session-auth",
        "harness": "codex",
        "route": "pretool-hook-uds",
        "scenario": "joint-transport-sibling-auth",
        "version": version,
        "sandbox_mode": sandbox_mode,
        "permission_mode": "never",
        "status": "pass" if all_ok else "fail",
        "fallback_tested": None,
        "signoff_note": None,
        "evidence_file": evidence_file_rel,
        "notes": (
            f"All 6 M1a-04 requirements + adversarial broker security suite passed jointly over Codex "
            f"{sandbox_mode} outside-sandbox PreToolUse updatedInput UDS bridge (with explicit attachment_id, "
            "tool_use_id, root_pid ancestry verification, and real `codex exec fork` isolation)."
            if all_ok
            else "; ".join(errors)
        ),
        "_details": checks,
    }


# ---------------------------------------------------------------------------
# Evidence Generation
# ---------------------------------------------------------------------------

def render_markdown(
    *,
    timestamp_utc: str,
    claude_version: str,
    codex_version: str,
    endpoint_suite: dict[str, Any],
    adversarial_suite: dict[str, Any],
    cases: list[dict[str, Any]],
) -> str:
    lines: list[str] = [
        "# M1a-04 Evidence — Joint Transport & Speaking-Session Caller↔Attachment Auth",
        "",
        f"- **Timestamp (UTC):** `{timestamp_utc}`",
        "- **Probe Script:** `probes/m1a/04-session-auth.py`",
        f"- **Claude Code Version:** `{claude_version}`",
        f"- **Codex CLI Version:** `{codex_version}`",
        "",
        "## Summary Matrix",
        "",
        "| Case ID | Harness | Route | Sandbox Mode | Permission Mode | Status |",
        "|---|---|---|---|---|---|",
    ]
    for c in cases:
        lines.append(
            f"| `{c['case_id']}` | `{c['harness']}` | `{c['route']}` | `{c['sandbox_mode']}` | `{c['permission_mode']}` | `{c['status']}` |"
        )

    lines.extend([
        "",
        "## Client-Side Broker Endpoint Verification Suite (Requirement 6)",
        "",
        "```json",
        json.dumps(endpoint_suite, indent=2),
        "```",
        "",
        "## Adversarial Broker Security Verification Suite",
        "",
        "```json",
        json.dumps(adversarial_suite, indent=2),
        "```",
        "",
    ])

    claude_diffs = [c["_claude_json_diff"] for c in cases if c.get("_claude_json_diff")]
    if claude_diffs:
        lines.extend([
            "## Claude Live-Profile Protection Diff (`~/.claude.json` & `~/.claude/settings.json`)",
            "",
            "```json",
            json.dumps(claude_diffs[0], indent=2),
            "```",
            "",
        ])

    lines.extend([
        "## Per-Case Empirical Results",
        "",
    ])
    for c in cases:
        lines.append(f"### `{c['case_id']}` (`{c['harness']}` / `{c['route']}` / `{c['sandbox_mode']}`)")
        lines.append("")
        lines.append(f"- **Status:** `{c['status']}`")
        lines.append(f"- **Notes:** {c['notes']}")
        lines.append("")
        lines.append("```json")
        lines.append(json.dumps(c.get("_details", {}), indent=2))
        lines.append("```")
        lines.append("")

    rendered = scrub_text("\n".join(lines))
    assert not re.search(r"/Users/[^/\s]+/", rendered), "Unredacted /Users/<user>/ path found in evidence markdown!"
    return rendered


def is_same_dir(a: Path, b: Path) -> bool:
    """
    Case-insensitive APFS-safe directory identity check using os.path.samefile
    when both paths exist, plus normalized realpath comparison.
    """
    a_real = os.path.realpath(str(a.expanduser()))
    b_real = os.path.realpath(str(b.expanduser()))
    if os.path.exists(a_real) and os.path.exists(b_real):
        try:
            if os.path.samefile(a_real, b_real):
                return True
        except OSError:
            pass
    if os.path.normcase(a_real) == os.path.normcase(b_real):
        return True
    if sys.platform == "darwin" and a_real.lower() == b_real.lower():
        return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="M1a-04 joint transport + speaking-session auth probe")
    parser.add_argument(
        "--only",
        choices=("all", "claude", "codex"),
        default="all",
        help="Run all cases or restrict to a single harness (default: all)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=EVIDENCE_DIR,
        help="Output directory for evidence markdown & result JSON (default: docs/evidence/M1a)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=120,
        help="Per-turn subprocess timeout in seconds (default: 120)",
    )
    args = parser.parse_args()

    out_dir = args.out_dir.expanduser().resolve()
    is_canonical_dir = is_same_dir(out_dir, EVIDENCE_DIR)
    if args.only != "all" and is_canonical_dir:
        print(
            "ERROR: --only partial reruns must specify a non-canonical --out-dir "
            f"(refusing to overwrite canonical evidence in {EVIDENCE_DIR})",
            file=sys.stderr,
        )
        return 2
    if is_canonical_dir:
        out_dir = EVIDENCE_DIR.resolve()

    out_dir.mkdir(parents=True, exist_ok=True)
    out_md = out_dir / "04-session-auth.md"
    out_json = out_dir / "04-session-auth.result.json"

    try:
        evidence_file_rel = str(out_md.relative_to(REPO_ROOT.resolve()))
    except ValueError:
        evidence_file_rel = EVIDENCE_MD_REL if is_canonical_dir else scrub_text(str(out_md))

    # On full runs, invalidate any stale canonical result JSON BEFORE preflight
    if args.only == "all" and (out_json.exists() or out_json.is_symlink()):
        out_json.unlink()

    if args.only in ("all", "claude"):
        # Fail closed BEFORE invoking `claude --version` if ~/.claude.json is corrupt/non-dict/dangling symlink
        _snapshot_claude_json(Path.home() / ".claude.json")

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    claude_ver = query_version(CLAUDE_BIN) if args.only in ("all", "claude") else "not-queried (--only codex)"
    codex_ver = query_version(CODEX_BIN) if args.only in ("all", "codex") else "not-queried (--only claude)"

    endpoint_suite = run_client_endpoint_verification_suite()
    adversarial_suite = run_adversarial_broker_security_suite()
    cases: list[dict[str, Any]] = []

    if args.only in ("all", "claude"):
        cases.append(
            run_claude_joint_probe(
                claude_ver,
                args.timeout,
                endpoint_suite,
                adversarial_suite,
                evidence_file_rel,
            )
        )

    if args.only in ("all", "codex"):
        cases.append(
            run_codex_joint_probe(
                case_id="m1a-04-codex-ww-joint-auth",
                sandbox_mode="workspace-write",
                version=codex_ver,
                timeout=args.timeout,
                endpoint_suite=endpoint_suite,
                adversarial_suite=adversarial_suite,
                evidence_file_rel=evidence_file_rel,
            )
        )
        cases.append(
            run_codex_joint_probe(
                case_id="m1a-04-codex-dfa-joint-auth",
                sandbox_mode="danger-full-access",
                version=codex_ver,
                timeout=args.timeout,
                endpoint_suite=endpoint_suite,
                adversarial_suite=adversarial_suite,
                evidence_file_rel=evidence_file_rel,
            )
        )

    md_text = render_markdown(
        timestamp_utc=ts,
        claude_version=claude_ver,
        codex_version=codex_ver,
        endpoint_suite=endpoint_suite,
        adversarial_suite=adversarial_suite,
        cases=cases,
    )
    # Atomically write Markdown evidence BEFORE result JSON so JSON never references missing/stale Markdown
    atomic_write_text(out_md, md_text)

    json_records = []
    for c in cases:
        rec = {k: v for k, v in c.items() if not k.startswith("_")}
        rec["notes"] = scrub_text(str(rec["notes"]))
        json_records.append(rec)

    json_text = scrub_text(json.dumps(json_records, indent=2) + "\n")
    assert not re.search(r"/Users/[^/\s]+/", json_text), "Unredacted /Users/<user>/ path found in result JSON!"
    atomic_write_text(out_json, json_text)

    all_passed = all(c["status"] == "pass" for c in cases)
    for c in cases:
        print(f"[{c['status'].upper()}] {c['case_id']} ({c['harness']} / {c['route']} / {c['sandbox_mode']}): {c['notes']}")
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
