#!/usr/bin/env python3
r"""
Shared safety, isolation, redaction, persistence, proxy, and PTY primitives
for Callyard M1b empirical qualification probes (`probes/m1b/*.py`).

Addresses M1b cross-vendor review findings uniformly:
  - H1: Exception-safe `ClaudeConfigGuard` with `0600` durable backup, `fcntl.flock`,
        outermost `finally` restoration, absent-file handling, concurrent-operator-edit
        surgical preservation, and `~/.claude/settings.json` SHA-256 verification.
  - M1: Centralized `make_disposable_env()` stripping inherited harness env vars and
        isolating config/agent dirs + `ProfileWatchdog` verifying zero mutations to real
        operator profiles (`~/.pi`, `~/.omp`, `~/.config/opencode`, `~/.codex`, `~/.claude`).
  - M5: Counted `PtySession` (every PTY write increments `stdin_bytes_written`) with
        distinct active-viewport (`pyte.Screen.display`) vs full-scrollback inspection.
  - M6: `derive_launch_metadata()` computing `permission_mode` and `sandbox_mode` directly
        from actual CLI flags / config dictionaries.
  - M8: Comprehensive `redact()` / `assert_redacted()` handling terminal `/Users/<name>`
        (with or without trailing slash), JSON-escaped `\/Users\/<name>`, URL-encoded
        `%2FUsers%2F<name>`, and common credential/token patterns.
  - H2/H3: Real `SQLiteBrokerStore` (`WAL`, `synchronous=FULL`) for true service-restart
        recovery of persisted `compaction_epoch` / `last_guided_epoch` & message records.
  - H4: Dynamic `resolve_pi_tools_dir()` parsing the live `pi` launcher (never hardcoding
        a version string) and failing closed when the installed tools directory is missing.
  - H6: `OpenScaleRecordingProxy` recording exact outgoing LLM system prompt & tool
        inventory SHA-256 digests for baseline vs installed-unjoined comparisons.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import http.client
import json
import os
import pty
import re
import secrets
import select
import shutil
import signal
import socket
import socketserver
import sqlite3
import ssl
import subprocess
import tempfile
import termios
import threading
import time
import unicodedata
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
OPENSCALE_UPSTREAM_HOST = "api.openscale.so"
OPENSCALE_UPSTREAM_BASE = "https://api.openscale.so/v1"
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# ---------------------------------------------------------------------------
# Hashing & Private Atomic Writes
# ---------------------------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_str(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write bytes with exact initial file permissions (never umask-exposed)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fd = -1
    try:
        fd = os.open(
            str(tmp_path),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            mode,
        )
        # Ensure exact mode regardless of process umask
        os.fchmod(fd, mode)
        view = memoryview(data)
        total = 0
        while total < len(view):
            written = os.write(fd, view[total:])
            if written <= 0:
                raise OSError("short write during atomic_write_bytes")
            total += written
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(str(tmp_path), str(path))
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def atomic_write_text(path: Path, content: str, *, mode: int = 0o644) -> None:
    atomic_write_bytes(path, content.encode("utf-8"), mode=mode)


# ---------------------------------------------------------------------------
# Comprehensive Redaction & Leak Detection (M8)
# ---------------------------------------------------------------------------

_RAW_HOME_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+(?:/|(?![A-Za-z0-9._-]))")
_JSON_ESC_HOME_RE = re.compile(
    r"\\+/(?:Users|home)\\+/[A-Za-z0-9._-]+(?:\\+/|(?![A-Za-z0-9._-]))"
)
_UNICODE_ESC_HOME_RE = re.compile(
    r"\\u002[fF](?:Users|home)\\u002[fF][A-Za-z0-9._-]+"
)
_URL_ENC_HOME_RE = re.compile(
    r"%2[fF](?:Users|home)%2[fF][A-Za-z0-9._-]+"
)
_VAR_TMP_RE = re.compile(r"(?:/private)?/var/folders/[^/\s\"'\\]+/[^/\s\"'\\]+/T/")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_or_anthropic_key", re.compile(r"\bsk-(?:proj|ant|or-v1|live|test)?-?[A-Za-z0-9_-]{16,}\b")),
    ("github_pat", re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b", re.IGNORECASE)),
    (
        "basic_auth",
        re.compile(
            r"(?:Authorization\s*[:=]\s*[\"']?Basic\s+[A-Za-z0-9+/]{6,}={0,2}\b|\bBasic\s+[A-Za-z0-9+/]{12,}={0,2}\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "inline_env_secret",
        re.compile(
            r"(?:"
            r"[\"'][A-Za-z0-9_]+(?:_API_KEY|_ACCESS_TOKEN|_CSRF_TOKEN|_AUTH_TOKEN|_REFRESH_TOKEN|_SECRET_KEY|_TOKEN|_SECRET)[\"']\s*:\s*[\"'][A-Za-z0-9._\-/+=]{8,}[\"']"
            r"|\b[A-Za-z0-9_]+(?:_API_KEY|_ACCESS_TOKEN|_CSRF_TOKEN|_AUTH_TOKEN|_REFRESH_TOKEN|_SECRET_KEY|_TOKEN|_SECRET)\s*=\s*[\"']?[A-Za-z0-9._\-/+=]{8,}[\"']?"
            r"|(?:^|[\r\n])\s*[A-Za-z0-9_]+(?:_API_KEY|_ACCESS_TOKEN|_CSRF_TOKEN|_AUTH_TOKEN|_REFRESH_TOKEN|_SECRET_KEY|_TOKEN|_SECRET)\s*:\s*[\"']?[A-Za-z0-9._\-/+=]{8,}[\"']?(?=\s|$)"
            r")",
            re.IGNORECASE,
        ),
    ),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)


def _json_type_equal(a: Any, b: Any) -> bool:
    """Strict type-sensitive JSON equality (rejects Python `1 == True` / `0 == False` coercion)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_json_type_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_json_type_equal(x, y) for x, y in zip(a, b))
    return a == b


def _stat_sig(path: Path) -> tuple[int, int, int, int] | None:
    try:
        st = os.lstat(path)
        return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
    except FileNotFoundError:
        return None


def common_lib_sha256() -> str:
    """Return SHA-256 hex digest of this shared `_common.py` library (for verifier binding)."""
    return sha256_file(Path(__file__).resolve()) or ""


def _decode_unicode_escapes(text: str) -> str:
    return re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)


def redact(text: str) -> str:
    home = str(Path.home())
    repo = str(REPO_ROOT)
    out = text.replace(repo, "<repo>").replace(home, "<home>")
    out = out.replace(repo.replace("/", r"\/"), "<repo>").replace(home.replace("/", r"\/"), "<home>")
    if r"\u" in out:
        decoded_check = _decode_unicode_escapes(out).replace(r"\/", "/")
        if _RAW_HOME_RE.search(decoded_check):
            out = _RAW_HOME_RE.sub(lambda m: "<home>/" if m.group(0).endswith("/") else "<home>", decoded_check)
    out = _RAW_HOME_RE.sub(lambda m: "<home>/" if m.group(0).endswith("/") else "<home>", out)
    out = _JSON_ESC_HOME_RE.sub(
        lambda m: r"<home>\/" if m.group(0).endswith(r"\/") else "<home>", out
    )
    out = _UNICODE_ESC_HOME_RE.sub("<home>", out)
    out = _URL_ENC_HOME_RE.sub("<home>", out)
    out = _VAR_TMP_RE.sub("<tmp>/", out)
    out = _EMAIL_RE.sub("<email>", out)
    for label, pat in _SECRET_PATTERNS:
        out = pat.sub(f"<redacted:{label}>", out)
    return out


def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    return obj


def _extract_decoded_json_strings(text: str) -> list[str]:
    """Decode JSON-quoted string literals so mixed \\uXXXX / \\/ escapes inside JSON are inspected."""
    decoded: list[str] = []
    for raw_lit in re.findall(r'"(?:\\.|[^"\\\r\n])*"', text):
        if "\\" not in raw_lit and "%" not in raw_lit:
            continue
        try:
            val = json.loads(raw_lit)
            if isinstance(val, str):
                decoded.append(val)
        except Exception:
            pass
    return decoded


def scan_for_leaks(text: str) -> list[str]:
    """Return list of redaction/credential leak descriptions found in raw, unescaped, or decoded text."""
    findings: list[str] = []
    variants = [("raw", text)]
    if r"\/" in text or r"\u" in text:
        unesc = _decode_unicode_escapes(text).replace(r"\/", "/")
        variants.append(("json_unescaped", unesc))
    if "%2f" in text.lower() or "%20" in text.lower():
        variants.append(("url_decoded", urllib.parse.unquote(text)))
    decoded_lits = _extract_decoded_json_strings(text)
    if decoded_lits:
        variants.append(("json_strings", "\n".join(decoded_lits)))

    for view_name, sample in variants:
        for pat_name, pat in (
            ("raw_home_path", _RAW_HOME_RE),
            ("json_escaped_home_path", _JSON_ESC_HOME_RE),
            ("unicode_escaped_home_path", _UNICODE_ESC_HOME_RE),
            ("url_encoded_home_path", _URL_ENC_HOME_RE),
        ):
            m = pat.search(sample)
            if m:
                findings.append(f"{view_name}:{pat_name}:{m.group(0)!r}")
        for sec_name, pat in _SECRET_PATTERNS:
            m = pat.search(sample)
            if m:
                findings.append(f"{view_name}:{sec_name}:{m.group(0)[:12]!r}...")
    return findings


def assert_redacted(text: str, label: str) -> None:
    leaks = scan_for_leaks(text)
    if leaks:
        raise RuntimeError(f"Redaction check failed for {label}: {', '.join(leaks[:5])}")


# ---------------------------------------------------------------------------
# Exception-Safe Claude Configuration Guard (H1)
# ---------------------------------------------------------------------------


class ClaudeConfigGuard:
    """
    Exception-safe guard around `~/.claude.json` workspace-trust edits and
    `~/.claude/settings.json` integrity checks.

    Guarantees:
      1. Exclusive `fcntl.flock` lock before reading or modifying `~/.claude.json`.
      2. Durable `0600` backup created before the first mutation.
      3. Outermost `finally` (`__exit__`) runs unconditionally even on broker/session/
         purge exceptions or `KeyboardInterrupt`.
      4. Handles originally absent `~/.claude.json` (removes file if untouched by others).
      5. Preserves concurrent operator changes to `~/.claude.json` by surgically removing
         ONLY the probe's added `projects[<ws>]` keys when concurrent writes occurred.
      6. Verifies final `~/.claude.json` cleanliness and bit-for-bit `~/.claude/settings.json`
         hash equality; raises `RuntimeError` if any discrepancy remains.
    """

    def __init__(
        self,
        *,
        claude_json_path: Path | None = None,
        settings_json_path: Path | None = None,
        backup_dir: Path | None = None,
        lock_path: Path | None = None,
        _before_commit_hook: Callable[[str], None] | None = None,
    ) -> None:
        home = Path.home()
        self.claude_json_path = claude_json_path or (home / ".claude.json")
        self.settings_json_path = settings_json_path or (home / ".claude" / "settings.json")
        self.backup_dir = backup_dir or Path(tempfile.mkdtemp(prefix="cy-claude-guard-"))
        self._owns_backup_dir = backup_dir is None
        self.lock_path = lock_path or (self.claude_json_path.parent / ".callyard-claude-probe.lock")
        self._before_commit_hook = _before_commit_hook

        self._lock_fd: int | None = None
        self._entered = False
        self.orig_existed = False
        self.orig_bytes: bytes | None = None
        self.orig_sha256: str | None = None
        self.settings_orig_existed = False
        self.settings_orig_sha256: str | None = None
        self.backup_path: Path | None = None

        self.added_workspaces: list[str] = []
        self.orig_workspace_entries: dict[str, Any] = {}
        self.last_written_bytes: bytes | None = None
        self._expected_bytes: bytes | None = None
        self._external_edit_detected: bool = False
        self._orig_had_projects_key: bool = False
        self.restored_mode: str = "not_exited"
        self.exact_snapshot_restored: bool = False
        self.claude_json_verified_clean: bool = False
        self.settings_json_unchanged: bool = False
        self.exact_diff_keys: list[str] = []

    def __enter__(self) -> "ClaudeConfigGuard":
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.backup_dir, 0o700)
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        self._lock_fd = fd

        self.orig_existed = self.claude_json_path.is_file()
        if self.orig_existed:
            self.orig_bytes = self.claude_json_path.read_bytes()
            self.orig_sha256 = sha256_bytes(self.orig_bytes)
            self.backup_path = self.backup_dir / "claude.json.bak"
            atomic_write_bytes(self.backup_path, self.orig_bytes, mode=0o600)
            try:
                orig_obj = json.loads(self.orig_bytes.decode("utf-8")) if self.orig_bytes.strip() else {}
                self._orig_had_projects_key = isinstance(orig_obj, dict) and "projects" in orig_obj
            except Exception:
                self._orig_had_projects_key = False
        else:
            self.orig_bytes = None
            self.orig_sha256 = None
            self._orig_had_projects_key = False

        self._expected_bytes = self.orig_bytes
        self.settings_orig_existed = self.settings_json_path.is_file()
        self.settings_orig_sha256 = sha256_file(self.settings_json_path)
        self._entered = True
        return self

    def trust_workspace(self, workspace: Path) -> None:
        if not self._entered:
            raise RuntimeError("ClaudeConfigGuard.trust_workspace called outside `with` scope")
        ws_key = str(workspace.resolve())
        pre_exists = self.claude_json_path.is_file()
        pre_bytes = self.claude_json_path.read_bytes() if pre_exists else None

        # Detect any external writer change that occurred between `__enter__` (or prior trust) and now!
        if pre_bytes != self._expected_bytes:
            self._external_edit_detected = True
            if pre_bytes is not None:
                ext_bak = self.backup_dir / f"claude.json.external.{len(self.added_workspaces)}.bak"
                atomic_write_bytes(ext_bak, pre_bytes, mode=0o600)
            try:
                pre_obj = json.loads(pre_bytes.decode("utf-8")) if (pre_bytes and pre_bytes.strip()) else {}
                if isinstance(pre_obj, dict) and "projects" in pre_obj:
                    self._orig_had_projects_key = True
            except Exception:
                pass

        if pre_bytes is not None:
            cur_text = pre_bytes.decode("utf-8")
            data = json.loads(cur_text) if cur_text.strip() else {}
        else:
            data = {}
        projects = data.setdefault("projects", {})
        if ws_key not in self.added_workspaces:
            if ws_key in projects:
                self.orig_workspace_entries[ws_key] = projects[ws_key]
            self.added_workspaces.append(ws_key)
            self.exact_diff_keys.append(f"projects[{redact(ws_key)}]")
        projects[ws_key] = {
            "allowedTools": [],
            "hasTrustDialogAccepted": True,
            "hasCompletedProjectOnboarding": True,
        }
        payload = (json.dumps(data, indent=2) + "\n").encode("utf-8")
        atomic_write_bytes(self.claude_json_path, payload, mode=0o600)
        self.last_written_bytes = payload
        self._expected_bytes = payload

    def _restore_claude_json(self) -> None:
        if not self.added_workspaces:
            self.restored_mode = "no_mutation"
            cur_sha = sha256_file(self.claude_json_path)
            self.exact_snapshot_restored = (
                (not self.orig_existed and not self.claude_json_path.is_file())
                or (self.orig_existed and cur_sha == self.orig_sha256)
            )
            self.claude_json_verified_clean = self.exact_snapshot_restored
            return

        for _attempt in range(3):
            pre_stat = _stat_sig(self.claude_json_path)
            cur_exists = pre_stat is not None and self.claude_json_path.is_file()
            cur_bytes = self.claude_json_path.read_bytes() if cur_exists else None

            # External writer deleted the file -> preserve deletion
            if not cur_exists or cur_bytes is None:
                self.restored_mode = "operator_deleted_preserved"
                self.exact_snapshot_restored = not self.orig_existed
                self.claude_json_verified_clean = True
                return

            # Safe fast-path ONLY when ZERO external edits occurred before OR after trust_workspace()
            if not self._external_edit_detected and cur_bytes == self.last_written_bytes:
                action = "unlink_new" if not self.orig_existed else "restore_snapshot"
                if self._before_commit_hook is not None:
                    self._before_commit_hook(action)
                check_stat = _stat_sig(self.claude_json_path)
                check_bytes = self.claude_json_path.read_bytes() if self.claude_json_path.is_file() else None
                if check_stat != pre_stat or check_bytes != cur_bytes:
                    self._external_edit_detected = True
                    continue
                if not self.orig_existed:
                    self.claude_json_path.unlink()
                    self.restored_mode = "removed_newly_created"
                    self.exact_snapshot_restored = not self.claude_json_path.is_file()
                    self.claude_json_verified_clean = self.exact_snapshot_restored
                    return
                assert self.orig_bytes is not None
                atomic_write_bytes(self.claude_json_path, self.orig_bytes, mode=0o600)
                self.restored_mode = "exact_snapshot_restored"
                self.exact_snapshot_restored = sha256_file(self.claude_json_path) == self.orig_sha256
                self.claude_json_verified_clean = self.exact_snapshot_restored
                return

            # If unchanged from orig snapshot (e.g. external writer restored it), verify byte equality
            if not self._external_edit_detected and self.orig_existed and cur_bytes == self.orig_bytes:
                self.restored_mode = "exact_snapshot_restored"
                self.exact_snapshot_restored = True
                self.claude_json_verified_clean = True
                return

            # External writer modified or replaced `~/.claude.json` (including replacing an originally-absent
            # file with `{}` after `trust_workspace()`): NEVER unlink an externally written file!
            data = json.loads(cur_bytes.decode("utf-8"))
            if not isinstance(data, dict):
                # Preserve non-object external replacement untouched
                self.restored_mode = "external_replacement_preserved"
                self.exact_snapshot_restored = False
                self.claude_json_verified_clean = True
                return

            projects = data.get("projects")
            probe_present = isinstance(projects, dict) and any(k in projects for k in self.added_workspaces)
            if not probe_present:
                # External writer already replaced the file without any of our probe workspace keys
                # (e.g., originally absent -> trust -> externally replaced with `{}`). Preserve untouched!
                self.restored_mode = "external_replacement_preserved"
                self.exact_snapshot_restored = bool(self.orig_existed and cur_bytes == self.orig_bytes)
                self.claude_json_verified_clean = True
                return

            before_non_probe = {k: v for k, v in data.items() if k != "projects"}
            before_other_projects = {
                k: v for k, v in projects.items() if k not in self.added_workspaces
            }

            for ws_key in self.added_workspaces:
                if ws_key in self.orig_workspace_entries:
                    projects[ws_key] = self.orig_workspace_entries[ws_key]
                else:
                    projects.pop(ws_key, None)
            if not projects and not self._orig_had_projects_key:
                data.pop("projects", None)

            # Never unlink an externally modified file even if stripping probe keys leaves `{}`!
            if self._before_commit_hook is not None:
                self._before_commit_hook("surgical_write")
            check_stat = _stat_sig(self.claude_json_path)
            check_bytes = self.claude_json_path.read_bytes() if self.claude_json_path.is_file() else None
            if check_stat != pre_stat or check_bytes != cur_bytes:
                self._external_edit_detected = True
                continue

            cleaned = (json.dumps(data, indent=2) + "\n").encode("utf-8")
            atomic_write_bytes(self.claude_json_path, cleaned, mode=0o600)
            self.restored_mode = "surgical_concurrent_preserved"
            self.exact_snapshot_restored = (
                self.orig_existed and sha256_file(self.claude_json_path) == self.orig_sha256
            )
            verify_data = json.loads(self.claude_json_path.read_text("utf-8"))
            p_after = verify_data.get("projects") or {}
            probe_keys_clean = all(
                _json_type_equal(p_after.get(k), self.orig_workspace_entries[k])
                if k in self.orig_workspace_entries
                else (k not in p_after)
                for k in self.added_workspaces
            )
            external_non_probe_intact = all(
                k in verify_data and _json_type_equal(verify_data[k], v)
                for k, v in before_non_probe.items()
            )
            external_projects_intact = all(
                k in p_after and _json_type_equal(p_after[k], v)
                for k, v in before_other_projects.items()
            )
            self.claude_json_verified_clean = (
                probe_keys_clean and external_non_probe_intact and external_projects_intact
            )
            return

        # Concurrent external writer kept racing across all retry attempts: abort WITHOUT overwriting!
        self.restored_mode = "aborted_concurrent_race"
        self.exact_snapshot_restored = False
        self.claude_json_verified_clean = False
        raise RuntimeError(
            "ClaudeConfigGuard aborted restore after repeated concurrent external writes to preserve operator data"
        )

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        restore_err: Exception | None = None
        try:
            try:
                self._restore_claude_json()
            except Exception as err:
                restore_err = err
            settings_after_exists = self.settings_json_path.is_file()
            settings_after_sha = sha256_file(self.settings_json_path)
            self.settings_json_unchanged = (
                settings_after_exists == self.settings_orig_existed
                and settings_after_sha == self.settings_orig_sha256
            )
            if self.claude_json_verified_clean and self.backup_path and self.backup_path.is_file():
                try:
                    self.backup_path.unlink()
                except OSError:
                    pass
            if self._owns_backup_dir and self.claude_json_verified_clean:
                shutil.rmtree(self.backup_dir, ignore_errors=True)
        finally:
            if self._lock_fd is not None:
                try:
                    fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                try:
                    os.close(self._lock_fd)
                except OSError:
                    pass
                self._lock_fd = None

        if restore_err is not None and exc_type is None:
            raise RuntimeError(f"ClaudeConfigGuard restore failed: {restore_err}") from restore_err
        if exc_type is None:
            if not self.claude_json_verified_clean:
                raise RuntimeError(
                    f"ClaudeConfigGuard post-restore verification failed (mode={self.restored_mode})"
                )
            if not self.settings_json_unchanged:
                raise RuntimeError(
                    "ClaudeConfigGuard detected unexpected mutation to ~/.claude/settings.json"
                )

    def audit_summary(self) -> dict[str, Any]:
        return {
            "orig_existed": self.orig_existed,
            "restored_mode": self.restored_mode,
            "exact_snapshot_restored": self.exact_snapshot_restored,
            "external_edit_detected": self._external_edit_detected,
            "claude_json_verified_clean": self.claude_json_verified_clean,
            "settings_json_unchanged": self.settings_json_unchanged,
            "exact_diff_keys": list(self.exact_diff_keys),
            "settings_sha256_prefix": (self.settings_orig_sha256 or "absent")[:12],
        }


class AgySettingsGuard:
    """
    Exception-safe guard around `~/.gemini/antigravity-cli/settings.json` `trustedWorkspaces`.
    Interactive `agy` launches append trusted disposable workspace paths to `trustedWorkspaces`;
    this guard locks, snapshots (`0600`), and in outermost `finally` removes ONLY the probe's
    disposable workspace path(s) while preserving all concurrent operator edits intact.
    """

    def __init__(
        self,
        workspaces: list[Path] | Path,
        *,
        settings_path: Path | None = None,
        lock_path: Path | None = None,
        _before_commit_hook: Callable[[str], None] | None = None,
    ) -> None:
        self.settings_path = settings_path or (Path.home() / ".gemini" / "antigravity-cli" / "settings.json")
        self.lock_path = lock_path or (self.settings_path.parent / ".callyard-agy-settings.lock")
        self._before_commit_hook = _before_commit_hook
        ws_list = [workspaces] if isinstance(workspaces, Path) else list(workspaces)
        self.probe_paths: set[str] = set()
        for w in ws_list:
            self.probe_paths.add(str(w))
            self.probe_paths.add(str(w.resolve()))
        self._lock_fd: int | None = None
        self.orig_existed = False
        self.orig_bytes: bytes | None = None
        self.orig_sha256: str | None = None
        self.verified_clean = False
        self.restored_mode = "not_exited"

    def __enter__(self) -> "AgySettingsGuard":
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        self._lock_fd = fd
        self.orig_existed = self.settings_path.is_file()
        if self.orig_existed:
            self.orig_bytes = self.settings_path.read_bytes()
            self.orig_sha256 = sha256_bytes(self.orig_bytes)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        race_err: Exception | None = None
        try:
            for _attempt in range(3):
                pre_stat = _stat_sig(self.settings_path)
                if pre_stat is None or not self.settings_path.is_file():
                    self.verified_clean = True
                    self.restored_mode = "absent"
                    return
                cur_bytes = self.settings_path.read_bytes()
                if self.orig_existed and cur_bytes == self.orig_bytes:
                    self.verified_clean = True
                    self.restored_mode = "unchanged"
                    return
                data = json.loads(cur_bytes.decode("utf-8"))
                if not (isinstance(data, dict) and isinstance(data.get("trustedWorkspaces"), list)):
                    self.verified_clean = True
                    self.restored_mode = "no_trusted_workspaces_list"
                    return
                orig_obj: Any = None
                orig_tw: list[Any] = []
                if self.orig_existed and self.orig_bytes:
                    try:
                        orig_obj = json.loads(self.orig_bytes.decode("utf-8"))
                        if isinstance(orig_obj, dict) and isinstance(orig_obj.get("trustedWorkspaces"), list):
                            orig_tw = orig_obj["trustedWorkspaces"]
                    except Exception:
                        orig_obj = None
                        orig_tw = []
                new_tw = [
                    x for x in data["trustedWorkspaces"]
                    if not (x in self.probe_paths and x not in orig_tw)
                ]
                if new_tw == data["trustedWorkspaces"]:
                    # No probe workspace entries exist in current file; preserve external edits untouched!
                    self.verified_clean = True
                    self.restored_mode = "no_probe_paths_present"
                    return
                data["trustedWorkspaces"] = new_tw
                exact_match = (
                    self.orig_existed
                    and self.orig_bytes is not None
                    and orig_obj is not None
                    and _json_type_equal(data, orig_obj)
                )
                if self._before_commit_hook is not None:
                    self._before_commit_hook("restore_snapshot" if exact_match else "surgical_write")
                check_stat = _stat_sig(self.settings_path)
                check_bytes = self.settings_path.read_bytes() if self.settings_path.is_file() else None
                if check_stat != pre_stat or check_bytes != cur_bytes:
                    continue
                if exact_match:
                    assert self.orig_bytes is not None
                    atomic_write_bytes(self.settings_path, self.orig_bytes, mode=0o600)
                    self.verified_clean = sha256_file(self.settings_path) == self.orig_sha256
                    self.restored_mode = "exact_snapshot_restored"
                    return
                cleaned = (json.dumps(data, indent=2) + "\n").encode("utf-8")
                atomic_write_bytes(self.settings_path, cleaned, mode=0o600)
                after_obj = json.loads(self.settings_path.read_text("utf-8"))
                self.verified_clean = (
                    _json_type_equal(after_obj, data)
                    and all(
                        p not in (after_obj.get("trustedWorkspaces") or []) or p in orig_tw
                        for p in self.probe_paths
                    )
                )
                self.restored_mode = "surgical_concurrent_preserved"
                return
            self.verified_clean = False
            self.restored_mode = "aborted_concurrent_race"
            race_err = RuntimeError(
                "AgySettingsGuard aborted restore after repeated concurrent external writes to preserve operator data"
            )
        finally:
            if self._lock_fd is not None:
                try:
                    fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                try:
                    os.close(self._lock_fd)
                except OSError:
                    pass
                self._lock_fd = None
        if race_err is not None and exc_type is None:
            raise race_err


# ---------------------------------------------------------------------------
# Operator Profile Watchdog, Safe `agy` Cleanup & Disposable Env Factory (M1 / R2-H2)
# ---------------------------------------------------------------------------


def safe_clean_agy_conversations(
    agy_bin: str,
    *,
    before_brain_ids: set[str],
    hook_reported_cids: set[str],
    workspace_path: Path,
    run_nonce: str,
    brain_dir: Path | None = None,
    conv_dir: Path | None = None,
    runner: Any = None,
) -> dict[str, Any]:
    """
    Safely clean ONLY probe-owned disposable `agy` conversations.

    Hard safety guarantees (R2-H2):
      1. NEVER deletes or inspects any conversation ID present in `before_brain_ids`.
      2. Primary ownership source is `hook_reported_cids` emitted by our workspace-local
         `.agents/hooks.json` (which fires strictly for conversations inside `workspace_path`).
      3. Secondary fallback (for newly created `after - before_brain_ids` directories whose
         hooks may not have fired) requires BOTH the unique cryptographic per-run `run_nonce`
         AND the disposable `workspace_path` to appear in that new conversation's transcript.
         Static text markers (e.g., `UNRELATED_AGY_M1B01`) are NEVER used as ownership proof.
    """
    base_dir = Path.home() / ".gemini" / "antigravity-cli"
    bdir = brain_dir or (base_dir / "brain")
    cdir = conv_dir or (base_dir / "conversations")
    ws_str = str(workspace_path)
    ws_real = str(workspace_path.resolve())
    run_fn = runner or subprocess.run

    if not run_nonce or len(run_nonce) < 12:
        raise ValueError("safe_clean_agy_conversations requires a unique per-run nonce (>= 12 chars)")
    if run_nonce in ws_str or run_nonce in ws_real:
        raise ValueError(
            "safe_clean_agy_conversations requires run_nonce to be independent of workspace_path (H2)"
        )

    owned: set[str] = {
        c for c in hook_reported_cids if UUID_RE.match(c) and c not in before_brain_ids
    }
    after_ids = {p.name for p in bdir.iterdir() if p.is_dir()} if bdir.is_dir() else set()
    # Secondary fallback (for newly created non-hooked dirs): strictly parse JSONL steps and
    # require structured USER_INPUT evidence containing the independent `run_nonce` AND a
    # structured workspace reference (preserving any ambiguous or path-quoting conversation!).
    for cand in sorted(after_ids - before_brain_ids - owned):
        if not UUID_RE.match(cand):
            continue
        tx = bdir / cand / ".system_generated" / "logs" / "transcript.jsonl"
        if not tx.is_file():
            continue
        try:
            lines = tx.read_text("utf-8", errors="replace").splitlines()
        except OSError:
            continue
        has_user_nonce = False
        has_ws_ref = False
        for raw_ln in lines:
            ln = raw_ln.strip()
            if not ln:
                continue
            try:
                step = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if not isinstance(step, dict):
                continue
            serialized = json.dumps(step)
            if ws_str in serialized or ws_real in serialized:
                has_ws_ref = True
            if step.get("type") == "USER_INPUT" and step.get("source") in ("USER_EXPLICIT", "USER"):
                content = step.get("content")
                content_str = content if isinstance(content, str) else json.dumps(content or "")
                if run_nonce in content_str:
                    has_user_nonce = True
        if has_user_nonce and has_ws_ref:
            owned.add(cand)

    # Extra defense-in-depth: never touch anything that existed before the probe
    owned -= before_brain_ids

    clean_rcs: list[int] = []
    for cid in sorted(owned):
        pb = cdir / f"{cid}.pb"
        if pb.exists():
            res = run_fn([agy_bin, "conversations", "clean", "--yes", cid], capture_output=True, text=True)
            clean_rcs.append(int(res.returncode))
        target_bdir = bdir / cid
        if target_bdir.is_dir():
            shutil.rmtree(target_bdir, ignore_errors=False)

    all_gone = all(not (cdir / f"{cid}.pb").exists() and not (bdir / cid).exists() for cid in owned)
    preexisting_intact = all((bdir / cid).is_dir() for cid in before_brain_ids if (bdir / cid).exists() or True)
    # Re-check every pre-existing directory still exists
    preexisting_missing = [cid for cid in before_brain_ids if not (bdir / cid).is_dir()] if bdir.is_dir() else []
    preexisting_intact = len(preexisting_missing) == 0

    return {
        "owned_count": len(owned),
        "clean_rcs": clean_rcs,
        "all_gone": all_gone,
        "preexisting_intact": preexisting_intact,
        "cleanup_all_zero": bool(
            len(owned) >= 1 and all_gone and preexisting_intact and all(rc == 0 for rc in clean_rcs)
        ),
    }


class ProfileWatchdog:
    """Snapshots key operator harness config files & pre-existing agy brain IDs before/after a probe."""

    DEFAULT_TARGETS = (
        ".claude/settings.json",
        ".codex/config.toml",
        ".pi/agent/settings.json",
        ".pi/agent/models.json",
        ".omp/agent/settings.json",
        ".config/opencode/opencode.json",
        ".config/opencode/config.json",
        ".gemini/config/settings.json",
        ".gemini/antigravity-cli/settings.json",
    )

    def __init__(self, home: Path | None = None, targets: tuple[str, ...] = DEFAULT_TARGETS) -> None:
        self.home = home or Path.home()
        self.targets = targets
        self.before: dict[str, str | None] = {}
        self.after: dict[str, str | None] = {}
        self.before_agy_brain_ids: set[str] = set()

    def _list_agy_brain_ids(self) -> set[str]:
        bdir = self.home / ".gemini" / "antigravity-cli" / "brain"
        return {p.name for p in bdir.iterdir() if p.is_dir()} if bdir.is_dir() else set()

    def snapshot_before(self) -> dict[str, str | None]:
        self.before = {rel: sha256_file(self.home / rel) for rel in self.targets}
        self.before_agy_brain_ids = self._list_agy_brain_ids()
        return dict(self.before)

    def verify_after(self) -> dict[str, Any]:
        self.after = {rel: sha256_file(self.home / rel) for rel in self.targets}
        changed = [rel for rel in self.targets if self.before.get(rel) != self.after.get(rel)]
        after_agy_ids = self._list_agy_brain_ids()
        missing_preexisting_agy = sorted(self.before_agy_brain_ids - after_agy_ids)
        return {
            "operator_profiles_unchanged": len(changed) == 0 and len(missing_preexisting_agy) == 0,
            "checked_files_count": len(self.targets),
            "changed_files": changed,
            "preexisting_agy_convs_untouched": len(missing_preexisting_agy) == 0,
            "missing_preexisting_agy_count": len(missing_preexisting_agy),
        }


_SAFE_BASE_ENV_KEYS = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "USER",
    "LOGNAME",
    "SHELL",
    "SSH_AUTH_SOCK",
)

_HARNESS_STRIP_PREFIXES = (
    "PI_",
    "OMP_",
    "OPENCODE_",
    "CODEX_",
    "CLAUDE",
    "ANTIGRAVITY_",
    "CMUX_",
    "ANTHROPIC_",
    "OPENAI_",
    "OPENROUTER_",
    "OPENSCALE_",
)


def make_disposable_env(
    harness: str,
    tmp_dir: Path,
    *,
    allow_openscale: bool = False,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    """
    Construct a cleanly isolated environment for a harness launch or version query.
    Strips ALL inherited harness-specific override variables and allowlists credentials.
    """
    env: dict[str, str] = {}
    for k in _SAFE_BASE_ENV_KEYS:
        if k in os.environ:
            env[k] = os.environ[k]
    env["TERM"] = "xterm-256color"
    env["NO_COLOR"] = "1"
    env["HOME"] = os.environ.get("HOME", str(Path.home()))

    # Defensively guarantee no stripped prefix leaked through
    for k in list(env.keys()):
        if k.startswith(_HARNESS_STRIP_PREFIXES):
            env.pop(k, None)

    iso_root = tmp_dir / f"iso-{harness}"
    iso_root.mkdir(parents=True, exist_ok=True)

    if harness == "pi":
        agent_dir = iso_root / "pi-agent"
        agent_dir.mkdir(parents=True, exist_ok=True)
        env["PI_CODING_AGENT_DIR"] = str(agent_dir)
    elif harness == "omp":
        agent_dir = iso_root / "omp-agent"
        agent_dir.mkdir(parents=True, exist_ok=True)
        cfg_yml = agent_dir / "config.yml"
        if not cfg_yml.exists():
            cfg_yml.write_text("setupVersion: 3\n", encoding="utf-8")
        env["OMP_CODING_AGENT_DIR"] = str(agent_dir)
        env["PI_CODING_AGENT_DIR"] = str(agent_dir)
    elif harness == "codex":
        codex_home = iso_root / "codex-home"
        codex_home.mkdir(parents=True, exist_ok=True)
        env["CODEX_HOME"] = str(codex_home)
    elif harness == "opencode":
        oc_home = iso_root / "oc-home"
        for sub in ("", ".config", ".local/share", ".local/state", ".cache"):
            (oc_home / sub).mkdir(parents=True, exist_ok=True)
        env["HOME"] = str(oc_home)
        env["XDG_CONFIG_HOME"] = str(oc_home / ".config")
        env["XDG_DATA_HOME"] = str(oc_home / ".local" / "share")
        env["XDG_STATE_HOME"] = str(oc_home / ".local" / "state")
        env["XDG_CACHE_HOME"] = str(oc_home / ".cache")
        env["OPENCODE_DB"] = str(iso_root / "opencode.db")
    elif harness == "claude":
        # Claude subscription auth relies on macOS Keychain bound to default HOME;
        # isolation of settings/MCP is enforced via `--strict-mcp-config --setting-sources local`
        # and `~/.claude.json` is protected by `ClaudeConfigGuard`.
        pass
    elif harness == "agy":
        # `agy` uses `~/.gemini/antigravity-cli/`; conversations are tracked & cleaned via
        # `agy conversations clean --yes <id>`, and `--no-server` avoids touching any shared server.
        pass

    if allow_openscale:
        key = os.environ.get("OPENSCALE_API_KEY", "")
        if not key:
            raise RuntimeError(f"OPENSCALE_API_KEY is required for disposable {harness} probe")
        env["OPENSCALE_API_KEY"] = key

    if extra:
        env.update(extra)
    return env


def get_isolated_version(binary: str, harness: str, tmp_dir: Path) -> str:
    env = make_disposable_env(harness, tmp_dir)
    p = subprocess.run([binary, "--version"], env=env, capture_output=True, text=True, timeout=15)
    out = (p.stdout or p.stderr or "").strip().splitlines()
    return out[0].strip() if out else "unknown"


def write_disposable_openscale_ext(
    harness: str,
    dest_path: Path,
    *,
    base_url: str = OPENSCALE_UPSTREAM_BASE,
) -> Path:
    """
    Create a self-contained disposable OpenScale provider extension for `pi` or `omp`
    that reads `process.env.OPENSCALE_API_KEY` directly (zero dependency on `~/.pi` or `~/.omp`
    auth databases) and optionally targets a local `OpenScaleRecordingProxy` `base_url`.
    """
    if harness == "pi":
        src = Path.home() / ".pi" / "agent" / "extensions" / "openscale.js"
        txt = src.read_text("utf-8")
        txt = txt.replace("const baseUrl = 'https://api.openscale.so/v1';", f"const baseUrl = {base_url!r};")
        # Fetch public catalog from real OpenScale, send completions to `baseUrl` (proxy or direct)
        txt = txt.replace(
            "fetch(`${baseUrl}/models`",
            f"fetch('{OPENSCALE_UPSTREAM_BASE}/models'",
        )
        dest_path.write_text(txt, encoding="utf-8")
        return dest_path

    if harness == "omp":
        src = Path.home() / ".omp" / "agent" / "extensions" / "openscale.js"
        txt = src.read_text("utf-8")
        txt = txt.replace("const baseUrl = 'https://api.openscale.so/v1';", f"const baseUrl = {base_url!r};")
        txt = txt.replace(
            "fetch(`${baseUrl}/models`",
            f"fetch('{OPENSCALE_UPSTREAM_BASE}/models'",
        )
        txt = txt.replace(
            "api: 'openai-completions',",
            "api: 'openai-completions',\n    apiKey: process.env.OPENSCALE_API_KEY || '',",
        )
        dest_path.write_text(txt, encoding="utf-8")
        return dest_path

    raise ValueError(f"Unsupported harness for write_disposable_openscale_ext: {harness}")


# ---------------------------------------------------------------------------
# Accurate Permission & Sandbox Mode Metadata (M6)
# ---------------------------------------------------------------------------


def derive_launch_metadata(
    harness: str,
    *,
    cli_args: list[str] | None = None,
    config_overrides: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Derive exact `permission_mode` and `sandbox_mode` from real launch flags/config."""
    args = cli_args or []
    cfg = config_overrides or {}

    if harness == "claude":
        if "--dangerously-skip-permissions" in args:
            pm = "dangerously-skip-permissions"
        elif "--allowedTools" in args:
            pm = "allowed-tools-scoped"
        else:
            pm = "default"
        sm = "strict-mcp-local-settings" if "--strict-mcp-config" in args else "default"
        return {"permission_mode": pm, "sandbox_mode": sm}

    if harness == "codex":
        if "--dangerously-bypass-approvals-and-sandbox" in args:
            return {"permission_mode": "dangerously-bypass-approvals-and-sandbox", "sandbox_mode": "danger-full-access"}
        ap = str(cfg.get("approval_policy", "default"))
        sb = str(cfg.get("sandbox_mode", "workspace-write"))
        if "--full-auto" in args:
            ap = "on-request"
            sb = "workspace-write"
        pm = f"approval-{ap}" if ap != "default" else "default"
        return {"permission_mode": pm, "sandbox_mode": sb}

    if harness == "agy":
        if "--dangerously-skip-permissions" in args:
            pm = "dangerously-skip-permissions"
        elif "--mode" in args:
            idx = args.index("--mode")
            pm = f"mode-{args[idx + 1]}" if idx + 1 < len(args) else "default"
        else:
            pm = "default"
        sm = "sandbox-flag" if "--sandbox" in args else "unsandboxed-no-server"
        return {"permission_mode": pm, "sandbox_mode": sm}

    if harness in ("pi", "omp"):
        pm = "no-approve" if "--no-approve" in args else "default"
        sm = "isolated-agent-dir"
        return {"permission_mode": pm, "sandbox_mode": sm}

    if harness == "opencode":
        pm = str(cfg.get("permission", "default"))
        sm = "isolated-home-ephemeral-db"
        return {"permission_mode": pm, "sandbox_mode": sm}

    return {"permission_mode": "default", "sandbox_mode": "default"}


# ---------------------------------------------------------------------------
# Dynamic `pi` Tools Inventory Discovery (H4)
# ---------------------------------------------------------------------------


def resolve_pi_tools_dir(pi_bin: str | None = None) -> dict[str, Any]:
    """
    Dynamically locate `pi`'s installed built-in `tools/` directory by reading the live
    `pi` executable/launcher rather than hardcoding a release version. Fails closed if missing.
    """
    resolved = os.path.realpath(pi_bin or shutil.which("pi") or "")
    if not resolved or not os.path.isfile(resolved):
        raise RuntimeError("Could not locate `pi` binary on PATH")
    launcher = Path(resolved)
    agent_dir = launcher.parent.parent
    candidates: list[Path] = []

    curr_ver_file = agent_dir / "install" / "current-version"
    if curr_ver_file.is_file():
        ver = curr_ver_file.read_text("utf-8").strip()
        rel_root = agent_dir / "install" / "releases" / ver
        candidates.extend(
            [
                rel_root / "node_modules" / "@mariozechner" / "pi-coding-agent" / "dist" / "core" / "tools",
                rel_root / "node_modules" / "@mariozechner" / "pi-coding-agent" / "dist" / "tools",
            ]
        )
        # Fallback glob inside resolved release directory
        if rel_root.is_dir():
            for match in rel_root.glob("node_modules/**/core/tools"):
                if match.is_dir() and match not in candidates:
                    candidates.append(match)
    else:
        # Non-managed npm/global install: walk up from realpath
        for parent in launcher.parents:
            cand = parent / "dist" / "core" / "tools"
            if cand.is_dir():
                candidates.append(cand)
                break

    found = next((c for c in candidates if c.is_dir()), None)
    if found is None:
        raise RuntimeError(
            f"Dynamic `pi` tools inventory discovery failed from {redact(str(launcher))}"
        )
    js_files = sorted(p.stem for p in found.glob("*.js") if not p.name.endswith(".d.ts"))
    if not js_files:
        raise RuntimeError(f"Located pi tools dir {redact(str(found))} but found zero .js tool modules")
    has_subagent_tool = any(
        k in name.lower() for name in js_files for k in ("subagent", "agent", "task", "spawn")
    )
    return {
        "inventory_resolved": True,
        "tools_dir": redact(str(found)),
        "builtin_tool_modules": js_files,
        "has_native_subagent_tool": has_subagent_tool,
    }


# ---------------------------------------------------------------------------
# Real SQLite Broker Persistence (`WAL`, `synchronous=FULL`) (H2, H3, H4)
# ---------------------------------------------------------------------------


class SQLiteBrokerStore:
    """Minimal real SQLite (`WAL`, `synchronous=FULL`) broker store for empirical probes."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    harness TEXT NOT NULL,
                    compaction_epoch INTEGER NOT NULL DEFAULT 0,
                    last_guided_epoch INTEGER NOT NULL DEFAULT 0,
                    codeword TEXT NOT NULL DEFAULT '',
                    active INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS messages (
                    msg_id TEXT PRIMARY KEY,
                    harness TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    reply_to TEXT,
                    body TEXT NOT NULL,
                    tool_call_id TEXT,
                    created_ts REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS rejected_child_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    harness TEXT NOT NULL,
                    caller_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_ts REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS registered_roots (
                    harness TEXT NOT NULL,
                    root_id TEXT NOT NULL,
                    meta_json TEXT NOT NULL DEFAULT '{}',
                    PRIMARY KEY (harness, root_id)
                );
                CREATE TABLE IF NOT EXISTS incoming_correlations (
                    msg_id TEXT PRIMARY KEY,
                    harness TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    hook_event TEXT NOT NULL,
                    envelope_sha256 TEXT NOT NULL DEFAULT '',
                    created_ts REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS rejected_incoming (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    msg_id TEXT NOT NULL,
                    harness TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    hook_event TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_ts REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS authorized_calls (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    harness TEXT NOT NULL,
                    caller_id TEXT NOT NULL,
                    op TEXT NOT NULL,
                    msg_id TEXT NOT NULL DEFAULT '',
                    consumed INTEGER NOT NULL DEFAULT 0,
                    created_ts REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ordering_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    harness TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    event_name TEXT NOT NULL,
                    monotonic_ns INTEGER NOT NULL
                );
                """
            )

    def mint_call_ticket(self, harness: str, caller_id: str, op: str, msg_id: str = "") -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO authorized_calls(harness, caller_id, op, msg_id, consumed, created_ts) VALUES (?, ?, ?, ?, 0, ?)",
                (harness, caller_id, op, msg_id, time.time()),
            )

    def consume_call_ticket(self, harness: str, caller_id: str, op: str, msg_id: str = "") -> bool:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id FROM authorized_calls
                WHERE harness = ? AND caller_id = ? AND op = ? AND msg_id = ? AND consumed = 0
                ORDER BY id ASC LIMIT 1
                """,
                (harness, caller_id, op, msg_id),
            ).fetchone()
            if row is None:
                return False
            conn.execute("UPDATE authorized_calls SET consumed = 1 WHERE id = ?", (int(row["id"]),))
            return True

    def get_inbound_message(self, harness: str, msg_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM messages WHERE harness = ? AND msg_id = ? AND direction = 'inbound'",
                (harness, msg_id),
            ).fetchone()
            return dict(row) if row else None

    def record_incoming_rejection(
        self, msg_id: str, harness: str, session_id: str, hook_event: str, reason: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO rejected_incoming(msg_id, harness, session_id, hook_event, reason, created_ts) VALUES (?, ?, ?, ?, ?, ?)",
                (msg_id, harness, session_id, hook_event, reason, time.time()),
            )

    def list_incoming_rejections(self, harness: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if harness:
                rows = conn.execute(
                    "SELECT * FROM rejected_incoming WHERE harness = ? ORDER BY id ASC", (harness,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM rejected_incoming ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    def record_ordering_event(self, harness: str, session_id: str, event_name: str, monotonic_ns: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO ordering_events(harness, session_id, event_name, monotonic_ns) VALUES (?, ?, ?, ?)",
                (harness, session_id, event_name, int(monotonic_ns)),
            )

    def list_ordering_events(self, harness: str | None = None, session_id: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if harness and session_id:
                rows = conn.execute(
                    "SELECT * FROM ordering_events WHERE harness = ? AND session_id = ? ORDER BY id ASC",
                    (harness, session_id),
                ).fetchall()
            elif harness:
                rows = conn.execute(
                    "SELECT * FROM ordering_events WHERE harness = ? ORDER BY id ASC", (harness,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM ordering_events ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    def register_root(self, harness: str, root_id: str, meta: dict[str, Any] | None = None) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO registered_roots(harness, root_id, meta_json) VALUES (?, ?, ?)",
                (harness, root_id, json.dumps(meta or {})),
            )

    def list_registered_roots(self, harness: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if harness:
                rows = conn.execute(
                    "SELECT * FROM registered_roots WHERE harness = ?", (harness,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM registered_roots").fetchall()
            return [dict(r) for r in rows]

    def is_registered_root(self, harness: str, caller_id: str) -> bool:
        if not caller_id:
            return False
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM registered_roots WHERE harness = ? AND root_id = ?",
                (harness, caller_id),
            ).fetchone()
            return row is not None

    def record_incoming_correlation(
        self,
        msg_id: str,
        harness: str,
        session_id: str,
        hook_event: str,
        envelope_sha256: str = "",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO incoming_correlations(msg_id, harness, session_id, hook_event, envelope_sha256, created_ts)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (msg_id, harness, session_id, hook_event, envelope_sha256, time.time()),
            )

    def list_incoming_correlations(self, harness: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if harness:
                rows = conn.execute(
                    "SELECT * FROM incoming_correlations WHERE harness = ? ORDER BY created_ts ASC",
                    (harness,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM incoming_correlations ORDER BY created_ts ASC").fetchall()
            return [dict(r) for r in rows]

    def upsert_session(
        self,
        session_id: str,
        harness: str,
        *,
        compaction_epoch: int = 0,
        last_guided_epoch: int = 0,
        codeword: str = "",
        active: int = 1,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sessions(session_id, harness, compaction_epoch, last_guided_epoch, codeword, active)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    compaction_epoch = MAX(sessions.compaction_epoch, excluded.compaction_epoch),
                    codeword = CASE WHEN excluded.codeword != '' THEN excluded.codeword ELSE sessions.codeword END,
                    active = excluded.active
                """,
                (session_id, harness, compaction_epoch, last_guided_epoch, codeword, active),
            )

    def set_compaction_epoch(self, session_id: str, epoch: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET compaction_epoch = MAX(compaction_epoch, ?) WHERE session_id = ?",
                (epoch, session_id),
            )

    def needs_guidance(self, session_id: str, observed_epoch: int = 0) -> tuple[bool, int, str]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT compaction_epoch, last_guided_epoch, codeword FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row is None:
                return False, 0, ""
            eff = max(int(row["compaction_epoch"]), int(observed_epoch))
            if eff > int(row["compaction_epoch"]):
                conn.execute(
                    "UPDATE sessions SET compaction_epoch = ? WHERE session_id = ?",
                    (eff, session_id),
                )
            return eff > int(row["last_guided_epoch"]), eff, str(row["codeword"])

    def mark_guided(self, session_id: str, epoch: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET last_guided_epoch = MAX(last_guided_epoch, ?), compaction_epoch = MAX(compaction_epoch, ?) WHERE session_id = ?",
                (epoch, epoch, session_id),
            )

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            return dict(row) if row else None

    def record_message(
        self,
        *,
        msg_id: str,
        harness: str,
        direction: str,
        kind: str,
        sender: str,
        recipient: str,
        body: str,
        reply_to: str | None = None,
        tool_call_id: str | None = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO messages
                (msg_id, harness, direction, kind, sender, recipient, reply_to, body, tool_call_id, created_ts)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (msg_id, harness, direction, kind, sender, recipient, reply_to, body, tool_call_id, time.time()),
            )

    def attach_tool_call_id(self, msg_id: str, tool_call_id: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE messages SET tool_call_id = ? WHERE msg_id = ?",
                (tool_call_id, msg_id),
            )

    def record_child_rejection(self, harness: str, caller_id: str, action: str, reason: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO rejected_child_attempts(harness, caller_id, action, reason, created_ts) VALUES (?, ?, ?, ?, ?)",
                (harness, caller_id, action, reason, time.time()),
            )

    def list_messages(self, harness: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if harness:
                rows = conn.execute(
                    "SELECT * FROM messages WHERE harness = ? ORDER BY created_ts ASC", (harness,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM messages ORDER BY created_ts ASC").fetchall()
            return [dict(r) for r in rows]

    def list_child_rejections(self, harness: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if harness:
                rows = conn.execute(
                    "SELECT * FROM rejected_child_attempts WHERE harness = ? ORDER BY id ASC",
                    (harness,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM rejected_child_attempts ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]


def is_tcp_port_closed(host: str, port: int, timeout: float = 2.0) -> bool:
    if port <= 0:
        return True
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.25)
            rc = s.connect_ex((host, port))
            if rc != 0:
                return True
        time.sleep(0.1)
    return False


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._sock_path = sock_path

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._sock_path)
        self.sock = s


def uds_http_json(
    sock_path: Path | str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    *,
    timeout: float = 5.0,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Send an HTTP/1.1 JSON request over a local Unix domain socket (zero TCP ports)."""
    conn = _UnixHTTPConnection(str(sock_path), timeout=timeout)
    try:
        req_headers: dict[str, str] = {"Connection": "close"}
        if headers:
            req_headers.update(headers)
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
            req_headers["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw.decode("utf-8")) if raw.strip() else {}
        return resp.status, data
    finally:
        conn.close()


class _ThreadingUnixHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_UNIX
    daemon_threads = True
    allow_reuse_address = True


class RestartableUdsSQLiteBroker:
    """
    Unix-domain-socket-only HTTP broker backed ONLY by `SQLiteBrokerStore` on disk
    (zero listening TCP ports — compliant with ADR-0004 zero-port invariant).

    Security model (H3/H4):
      - Trusted hook endpoints require `X-Callyard-Hook-Token` matching `self.hook_token`
        (which is NEVER exposed to agent environments or the `callyard` CLI).
      - `/cli-op` ALWAYS fails closed against `registered_roots` (even when the table is empty!)
        AND requires a hook-minted single-use root call ticket (`/authorize-call`) when
        `enforce_call_tickets=True`, stopping even same-`session_id` subagent spoofing.
      - `/incoming-correlated` verifies `(harness, msg_id)` against recorded `direction='inbound'`
        broker envelopes and optional exact `envelope_sha256`, rejecting look-alike headers.
    """

    def __init__(
        self,
        sock_path: Path,
        db_path: Path,
        *,
        hook_token: str | None = None,
        enforce_call_tickets: bool = True,
    ) -> None:
        self.sock_path = Path(sock_path)
        if len(str(self.sock_path).encode("utf-8")) >= 100:
            raise ValueError(f"UDS socket path exceeds safe macOS sun_path margin: {self.sock_path}")
        self.db_path = Path(db_path)
        self.store = SQLiteBrokerStore(self.db_path)
        self.hook_token = hook_token or secrets.token_hex(24)
        self.enforce_call_tickets = enforce_call_tickets
        self.instance_id = f"uds-broker-{os.getpid()}-{int(time.time() * 1000000)}"
        self._lock = threading.Lock()
        self._queue: list[dict[str, Any]] = []
        self.poll_counts: dict[str, int] = {}
        self.aborted_on_clear: list[dict[str, Any]] = []
        self.acks: list[dict[str, Any]] = []
        self.hellos: list[dict[str, Any]] = []
        self.guidance_queries: list[dict[str, Any]] = []
        self._server: _ThreadingUnixHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def enqueue_mail(self, item: dict[str, Any]) -> None:
        with self._lock:
            self._queue.append(dict(item))

    def start(self) -> Path:
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        if self.sock_path.exists():
            self.sock_path.unlink()
        broker = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def _read_json(self) -> dict[str, Any]:
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n) if n > 0 else b"{}"
                return json.loads(raw.decode("utf-8")) if raw.strip() else {}

            def _require_hook_auth(self) -> bool:
                tok = self.headers.get("X-Callyard-Hook-Token") or ""
                if not secrets.compare_digest(tok, broker.hook_token):
                    self._send(403, {"ok": False, "error": "invalid_hook_token"})
                    return False
                return True

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                if parsed.path == "/health":
                    self._send(200, {"ok": True, "instance_id": broker.instance_id})
                    return
                if parsed.path == "/poll":
                    sid = (qs.get("session_id") or [""])[0]
                    obs_ep = int((qs.get("observed_epoch") or ["0"])[0] or "0")
                    item = None
                    with broker._lock:
                        broker.poll_counts[sid] = broker.poll_counts.get(sid, 0) + 1
                        for idx, cand in enumerate(broker._queue):
                            t_sid = cand.get("target_sid")
                            if cand.get("hold_until_barrier"):
                                continue
                            if not t_sid or t_sid == sid:
                                item = broker._queue.pop(idx)
                                break
                    if item is not None:
                        needs, eff, cw = broker.store.needs_guidance(sid, obs_ep)
                        item["restoreGuidance"] = bool(needs)
                        item["guidanceEpoch"] = eff
                        item["guidanceCodeword"] = cw
                        broker.guidance_queries.append(
                            {
                                "ts": time.time(),
                                "instance_id": broker.instance_id,
                                "session_id": sid,
                                "observed_epoch": obs_ep,
                                "restoreGuidance": bool(needs),
                                "eff_epoch": eff,
                            }
                        )
                        self._send(200, {"mail": item, "instance_id": broker.instance_id})
                    else:
                        self._send(200, {"mail": None, "instance_id": broker.instance_id})
                    return
                if parsed.path == "/guidance-check":
                    sid = (qs.get("session_id") or [""])[0]
                    obs_ep = int((qs.get("observed_epoch") or ["0"])[0] or "0")
                    needs, eff, cw = broker.store.needs_guidance(sid, obs_ep)
                    broker.guidance_queries.append(
                        {
                            "ts": time.time(),
                            "instance_id": broker.instance_id,
                            "session_id": sid,
                            "observed_epoch": obs_ep,
                            "needs_guidance": bool(needs),
                            "eff_epoch": eff,
                        }
                    )
                    self._send(
                        200,
                        {
                            "needs_guidance": bool(needs),
                            "eff_epoch": eff,
                            "codeword": cw,
                            "instance_id": broker.instance_id,
                        },
                    )
                    return
                self._send(404, {"error": "not_found"})

            def do_POST(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                data = self._read_json()
                if parsed.path == "/hello":
                    with broker._lock:
                        broker.hellos.append(data)
                    if data.get("session_id"):
                        broker.store.upsert_session(
                            str(data["session_id"]),
                            str(data.get("harness", "unknown")),
                            codeword=str(data.get("codeword", "")),
                        )
                    self._send(200, {"ok": True, "instance_id": broker.instance_id})
                    return
                if parsed.path == "/register-root":
                    if not self._require_hook_auth():
                        return
                    harness = str(data.get("harness", "unknown"))
                    root_id = str(data.get("root_id", ""))
                    if not root_id:
                        self._send(400, {"ok": False, "error": "missing_root_id"})
                        return
                    broker.store.register_root(harness, root_id, data.get("meta") or {})
                    self._send(200, {"ok": True, "root_id": root_id})
                    return
                if parsed.path == "/authorize-call":
                    if not self._require_hook_auth():
                        return
                    harness = str(data.get("harness", "unknown"))
                    caller_id = str(data.get("caller_id", ""))
                    op = str(data.get("op", "send"))
                    msg_id = str(data.get("msg_id", ""))
                    if not caller_id or not broker.store.is_registered_root(harness, caller_id):
                        self._send(403, {"ok": False, "error": "unregistered_root"})
                        return
                    broker.store.mint_call_ticket(harness, caller_id, op, msg_id)
                    self._send(200, {"ok": True, "caller_id": caller_id, "op": op, "msg_id": msg_id})
                    return
                if parsed.path == "/session-ended":
                    if not self._require_hook_auth():
                        return
                    sid = str(data.get("session_id", ""))
                    reason = str(data.get("reason", ""))
                    aborted = 0
                    if sid:
                        with broker._lock:
                            kept = []
                            for cand in broker._queue:
                                if cand.get("target_sid") == sid:
                                    broker.aborted_on_clear.append({**cand, "ended_sid": sid, "reason": reason})
                                    aborted += 1
                                else:
                                    kept.append(cand)
                            broker._queue = kept
                    self._send(200, {"ok": True, "aborted_count": aborted})
                    return
                if parsed.path == "/compacted":
                    if not self._require_hook_auth():
                        return
                    sid = str(data.get("session_id", ""))
                    ep = int(data.get("compaction_epoch", 1))
                    if sid:
                        broker.store.set_compaction_epoch(sid, ep)
                    self._send(200, {"ok": True, "session_id": sid, "compaction_epoch": ep})
                    return
                if parsed.path == "/guidance-ack":
                    if not self._require_hook_auth():
                        return
                    sid = str(data.get("session_id", ""))
                    ep = int(data.get("epoch", 0))
                    if sid and ep > 0:
                        broker.store.mark_guided(sid, ep)
                    self._send(200, {"ok": True, "session_id": sid, "marked_epoch": ep})
                    return
                if parsed.path == "/ordering-event":
                    if not self._require_hook_auth():
                        return
                    harness = str(data.get("harness", "unknown"))
                    sid = str(data.get("session_id", ""))
                    ev_name = str(data.get("event_name", ""))
                    mono_ns = time.monotonic_ns()
                    if sid and ev_name:
                        broker.store.record_ordering_event(harness, sid, ev_name, mono_ns)
                    self._send(200, {"ok": True, "monotonic_ns": mono_ns})
                    return
                if parsed.path == "/ack":
                    with broker._lock:
                        broker.acks.append(data)
                    self._send(200, {"ok": True})
                    return
                if parsed.path == "/incoming-mail":
                    if not self._require_hook_auth():
                        return
                    broker.store.record_message(
                        msg_id=str(data.get("msg_id", "")),
                        harness=str(data.get("harness", "unknown")),
                        direction="inbound",
                        kind="incoming",
                        sender=str(data.get("sender", "@peer")),
                        recipient=str(data.get("recipient", "@root")),
                        body=str(data.get("body", "")),
                    )
                    self._send(200, {"ok": True, "msg_id": data.get("msg_id")})
                    return
                if parsed.path == "/incoming-correlated":
                    if not self._require_hook_auth():
                        return
                    msg_id = str(data.get("msg_id", ""))
                    harness = str(data.get("harness", "unknown"))
                    sid = str(data.get("session_id", ""))
                    hook_ev = str(data.get("hook_event", ""))
                    env_sha = str(data.get("envelope_sha256", ""))
                    if not msg_id or not sid:
                        self._send(400, {"ok": False, "error": "missing_msg_or_session"})
                        return
                    inbound = broker.store.get_inbound_message(harness, msg_id)
                    if inbound is None:
                        broker.store.record_incoming_rejection(
                            msg_id, harness, sid, hook_ev, "no_matching_inbound_broker_record"
                        )
                        self._send(403, {"ok": False, "error": "unmatched_or_forged_incoming"})
                        return
                    expected_sha = sha256_bytes(str(inbound["body"]).encode("utf-8"))
                    if not env_sha or not secrets.compare_digest(env_sha, expected_sha):
                        broker.store.record_incoming_rejection(
                            msg_id, harness, sid, hook_ev, "envelope_digest_mismatch"
                        )
                        self._send(403, {"ok": False, "error": "unmatched_or_forged_incoming"})
                        return
                    broker.store.record_incoming_correlation(msg_id, harness, sid, hook_ev, env_sha)
                    self._send(200, {"ok": True, "msg_id": msg_id, "envelope_sha256": env_sha})
                    return
                if parsed.path == "/cli-op":
                    # Fail-closed server-side authorization (H3):
                    #   1. NEVER trusts any caller-supplied `is_child` boolean.
                    #   2. ALWAYS requires `caller_id` in `registered_roots` (even when table is empty!).
                    #   3. ALWAYS rejects non-empty child indicators (`agent_id`, `parent_id`, `fork_trigger='task'`,
                    #      `has_ui is False`, or `root_conv_id != caller_id`).
                    #   4. When `enforce_call_tickets=True`, requires consuming a single-use root call ticket
                    #      minted by a trusted hook via authenticated `POST /authorize-call`!
                    harness = str(data.get("harness", "unknown"))
                    op = str(data.get("op", "send"))
                    caller_id = str(data.get("caller_id") or "")
                    agent_id = str(data.get("agent_id") or "")
                    root_conv_id = str(data.get("root_conv_id") or "")
                    parent_id = str(data.get("parent_id") or "")
                    fork_trigger = str(data.get("fork_trigger") or "")
                    has_ui = data.get("has_ui")
                    msg_id = str(data.get("msg_id") or "")

                    child_reason: str | None = None
                    if agent_id:
                        child_reason = "broker_denied_nonempty_agent_id"
                    elif root_conv_id and caller_id and caller_id != root_conv_id:
                        child_reason = "broker_denied_child_conversation_id"
                    elif parent_id:
                        child_reason = "broker_denied_nonempty_parent_id"
                    elif fork_trigger == "task":
                        child_reason = "broker_denied_fork_trigger_task"
                    elif has_ui is False:
                        child_reason = "broker_denied_headless_child"
                    elif not caller_id:
                        child_reason = "broker_denied_unauthenticated_caller"
                    elif not broker.store.is_registered_root(harness, caller_id):
                        child_reason = "broker_denied_unregistered_caller"
                    elif broker.enforce_call_tickets and not broker.store.consume_call_ticket(
                        harness, caller_id, op, msg_id
                    ):
                        child_reason = "broker_denied_missing_root_call_ticket"

                    if child_reason is not None:
                        broker.store.record_child_rejection(
                            harness,
                            caller_id or "anonymous",
                            op,
                            child_reason,
                        )
                        self._send(403, {"ok": False, "error": "subagent_forbidden", "reason": child_reason})
                        return

                    if op == "join":
                        broker.store.register_root(harness, caller_id, {"via": "cli-join"})
                        self._send(200, {"ok": True, "joined": caller_id})
                        return

                    broker.store.record_message(
                        msg_id=msg_id,
                        harness=harness,
                        direction="outbound",
                        kind=op,
                        sender=caller_id,
                        recipient=str(data.get("recipient", "@peer")),
                        reply_to=data.get("reply_to"),
                        body=str(data.get("body", "")),
                        tool_call_id=data.get("tool_call_id"),
                    )
                    self._send(200, {"ok": True, "msg_id": msg_id})
                    return
                if parsed.path == "/child-rejected":
                    if not self._require_hook_auth():
                        return
                    broker.store.record_child_rejection(
                        str(data.get("harness", "unknown")),
                        str(data.get("caller_id", "unknown")),
                        str(data.get("action", "tool_call")),
                        str(data.get("reason", "hook_guard_denied")),
                    )
                    self._send(200, {"ok": True})
                    return
                self._send(404, {"error": "not_found"})

        self._server = _ThreadingUnixHTTPServer(str(self.sock_path), Handler)
        os.chmod(self.sock_path, 0o600)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.sock_path

    def stop(self) -> bool:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass
        return not self.sock_path.exists()


# ---------------------------------------------------------------------------
# OpenScale Recording Reverse Proxy (H6: True Content-Digest Prompt & Tool Audit)
# ---------------------------------------------------------------------------


def _extract_prompt_and_tools_from_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """
    Extract canonical system prompt text + tool inventory from OpenAI Chat Completions,
    OpenAI Responses API, or Anthropic Messages API JSON request bodies.
    """
    sys_parts: list[str] = []
    if isinstance(payload.get("instructions"), str):
        sys_parts.append(payload["instructions"])
    if isinstance(payload.get("system"), str):
        sys_parts.append(payload["system"])
    elif isinstance(payload.get("system"), list):
        for blk in payload["system"]:
            if isinstance(blk, str):
                sys_parts.append(blk)
            elif isinstance(blk, dict) and isinstance(blk.get("text"), str):
                sys_parts.append(blk["text"])
    for key in ("messages", "input"):
        msgs = payload.get(key)
        if isinstance(msgs, list):
            for m in msgs:
                if isinstance(m, dict) and m.get("role") in ("system", "developer"):
                    c = m.get("content")
                    if isinstance(c, str):
                        sys_parts.append(c)
                    elif isinstance(c, list):
                        for part in c:
                            if isinstance(part, dict) and isinstance(part.get("text"), str):
                                sys_parts.append(part["text"])

    tool_names: list[str] = []
    tools_raw = payload.get("tools")
    if isinstance(tools_raw, list):
        for t in tools_raw:
            if not isinstance(t, dict):
                continue
            if isinstance(t.get("name"), str):
                tool_names.append(t["name"])
            elif isinstance(t.get("function"), dict) and isinstance(t["function"].get("name"), str):
                tool_names.append(t["function"]["name"])
            else:
                tool_names.append(str(t.get("type", "unknown")))

    canonical_sys = "\n---\n".join(sys_parts)
    canonical_tools = json.dumps(tools_raw or [], sort_keys=True, separators=(",", ":"))
    return {
        "model": payload.get("model"),
        "system_chars": len(canonical_sys),
        "system_sha256": sha256_str(canonical_sys) if canonical_sys else None,
        "tool_count": len(tool_names),
        "tool_names": sorted(tool_names),
        "tools_sha256": sha256_str(canonical_tools),
    }


class OpenScaleRecordingProxy:
    """
    Disposable localhost recording reverse proxy forwarding to `https://api.openscale.so`.
    Captures exact outgoing LLM request digests (`system_sha256`, `tools_sha256`, `tool_names`)
    so unjoined-overhead probes prove bit-for-bit prompt/tool identity instead of length checks.
    """

    def __init__(self, upstream_host: str = OPENSCALE_UPSTREAM_HOST) -> None:
        self.upstream_host = upstream_host
        self.port = 0
        self._lock = threading.Lock()
        self.captures: list[dict[str, Any]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def clear(self) -> None:
        with self._lock:
            self.captures.clear()

    def start(self) -> str:
        proxy = self
        ctx = ssl.create_default_context()

        class ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _forward(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""

                # Record JSON request telemetry if applicable
                if body:
                    try:
                        parsed = json.loads(body.decode("utf-8"))
                        if isinstance(parsed, dict):
                            info = _extract_prompt_and_tools_from_payload(parsed)
                            info["path"] = self.path
                            info["method"] = method
                            info["ts"] = time.time()
                            with proxy._lock:
                                proxy.captures.append(info)
                    except Exception:
                        pass

                fwd_headers = {}
                for k, v in self.headers.items():
                    kl = k.lower()
                    if kl in ("host", "connection", "content-length", "accept-encoding", "transfer-encoding"):
                        continue
                    fwd_headers[k] = v
                fwd_headers["Host"] = proxy.upstream_host
                fwd_headers["Accept-Encoding"] = "identity"
                fwd_headers["Connection"] = "close"

                conn = http.client.HTTPSConnection(proxy.upstream_host, 443, timeout=90, context=ctx)
                try:
                    conn.request(method, self.path, body=body if body else None, headers=fwd_headers)
                    resp = conn.getresponse()
                    self.send_response(resp.status, resp.reason)
                    is_chunked = False
                    for hk, hv in resp.getheaders():
                        hkl = hk.lower()
                        if hkl in ("connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "upgrade"):
                            continue
                        if hkl == "transfer-encoding" and "chunked" in hv.lower():
                            is_chunked = True
                            continue
                        self.send_header(hk, hv)
                    if is_chunked:
                        # Stream raw body after reading to keep Content-Length clean & avoid framing issues
                        data = resp.read()
                        self.send_header("Content-Length", str(len(data)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        if data:
                            self.wfile.write(data)
                            self.wfile.flush()
                    else:
                        self.send_header("Connection", "close")
                        self.end_headers()
                        while True:
                            chunk = resp.read(8192)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                except Exception as exc:
                    err_body = json.dumps({"error": f"proxy_error: {exc}"}).encode("utf-8")
                    try:
                        self.send_response(502)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(err_body)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(err_body)
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        pass
                finally:
                    conn.close()

            def do_POST(self) -> None:
                self._forward("POST")

            def do_GET(self) -> None:
                self._forward("GET")

        class ReusableProxy(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = ReusableProxy(("127.0.0.1", 0), ProxyHandler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> bool:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        return is_tcp_port_closed("127.0.0.1", self.port)


# ---------------------------------------------------------------------------
# Strictly Counted PTY Session with Distinct Active Viewport vs Scrollback (M5)
# ---------------------------------------------------------------------------


def render_vt100_screen(raw_text: str, cols: int = 120, rows: int = 36) -> tuple[list[str], list[str]]:
    """
    Pure-stdlib VT100 renderer returning `(scrollback_lines, active_viewport_lines)`.
    Separates active visible viewport rows (`grid`) strictly from scrolled-off `scrollback`.
    """
    grid: list[list[str]] = [[" "] * cols for _ in range(rows)]
    scrollback: list[str] = []
    r = 0
    c = 0
    saved_r = 0
    saved_c = 0

    def scroll_up() -> None:
        scrollback.append("".join(grid[0]).rstrip())
        del grid[0]
        grid.append([" "] * cols)

    def put_char(ch: str) -> None:
        nonlocal r, c
        if unicodedata.combining(ch):
            if c > 0:
                prev = c - 1
                if grid[r][prev] == "" and prev > 0:
                    prev -= 1
                grid[r][prev] += ch
            else:
                grid[r][0] = ch
                c = 1
            return
        w = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if c + w > cols:
            c = 0
            r += 1
            if r >= rows:
                scroll_up()
                r = rows - 1
        grid[r][c] = ch
        if w == 2 and c + 1 < cols:
            grid[r][c + 1] = ""
        c += w

    n = len(raw_text)
    i = 0
    while i < n:
        ch = raw_text[i]
        if ch == "\x1b":
            if i + 1 >= n:
                break
            nxt = raw_text[i + 1]
            if nxt == "[":
                j = i + 2
                while j < n and not (0x40 <= ord(raw_text[j]) <= 0x7E):
                    j += 1
                if j >= n:
                    break
                params_str = raw_text[i + 2 : j]
                cmd = raw_text[j]
                i = j + 1
                if params_str.startswith(("?", ">", "=", "!")):
                    continue
                parts = [p for p in params_str.split(";")] if params_str else []

                def p_int(idx: int, default: int) -> int:
                    if idx < len(parts) and parts[idx].isdigit():
                        return int(parts[idx])
                    return default

                if cmd == "A":
                    r = max(0, r - max(1, p_int(0, 1)))
                elif cmd == "B":
                    r = min(rows - 1, r + max(1, p_int(0, 1)))
                elif cmd == "C":
                    c = min(cols - 1, c + max(1, p_int(0, 1)))
                elif cmd == "D":
                    c = max(0, c - max(1, p_int(0, 1)))
                elif cmd == "E":
                    r = min(rows - 1, r + max(1, p_int(0, 1)))
                    c = 0
                elif cmd == "F":
                    r = max(0, r - max(1, p_int(0, 1)))
                    c = 0
                elif cmd == "G":
                    c = min(cols - 1, max(0, p_int(0, 1) - 1))
                elif cmd in ("H", "f"):
                    r = min(rows - 1, max(0, p_int(0, 1) - 1))
                    c = min(cols - 1, max(0, p_int(1, 1) - 1))
                elif cmd == "K":
                    mode = p_int(0, 0)
                    if mode == 0:
                        for k in range(c, cols):
                            grid[r][k] = " "
                    elif mode == 1:
                        for k in range(0, min(c + 1, cols)):
                            grid[r][k] = " "
                    elif mode == 2:
                        grid[r] = [" "] * cols
                elif cmd == "J":
                    mode = p_int(0, 0)
                    if mode == 0:
                        for k in range(c, cols):
                            grid[r][k] = " "
                        for rr in range(r + 1, rows):
                            grid[rr] = [" "] * cols
                    elif mode == 1:
                        for rr in range(0, r):
                            grid[rr] = [" "] * cols
                        for k in range(0, min(c + 1, cols)):
                            grid[r][k] = " "
                    elif mode == 2:
                        grid = [[" "] * cols for _ in range(rows)]
                    elif mode == 3:
                        scrollback.clear()
                elif cmd == "L":
                    cnt = max(1, p_int(0, 1))
                    for _ in range(min(cnt, rows - r)):
                        grid.insert(r, [" "] * cols)
                        grid.pop()
                elif cmd == "M":
                    cnt = max(1, p_int(0, 1))
                    for _ in range(min(cnt, rows - r)):
                        del grid[r]
                        grid.append([" "] * cols)
                elif cmd == "P":
                    cnt = max(1, p_int(0, 1))
                    grid[r] = grid[r][:c] + grid[r][c + cnt :] + [" "] * min(cnt, cols - c)
                elif cmd == "@":
                    cnt = max(1, p_int(0, 1))
                    grid[r] = (grid[r][:c] + [" "] * cnt + grid[r][c:])[:cols]
                elif cmd == "X":
                    cnt = max(1, p_int(0, 1))
                    for k in range(c, min(cols, c + cnt)):
                        grid[r][k] = " "
                elif cmd == "s":
                    saved_r, saved_c = r, c
                elif cmd == "u":
                    r, c = saved_r, saved_c
                continue
            if nxt == "]":
                j = i + 2
                while j < n:
                    if raw_text[j] == "\x07":
                        j += 1
                        break
                    if raw_text[j] == "\x1b" and j + 1 < n and raw_text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            if nxt in ("P", "_", "^", "X"):
                j = i + 2
                while j < n:
                    if raw_text[j] == "\x1b" and j + 1 < n and raw_text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            if nxt == "7":
                saved_r, saved_c = r, c
                i += 2
                continue
            if nxt == "8":
                r, c = saved_r, saved_c
                i += 2
                continue
            if nxt in ("(", ")", "*", "+") and i + 2 < n:
                i += 3
            else:
                i += 2
            continue
        if ch == "\r":
            c = 0
        elif ch in ("\n", "\v", "\f"):
            r += 1
            if r >= rows:
                scroll_up()
                r = rows - 1
        elif ch == "\b":
            c = max(0, c - 1)
        elif ch == "\t":
            c = min(cols - 1, ((c // 8) + 1) * 8)
        elif ord(ch) >= 0x20:
            put_char(ch)
        i += 1

    viewport = ["".join(row_cells).rstrip() for row_cells in grid]
    return scrollback, viewport


class PtySession:
    """
    Interactive PTY wrapper where EVERY write must go through `write()` (updating
    `stdin_bytes_written`) and `render_vt100_screen()` cleanly separates the currently
    visible active viewport (`active_viewport_lines()`) from scrollback history.
    """

    def __init__(
        self,
        cmd: list[str],
        *,
        cwd: Path,
        env: dict[str, str],
        cols: int = 120,
        rows: int = 40,
    ) -> None:
        self.cmd = cmd
        self.cwd = cwd
        self.env = env
        self.cols = cols
        self.rows = rows
        self.proc: subprocess.Popen[bytes] | None = None
        self.master_fd: int | None = None
        self.stdin_bytes_written: int = 0
        self._lock = threading.Lock()
        self._raw = bytearray()
        self._stop = threading.Event()
        self._reader: threading.Thread | None = None

    def start(self) -> None:
        master, slave = pty.openpty()
        try:
            import struct

            winsz = struct.pack("HHHH", self.rows, self.cols, 0, 0)
            fcntl.ioctl(slave, termios.TIOCSWINSZ, winsz)
        except Exception:
            pass
        self.master_fd = master
        self.proc = subprocess.Popen(
            self.cmd,
            cwd=str(self.cwd),
            env=self.env,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            close_fds=True,
            start_new_session=True,
        )
        os.close(slave)
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        assert self.master_fd is not None
        while not self._stop.is_set():
            try:
                r, _, _ = select.select([self.master_fd], [], [], 0.1)
            except (OSError, ValueError):
                break
            if not r:
                if self.proc is not None and self.proc.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(self.master_fd, 8192)
            except OSError as exc:
                if exc.errno in (errno.EIO, errno.EBADF):
                    break
                continue
            if not chunk:
                break
            with self._lock:
                self._raw.extend(chunk)

    def write(self, data: bytes | str) -> int:
        """Single counted PTY stdin entry point — never bypass this."""
        if self.master_fd is None:
            raise RuntimeError("PtySession.write called before start() or after close()")
        raw = data.encode("utf-8") if isinstance(data, str) else data
        written = os.write(self.master_fd, raw)
        self.stdin_bytes_written += written
        return written

    def write_slow(self, text: str, delay: float = 0.025) -> int:
        total = 0
        for ch in text:
            total += self.write(ch)
            time.sleep(delay)
        return total

    def output_raw(self) -> str:
        with self._lock:
            return self._raw.decode("utf-8", errors="replace")

    def active_viewport_lines(self) -> list[str]:
        """Return ONLY the currently visible active viewport rows (no scrollback)."""
        _, viewport = render_vt100_screen(self.output_raw(), cols=self.cols, rows=self.rows)
        return viewport

    def active_viewport_text(self) -> str:
        return "\n".join(self.active_viewport_lines())

    def full_lines_with_scrollback(self) -> list[str]:
        scrollback, viewport = render_vt100_screen(self.output_raw(), cols=self.cols, rows=self.rows)
        return scrollback + viewport

    def full_text_with_scrollback(self) -> str:
        return "\n".join(self.full_lines_with_scrollback())

    def raw_bytes(self) -> bytes:
        with self._lock:
            return bytes(self._raw)

    def wait_for_text(
        self,
        needle: str,
        *,
        timeout: float = 30.0,
        active_only: bool = False,
        case_insensitive: bool = True,
    ) -> bool:
        deadline = time.monotonic() + timeout
        check = needle.lower() if case_insensitive else needle
        while time.monotonic() < deadline:
            txt = self.active_viewport_text() if active_only else self.full_text_with_scrollback()
            hay = txt.lower() if case_insensitive else txt
            if check in hay:
                return True
            if self.proc is not None and self.proc.poll() is not None:
                time.sleep(0.15)
                txt = self.active_viewport_text() if active_only else self.full_text_with_scrollback()
                hay = txt.lower() if case_insensitive else txt
                return check in hay
            time.sleep(0.15)
        return False

    def wait_for_viewport(
        self,
        predicate: Callable[[list[str]], bool],
        *,
        timeout: float = 30.0,
        poll: float = 0.2,
    ) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate(self.active_viewport_lines()):
                return True
            if self.proc is not None and self.proc.poll() is not None:
                return predicate(self.active_viewport_lines())
            time.sleep(poll)
        return predicate(self.active_viewport_lines())

    def wait_for_predicate(self, pred: Callable[[], bool], *, timeout: float = 30.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if pred():
                return True
            time.sleep(0.15)
        return pred()

    def close(self) -> int | None:
        self._stop.set()
        rc = None
        if self.proc is not None:
            if self.proc.poll() is None:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                except ProcessLookupError:
                    pass
                except Exception:
                    try:
                        self.proc.terminate()
                    except Exception:
                        pass
                try:
                    self.proc.wait(timeout=4.0)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                    except Exception:
                        self.proc.kill()
                    try:
                        self.proc.wait(timeout=2.0)
                    except Exception:
                        pass
            rc = self.proc.poll()
        if self.master_fd is not None:
            try:
                os.close(self.master_fd)
            except OSError:
                pass
            self.master_fd = None
        if self._reader is not None:
            self._reader.join(timeout=2.0)
            self._reader = None
        return rc
