#!/usr/bin/env python3
"""
Shared M5 live qualification helpers.

Re-exports the immutable M1b shared probe library (`probes/m1b/_common.py`, whose SHA-256 is
cryptographically pinned to historical M1b evidence by `scripts/verify-milestone.sh`) while
providing the upgraded `safe_clean_agy_conversations()` required before any M5 `agy` live run:
  - Handles BOTH `<cid>.db` (+ `-wal`/`-shm` sidecars) and legacy `<cid>.pb` files under
    `~/.gemini/antigravity-cli/conversations/` alongside `brain/<cid>/`.
  - Tracks exact pre-existing `.db` and `.pb` filenames separately (never collapsing stems) and
    fails closed if a previously non-empty `brain/` or `conversations/` directory disappears (`A-M10`).
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

_M1B_COMMON_PATH = Path(__file__).resolve().parent.parent / "m1b" / "_common.py"
_spec = importlib.util.spec_from_file_location("_callyard_m1b_common", _M1B_COMMON_PATH)
assert _spec is not None and _spec.loader is not None
_m1b = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_m1b)

# Re-export verified M1b helpers unchanged
UUID_RE = _m1b.UUID_RE
AgySettingsGuard = _m1b.AgySettingsGuard
ClaudeConfigGuard = _m1b.ClaudeConfigGuard
ProfileWatchdog = _m1b.ProfileWatchdog
PtySession = _m1b.PtySession
atomic_write_bytes = _m1b.atomic_write_bytes
assert_redacted = _m1b.assert_redacted
derive_launch_metadata = _m1b.derive_launch_metadata
get_isolated_version = _m1b.get_isolated_version
make_disposable_env = _m1b.make_disposable_env
redact = _m1b.redact
scan_for_leaks = _m1b.scan_for_leaks
write_disposable_openscale_ext = _m1b.write_disposable_openscale_ext


def _stem_from_conv_entry(entry: str) -> str:
    for suffix in (".db", ".pb"):
        if entry.endswith(suffix):
            return entry[: -len(suffix)]
    return entry


def snapshot_agy_state(
    *,
    brain_dir: Path | None = None,
    conv_dir: Path | None = None,
) -> tuple[set[str], set[str]]:
    """
    Snapshot pre-existing `brain/<cid>` directories and exact `conversations/<cid>.{db,pb}`
    filenames (tracking `.db` and `.pb` distinctly so losing either file fails preservation checks).
    """
    base_dir = Path.home() / ".gemini" / "antigravity-cli"
    bdir = brain_dir or (base_dir / "brain")
    cdir = conv_dir or (base_dir / "conversations")

    brain_ids = (
        {p.name for p in bdir.iterdir() if p.is_dir() and UUID_RE.match(p.name)}
        if bdir.is_dir()
        else set()
    )
    conv_files: set[str] = set()
    if cdir.is_dir():
        for p in cdir.iterdir():
            name = p.name
            for suffix in (".db", ".pb"):
                if name.endswith(suffix):
                    stem = name[: -len(suffix)]
                    if UUID_RE.match(stem) and p.is_file():
                        conv_files.add(name)
    return brain_ids, conv_files


def _conv_artifact_paths(cdir: Path, cid: str) -> tuple[Path, ...]:
    return (
        cdir / f"{cid}.db",
        cdir / f"{cid}.db-wal",
        cdir / f"{cid}.db-shm",
        cdir / f"{cid}.pb",
    )


_STRUCTURED_PARENT_KEYS = (
    "rootConversationId",
    "parentConversationId",
    "parentId",
    "root_conversation_id",
    "parent_conversation_id",
)


def _extract_structured_parent_ids(step: dict[str, Any]) -> set[str]:
    """Extracts explicit structured parent/root conversation UUIDs from a transcript step."""
    found: set[str] = set()
    containers: list[dict[str, Any]] = [step]
    for subk in ("metadata", "sourceMetadata", "context"):
        sub = step.get(subk)
        if isinstance(sub, dict):
            containers.append(sub)
    for box in containers:
        for k in _STRUCTURED_PARENT_KEYS:
            val = box.get(k)
            if isinstance(val, str) and UUID_RE.match(val.strip()):
                found.add(val.strip())
    return found


def _extract_user_input_text(step: dict[str, Any]) -> str | None:
    """Returns text ONLY for structured `USER_INPUT` steps — NEVER planner responses, tool
    outputs, system messages, or full-JSON serializations (`Astra B1`)."""
    if step.get("type") != "USER_INPUT":
        return None
    content = step.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = [p.get("text", "") if isinstance(p, dict) else (p if isinstance(p, str) else "") for p in content]
        return "\n".join(parts)
    ui = step.get("userInput")
    if isinstance(ui, dict):
        ur = ui.get("userResponse")
        if isinstance(ur, str):
            return ur
        items = ui.get("items")
        if isinstance(items, list):
            return "\n".join(str(it.get("text") or "") for it in items if isinstance(it, dict))
    return None


_ALLOWED_CHILD_USER_INPUT_SOURCES = frozenset({"AGENT", "SYSTEM", "SYSTEM_SDK", "SUBAGENT"})


def _is_owned_agy_child_transcript(
    cand: str,
    transcript_path: Path,
    *,
    known_roots: set[str],
    ws_str: str,
    ws_real: str,
    run_nonce: str,
) -> bool:
    """Single conservative ownership predicate for any non-hook-reported `agy` conversation
    (`Astra B1` Round 4 & `Astra R5-B1` Round 5):
      1. `known_roots` must be non-empty and `cand` must NOT be in `known_roots`.
      2. Every structured parent/root declaration (`rootConversationId`, `parentConversationId`,
         `parentId`, etc.) anywhere in the transcript MUST be a subset of `known_roots` — NEVER
         stripping `cand` itself so self-root declarations (`rootConversationId == cand`) are
         rejected as contradictions!
      3. A SINGLE structured `USER_INPUT` step MUST simultaneously satisfy ALL FOUR conditions:
         - positive native child source (`source` in `AGENT`/`SYSTEM`/`SYSTEM_SDK`/`SUBAGENT`,
           NEVER `USER_EXPLICIT` or missing/unknown!),
         - positive structured parent metadata (`declared_parents & known_roots`, NEVER matching
           freeform text occurrences of a root UUID!),
         - the independent per-run `run_nonce`, AND
         - `workspace_path`.
    Ordinary `USER_EXPLICIT` prompts quoting diagnostics, parentless, split-step, quoted-log,
    self-root, and transitive grandchild candidates are ALL rejected fail-closed."""
    if not UUID_RE.match(cand) or not known_roots or cand in known_roots:
        return False
    if not transcript_path.is_file():
        return False
    try:
        lines = transcript_path.read_text("utf-8", errors="replace").splitlines()
    except OSError:
        return False
    contradicted = False
    matched_single_child_step = False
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
        declared_parents = _extract_structured_parent_ids(step)
        if declared_parents and not declared_parents.issubset(known_roots):
            contradicted = True
            break
        user_text = _extract_user_input_text(step)
        if user_text is None:
            continue
        raw_source = step.get("source")
        source_ok = (
            isinstance(raw_source, str)
            and raw_source.strip().upper() in _ALLOWED_CHILD_USER_INPUT_SOURCES
        )
        has_nonce = run_nonce in user_text
        has_ws = ws_str in user_text or ws_real in user_text
        has_structured_parent = bool(declared_parents & known_roots)
        if source_ok and has_structured_parent and has_nonce and has_ws:
            matched_single_child_step = True
    return not contradicted and matched_single_child_step


def collect_owned_agy_subagent_cids(
    *,
    before_brain_ids: set[str],
    before_conv_ids: set[str],
    hook_reported_cids: set[str],
    workspace_path: Path,
    run_nonce: str,
    brain_dir: Path | None = None,
    conv_dir: Path | None = None,
) -> set[str]:
    """
    Fail-closed child-conversation discovery for a single disposable `agy` probe run (`Astra B1`/`B3`).

    Delegates strictly to `_is_owned_agy_child_transcript`: never promotes parentless, self-root,
    split-step, quoted-log, or contradictory-parent candidates.
    """
    base_dir = Path.home() / ".gemini" / "antigravity-cli"
    bdir = brain_dir or (base_dir / "brain")
    cdir = conv_dir or (base_dir / "conversations")
    ws_str = str(workspace_path)
    ws_real = str(workspace_path.resolve())
    if not run_nonce or len(run_nonce) < 12:
        raise ValueError("collect_owned_agy_subagent_cids requires run_nonce (>= 12 chars)")
    if run_nonce in ws_str or run_nonce in ws_real:
        raise ValueError("run_nonce must be independent of workspace_path")

    protected_cids = set(before_brain_ids) | {_stem_from_conv_entry(e) for e in before_conv_ids}
    known_roots = {c for c in hook_reported_cids if UUID_RE.match(c) and c not in protected_cids}
    if not known_roots:
        return set()
    after_b, after_c = snapshot_agy_state(brain_dir=bdir, conv_dir=cdir)
    new_cands = (
        (after_b - before_brain_ids)
        | {_stem_from_conv_entry(x) for x in (after_c - before_conv_ids)}
    ) - protected_cids - known_roots

    owned_children: set[str] = set()
    for cand in sorted(new_cands):
        tx = bdir / cand / ".system_generated" / "logs" / "transcript.jsonl"
        if _is_owned_agy_child_transcript(
            cand,
            tx,
            known_roots=known_roots,
            ws_str=ws_str,
            ws_real=ws_real,
            run_nonce=run_nonce,
        ):
            owned_children.add(cand)
    return owned_children


def safe_clean_agy_conversations(
    agy_bin: str,
    *,
    before_brain_ids: set[str],
    hook_reported_cids: set[str],
    workspace_path: Path,
    run_nonce: str,
    before_conv_ids: set[str] | None = None,
    brain_dir: Path | None = None,
    conv_dir: Path | None = None,
    runner: Any = None,
) -> dict[str, Any]:
    """
    Safely clean ONLY probe-owned disposable `agy` conversations (`brain/<cid>/` AND
    `conversations/<cid>.{db,db-wal,db-shm,pb}`).

    Hard safety guarantees:
      1. NEVER deletes or inspects any conversation ID present in `before_brain_ids` or
         `before_conv_ids` (accepting either exact `<cid>.db`/`<cid>.pb` filenames or UUID stems).
      2. Primary ownership source is `hook_reported_cids` emitted by our workspace-local
         plugin/hooks (which fires strictly for conversations inside `workspace_path`).
      3. Secondary classification uses the EXACT SAME conservative `_is_owned_agy_child_transcript`
         predicate as `collect_owned_agy_subagent_cids` (`Astra B1` Round 4): requires an explicit
         parent link to `hook_reported_cids` + `run_nonce` + `workspace_path` in the SAME single
         structured `USER_INPUT` step with ZERO contradictory (including self-root) structured
         parent/root IDs. Parentless, split-step, self-root, and ambiguous candidates are NEVER
         promoted and are preserved untouched in `preserved_ambiguous_cids`.
      4. Deletes BOTH `<cid>.db` (+ `-wal`/`-shm` sidecars) and `<cid>.pb` via
         `agy conversations clean --yes <cid>`, verifying zero leftover owned files on disk.
      5. Fails CLOSED (`preexisting_intact=False`) if `brain/` or `conversations/` disappeared
         when pre-existing items were recorded, or if any pre-existing `.db` OR `.pb` file was lost.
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

    before_conv_entries = set(before_conv_ids or set())
    protected_cids = set(before_brain_ids) | {_stem_from_conv_entry(e) for e in before_conv_entries}
    hook_owned: set[str] = {
        c for c in hook_reported_cids if UUID_RE.match(c) and c not in protected_cids
    }
    owned: set[str] = set(hook_owned)
    after_b, after_c = snapshot_agy_state(brain_dir=bdir, conv_dir=cdir)
    after_cands = (
        (after_b - before_brain_ids)
        | {_stem_from_conv_entry(x) for x in (after_c - before_conv_entries)}
    ) - protected_cids - hook_owned
    preserved_ambiguous: list[str] = []
    for cand in sorted(after_cands):
        if not UUID_RE.match(cand):
            continue
        tx = bdir / cand / ".system_generated" / "logs" / "transcript.jsonl"
        if _is_owned_agy_child_transcript(
            cand,
            tx,
            known_roots=hook_owned,
            ws_str=ws_str,
            ws_real=ws_real,
            run_nonce=run_nonce,
        ):
            owned.add(cand)
        else:
            preserved_ambiguous.append(cand)

    # Extra defense-in-depth: never touch anything that existed before the probe
    owned -= protected_cids

    clean_rcs: list[int] = []
    conv_files_seen = 0
    for cid in sorted(owned):
        db_file = cdir / f"{cid}.db"
        pb_file = cdir / f"{cid}.pb"
        has_conv_store = db_file.exists() or pb_file.exists()
        if has_conv_store:
            conv_files_seen += 1
            res = run_fn(
                [agy_bin, "conversations", "clean", "--yes", cid],
                capture_output=True,
                text=True,
            )
            rc = int(res.returncode)
            clean_rcs.append(rc)
            if rc == 0:
                # If agy reported success but left a `.db` / `-wal` / `-shm` / `.pb` artifact behind,
                # remove only this strictly owned CID's artifacts so zero probe files leak.
                for art in _conv_artifact_paths(cdir, cid):
                    if art.exists() and not art.is_symlink():
                        art.unlink()
        else:
            # Clean orphaned WAL/SHM sidecars if present for an owned CID
            for sidecar in (cdir / f"{cid}.db-wal", cdir / f"{cid}.db-shm"):
                if sidecar.exists() and not sidecar.is_symlink():
                    sidecar.unlink()
        target_bdir = bdir / cid
        if target_bdir.is_dir():
            shutil.rmtree(target_bdir, ignore_errors=False)

    all_gone = all(
        not (bdir / cid).exists()
        and all(not art.exists() for art in _conv_artifact_paths(cdir, cid))
        for cid in owned
    )

    # Strict fail-closed preservation accounting (`A-M10`):
    # 1. Missing parent directories when pre-existing entries existed MUST report every missing entry.
    # 2. Exact `.db` and `.pb` filenames are verified independently (not collapsed by stem).
    if before_brain_ids:
        if not bdir.is_dir():
            preexisting_missing_brain = sorted(before_brain_ids)
        else:
            preexisting_missing_brain = sorted(
                cid for cid in before_brain_ids if not (bdir / cid).is_dir()
            )
    else:
        preexisting_missing_brain = []

    if before_conv_entries:
        if not cdir.is_dir():
            preexisting_missing_conv = sorted(before_conv_entries)
        else:
            preexisting_missing_conv = []
            for entry in sorted(before_conv_entries):
                if entry.endswith(".db") or entry.endswith(".pb"):
                    if not (cdir / entry).is_file():
                        preexisting_missing_conv.append(entry)
                else:
                    if not (cdir / f"{entry}.db").is_file() and not (cdir / f"{entry}.pb").is_file():
                        preexisting_missing_conv.append(entry)
    else:
        preexisting_missing_conv = []

    preexisting_intact = (len(preexisting_missing_brain) == 0) and (len(preexisting_missing_conv) == 0)
    conv_clean_ran = (conv_files_seen == 0) or (len(clean_rcs) == conv_files_seen)

    return {
        "owned_count": len(owned),
        "conv_files_seen": conv_files_seen,
        "clean_rcs": clean_rcs,
        "all_gone": all_gone,
        "preexisting_intact": preexisting_intact,
        "preexisting_missing_brain": preexisting_missing_brain,
        "preexisting_missing_conv": preexisting_missing_conv,
        "preserved_ambiguous_cids": preserved_ambiguous,
        "cleanup_all_zero": bool(
            len(owned) >= 1
            and conv_clean_ran
            and all_gone
            and preexisting_intact
            and all(rc == 0 for rc in clean_rcs)
        ),
    }
