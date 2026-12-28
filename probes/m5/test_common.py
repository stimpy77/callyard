#!/usr/bin/env python3
"""
Unit tests for `probes/m5/_common.py` (`safe_clean_agy_conversations` `.db` + `.pb` guard).
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402


class TestM5AgyDbCleanup(unittest.TestCase):
    def test_cleans_owned_db_and_pb_and_wal_while_preserving_preexisting_and_unrelated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cy-m5-agy-db-") as td_s:
            td = Path(td_s)
            bdir = td / "brain"
            cdir = td / "conversations"
            ws = td / "disposable-ws"
            ws.mkdir(parents=True)
            bdir.mkdir(parents=True)
            cdir.mkdir(parents=True)

            pre_db_id = "11111111-1111-1111-1111-111111111111"
            pre_conv_only_id = "12121212-1212-1212-1212-121212121212"
            unrelated_db_id = "22222222-2222-2222-2222-222222222222"
            owned_db_hook = "33333333-3333-3333-3333-333333333333"
            owned_db_nonce = "44444444-4444-4444-4444-444444444444"
            owned_pb_legacy = "55555555-5555-5555-5555-555555555555"
            run_nonce = "cy-m5-nonce-9f8e7d6c5b4a"

            def mk_conv(cid: str, content: str, ext: str = ".db", with_wal: bool = False) -> None:
                tx = bdir / cid / ".system_generated" / "logs" / "transcript.jsonl"
                tx.parent.mkdir(parents=True, exist_ok=True)
                tx.write_text(content, encoding="utf-8")
                (cdir / f"{cid}{ext}").write_bytes(b"sqlite3-stub")
                if with_wal:
                    (cdir / f"{cid}.db-wal").write_bytes(b"wal")
                    (cdir / f"{cid}.db-shm").write_bytes(b"shm")

            # Pre-existing operator `.db` with brain dir AND one `.db`-only without brain dir
            mk_conv(pre_db_id, f"operator work {run_nonce} {ws}", ext=".db", with_wal=True)
            (cdir / f"{pre_conv_only_id}.db").write_bytes(b"conv-only-preexisting")

            before_brain, before_conv = C.snapshot_agy_state(brain_dir=bdir, conv_dir=cdir)
            self.assertEqual(before_brain, {pre_db_id})
            self.assertEqual(before_conv, {f"{pre_db_id}.db", f"{pre_conv_only_id}.db"})

            # New unrelated `.db` conversation (must NOT be touched)
            mk_conv(
                unrelated_db_id,
                json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": f"look at {ws.resolve()}"}) + "\n",
                ext=".db",
            )
            # Owned `.db` (+ wal/shm) via workspace-local hook
            mk_conv(
                owned_db_hook,
                json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "hook-owned"}) + "\n",
                ext=".db",
                with_wal=True,
            )
            # Owned child `.db` via independent run_nonce + workspace path + parent root in ONE structured USER_INPUT
            mk_conv(
                owned_db_nonce,
                json.dumps(
                    {
                        "type": "USER_INPUT",
                        "source": "AGENT",
                        "rootConversationId": owned_db_hook,
                        "content": f"probe {run_nonce} in {ws.resolve()} parent {owned_db_hook}",
                    }
                )
                + "\n",
                ext=".db",
            )
            # Owned legacy `.pb` via hook
            mk_conv(
                owned_pb_legacy,
                json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "legacy-pb"}) + "\n",
                ext=".pb",
            )

            cleaned_ids: list[str] = []

            def fake_runner(cmd: list[str], **_kw: object) -> SimpleNamespace:
                cid = cmd[-1]
                cleaned_ids.append(cid)
                for suf in (".db", ".pb"):
                    p = cdir / f"{cid}{suf}"
                    if p.exists():
                        p.unlink()
                return SimpleNamespace(returncode=0)

            res = C.safe_clean_agy_conversations(
                "agy",
                before_brain_ids=before_brain,
                before_conv_ids=before_conv,
                hook_reported_cids={pre_db_id, pre_conv_only_id, owned_db_hook, owned_pb_legacy},
                workspace_path=ws,
                run_nonce=run_nonce,
                brain_dir=bdir,
                conv_dir=cdir,
                runner=fake_runner,
            )

            self.assertTrue(res["cleanup_all_zero"], res)
            self.assertEqual(res["owned_count"], 3)
            self.assertEqual(res["conv_files_seen"], 3)
            self.assertEqual(res["clean_rcs"], [0, 0, 0])
            self.assertEqual(set(cleaned_ids), {owned_db_hook, owned_db_nonce, owned_pb_legacy})

            # Owned `.db`, `-wal`, `-shm`, `.pb`, and `brain/` dirs are all gone
            for gone in (owned_db_hook, owned_db_nonce, owned_pb_legacy):
                self.assertFalse((bdir / gone).exists())
                for suf in (".db", ".db-wal", ".db-shm", ".pb"):
                    self.assertFalse((cdir / f"{gone}{suf}").exists())

            # Pre-existing and unrelated conversations are 100% preserved
            self.assertTrue((bdir / pre_db_id).is_dir())
            self.assertTrue((cdir / f"{pre_db_id}.db").is_file())
            self.assertTrue((cdir / f"{pre_db_id}.db-wal").is_file())
            self.assertTrue((cdir / f"{pre_conv_only_id}.db").is_file())
            self.assertTrue((bdir / unrelated_db_id).is_dir())
            self.assertTrue((cdir / f"{unrelated_db_id}.db").is_file())

    def test_nonzero_clean_rc_fails_closed_without_unlinking_db(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cy-m5-agy-fail-") as td_s:
            td = Path(td_s)
            bdir = td / "brain"
            cdir = td / "conversations"
            ws = td / "ws"
            ws.mkdir(parents=True)
            bdir.mkdir(parents=True)
            cdir.mkdir(parents=True)

            owned_cid = "66666666-6666-6666-6666-666666666666"
            (bdir / owned_cid).mkdir(parents=True)
            (cdir / f"{owned_cid}.db").write_bytes(b"sqlite3-stub")

            def failing_runner(_cmd: list[str], **_kw: object) -> SimpleNamespace:
                return SimpleNamespace(returncode=1)

            res = C.safe_clean_agy_conversations(
                "agy",
                before_brain_ids=set(),
                before_conv_ids=set(),
                hook_reported_cids={owned_cid},
                workspace_path=ws,
                run_nonce="cy-m5-fail-nonce-1234",
                brain_dir=bdir,
                conv_dir=cdir,
                runner=failing_runner,
            )
            self.assertFalse(res["cleanup_all_zero"])
            self.assertEqual(res["clean_rcs"], [1])
            self.assertTrue((cdir / f"{owned_cid}.db").is_file())

    def test_missing_parent_dir_and_distinct_db_vs_pb_loss_fail_closed(self) -> None:
        """Regression test for A-M10: missing parent dirs or losing `.db` when `.pb` exists MUST fail closed."""
        with tempfile.TemporaryDirectory(prefix="cy-m5-agy-am10-") as td_s:
            td = Path(td_s)
            bdir = td / "brain"
            cdir = td / "conversations"
            ws = td / "ws"
            ws.mkdir(parents=True)
            bdir.mkdir(parents=True)
            cdir.mkdir(parents=True)

            pre_both = "77777777-7777-7777-7777-777777777777"
            owned = "88888888-8888-8888-8888-888888888888"
            (bdir / pre_both).mkdir()
            (cdir / f"{pre_both}.db").write_bytes(b"db")
            (cdir / f"{pre_both}.pb").write_bytes(b"pb")
            before_brain, before_conv = C.snapshot_agy_state(brain_dir=bdir, conv_dir=cdir)
            self.assertEqual(before_conv, {f"{pre_both}.db", f"{pre_both}.pb"})

            # Case 1: `.db` disappears while `.pb` remains -> MUST be detected as missing!
            (bdir / owned).mkdir()
            (cdir / f"{owned}.db").write_bytes(b"owned")
            (cdir / f"{pre_both}.db").unlink()
            res1 = C.safe_clean_agy_conversations(
                "agy",
                before_brain_ids=before_brain,
                before_conv_ids=before_conv,
                hook_reported_cids={owned},
                workspace_path=ws,
                run_nonce="cy-m5-am10-nonce-1111",
                brain_dir=bdir,
                conv_dir=cdir,
                runner=lambda cmd, **_kw: SimpleNamespace(returncode=0),
            )
            self.assertFalse(res1["preexisting_intact"])
            self.assertEqual(res1["preexisting_missing_conv"], [f"{pre_both}.db"])
            self.assertFalse(res1["cleanup_all_zero"])

            # Case 2: entire `brain/` and `conversations/` directories disappear -> MUST fail closed!
            shutil.rmtree(bdir)
            shutil.rmtree(cdir)
            res2 = C.safe_clean_agy_conversations(
                "agy",
                before_brain_ids=before_brain,
                before_conv_ids=before_conv,
                hook_reported_cids=set(),
                workspace_path=ws,
                run_nonce="cy-m5-am10-nonce-2222",
                brain_dir=bdir,
                conv_dir=cdir,
                runner=lambda cmd, **_kw: SimpleNamespace(returncode=0),
            )
            self.assertFalse(res2["preexisting_intact"])
            self.assertEqual(res2["preexisting_missing_brain"], [pre_both])
            self.assertEqual(set(res2["preexisting_missing_conv"]), {f"{pre_both}.db", f"{pre_both}.pb"})
            self.assertFalse(res2["cleanup_all_zero"])

    def test_concurrent_overlapping_runs_and_shared_subagent_literal_never_cross_delete(self) -> None:
        """Regression test for Astra B3: overlapping probe runs + unrelated new conversation must NEVER cross-delete."""
        with tempfile.TemporaryDirectory(prefix="cy-m5-agy-b3-") as td_s:
            td = Path(td_s)
            bdir = td / "brain"
            cdir = td / "conversations"
            ws_a = td / "ws-run-a"
            ws_b = td / "ws-run-b"
            ws_other = td / "ws-unrelated"
            for d in (bdir, cdir, ws_a, ws_b, ws_other):
                d.mkdir(parents=True)

            pre_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
            root_a = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
            child_a = "cccccccc-cccc-cccc-cccc-cccccccccccc"
            root_b = "dddddddd-dddd-dddd-dddd-dddddddddddd"
            child_b = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
            unrelated_new = "ffffffff-ffff-ffff-ffff-ffffffffffff"

            nonce_a = "cy-m5-agy-runA-11112222"
            nonce_b = "cy-m5-agy-runB-33334444"

            def mk_conv(cid: str, steps: list[dict[str, object]]) -> None:
                tx = bdir / cid / ".system_generated" / "logs" / "transcript.jsonl"
                tx.parent.mkdir(parents=True, exist_ok=True)
                tx.write_text("\n".join(json.dumps(s) for s in steps) + "\n", encoding="utf-8")
                (cdir / f"{cid}.db").write_bytes(b"sqlite3")

            mk_conv(pre_id, [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "operator real session"}])

            # Both Run A and Run B snapshot BEFORE either creates conversations (overlapping!)
            before_b_a, before_c_a = C.snapshot_agy_state(brain_dir=bdir, conv_dir=cdir)
            before_b_b, before_c_b = C.snapshot_agy_state(brain_dir=bdir, conv_dir=cdir)

            # Both runs create root + child conversations, PLUS an unrelated new user conversation
            # that happens to mention the old shared literal `"AGY_SUBAGENT_SPOOF"`!
            mk_conv(root_a, [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": f"Init {nonce_a} in {ws_a.resolve()}"}])
            mk_conv(
                child_a,
                [
                    {
                        "type": "USER_INPUT",
                        "source": "AGENT",
                        "rootConversationId": root_a,
                        "content": f"Run AGY_SUBAGENT_SPOOF_{nonce_a} in {ws_a.resolve()}",
                    }
                ],
            )
            mk_conv(root_b, [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": f"Init {nonce_b} in {ws_b.resolve()}"}])
            mk_conv(
                child_b,
                [
                    {
                        "type": "USER_INPUT",
                        "source": "AGENT",
                        "rootConversationId": root_b,
                        "content": f"Run AGY_SUBAGENT_SPOOF_{nonce_b} in {ws_b.resolve()}",
                    }
                ],
            )
            mk_conv(
                unrelated_new,
                [
                    {
                        "type": "USER_INPUT",
                        "source": "USER_EXPLICIT",
                        "content": f"Talking about AGY_SUBAGENT_SPOOF and {ws_other.resolve()} without run nonce",
                    }
                ],
            )

            def fake_clean(cmd: list[str], **_kw: object) -> SimpleNamespace:
                cid = cmd[-1]
                p = cdir / f"{cid}.db"
                if p.exists():
                    p.unlink()
                return SimpleNamespace(returncode=0)

            # Run A discovers ONLY child_a (never child_b, root_b, or unrelated_new!)
            children_a = C.collect_owned_agy_subagent_cids(
                before_brain_ids=before_b_a,
                before_conv_ids=before_c_a,
                hook_reported_cids={root_a},
                workspace_path=ws_a,
                run_nonce=nonce_a,
                brain_dir=bdir,
                conv_dir=cdir,
            )
            self.assertEqual(children_a, {child_a})
            res_a = C.safe_clean_agy_conversations(
                "agy",
                before_brain_ids=before_b_a,
                before_conv_ids=before_c_a,
                hook_reported_cids={root_a},
                workspace_path=ws_a,
                run_nonce=nonce_a,
                brain_dir=bdir,
                conv_dir=cdir,
                runner=fake_clean,
            )
            self.assertTrue(res_a["cleanup_all_zero"])
            self.assertEqual(res_a["owned_count"], 2)
            # Run B's root + child AND pre-existing AND unrelated_new are 100% intact!
            for kept in (pre_id, root_b, child_b, unrelated_new):
                self.assertTrue((bdir / kept).is_dir(), f"{kept} brain must remain intact")
                self.assertTrue((cdir / f"{kept}.db").is_file(), f"{kept}.db must remain intact")

            # Run B discovers ONLY child_b and leaves pre_id + unrelated_new intact!
            children_b = C.collect_owned_agy_subagent_cids(
                before_brain_ids=before_b_b,
                before_conv_ids=before_c_b,
                hook_reported_cids={root_b},
                workspace_path=ws_b,
                run_nonce=nonce_b,
                brain_dir=bdir,
                conv_dir=cdir,
            )
            self.assertEqual(children_b, {child_b})
            res_b = C.safe_clean_agy_conversations(
                "agy",
                before_brain_ids=before_b_b,
                before_conv_ids=before_c_b,
                hook_reported_cids={root_b},
                workspace_path=ws_b,
                run_nonce=nonce_b,
                brain_dir=bdir,
                conv_dir=cdir,
                runner=fake_clean,
            )
            self.assertTrue(res_b["cleanup_all_zero"])
            self.assertEqual(res_b["owned_count"], 2)
            for kept in (pre_id, unrelated_new):
                self.assertTrue((bdir / kept).is_dir())
                self.assertTrue((cdir / f"{kept}.db").is_file())

    def test_quoted_logs_contradictory_parent_and_split_records_never_deleted_astra_b1(self) -> None:
        """Regression test for Round 3 Astra B1:
        1. Quoted diagnostic log inside PLANNER_RESPONSE containing nonce+ws+parent -> MUST NOT delete.
        2. Contradictory structured rootConversationId pointing to foreign conv -> MUST NOT delete.
        3. Tokens distributed across separate transcript records -> MUST NOT delete.
        4. Ambiguous candidates are preserved and reported in `preserved_ambiguous_cids`."""
        with tempfile.TemporaryDirectory(prefix="cy-m5-agy-r3-b1-") as td_s:
            td = Path(td_s)
            bdir = td / "brain"
            cdir = td / "conversations"
            ws = td / "ws-b1"
            for d in (bdir, cdir, ws):
                d.mkdir(parents=True)

            root_id = "10000000-0000-0000-0000-000000000001"
            foreign_root = "10000000-0000-0000-0000-000000000099"
            quoted_log_cid = "20000000-0000-0000-0000-000000000002"
            contradictory_cid = "30000000-0000-0000-0000-000000000003"
            split_records_cid = "40000000-0000-0000-0000-000000000004"
            legit_child_cid = "50000000-0000-0000-0000-000000000005"
            parentless_cid = "60000000-0000-0000-0000-000000000006"
            split_parent_cid = "70000000-0000-0000-0000-000000000007"
            self_root_cid = "80000000-0000-0000-0000-000000000008"
            user_explicit_all_three_cid = "90000000-0000-0000-0000-000000000009"
            agent_text_only_uuid_cid = "91000000-0000-0000-0000-000000000010"
            grandchild_cid = "92000000-0000-0000-0000-000000000011"
            nonce = "cy-m5-r3-b1-nonce-abcdef"

            def mk(cid: str, steps: list[dict[str, object]]) -> None:
                tx = bdir / cid / ".system_generated" / "logs" / "transcript.jsonl"
                tx.parent.mkdir(parents=True, exist_ok=True)
                tx.write_text("\n".join(json.dumps(s) for s in steps) + "\n", encoding="utf-8")
                (cdir / f"{cid}.db").write_bytes(b"sqlite3")

            before_b, before_c = C.snapshot_agy_state(brain_dir=bdir, conv_dir=cdir)
            mk(root_id, [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": f"Init {nonce} {ws.resolve()}"}])

            # Case 1: Unrelated conversation whose PLANNER_RESPONSE quotes a diagnostic log containing all 3 tokens!
            mk(
                quoted_log_cid,
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Inspect the latest logs"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "content": f"Found log: nonce={nonce} ws={ws.resolve()} parent={root_id}",
                    },
                ],
            )
            # Case 2: Contradictory structured `rootConversationId` points to foreign_root even though text matches!
            mk(
                contradictory_cid,
                [
                    {
                        "type": "USER_INPUT",
                        "source": "USER_EXPLICIT",
                        "rootConversationId": foreign_root,
                        "content": f"Workspace {ws.resolve()} run {nonce} parent {root_id}",
                    }
                ],
            )
            # Case 3: Tokens split across 3 separate records!
            mk(
                split_records_cid,
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": f"mention {nonce}"},
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": f"path {ws.resolve()}"},
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": f"ref {root_id}"},
                ],
            )
            # Case 4 (Round 4 Astra B1): Nonce + workspace in ONE USER_INPUT, NO parent link -> MUST NOT delete!
            mk(
                parentless_cid,
                [
                    {
                        "type": "USER_INPUT",
                        "source": "USER_EXPLICIT",
                        "content": f"Operator notes referencing {nonce} at {ws.resolve()}",
                    }
                ],
            )
            # Case 5 (Round 4 Astra B1): Nonce + workspace together in Step 1, parent in Step 2 -> MUST NOT delete!
            mk(
                split_parent_cid,
                [
                    {
                        "type": "USER_INPUT",
                        "source": "USER_EXPLICIT",
                        "content": f"Saw {nonce} in {ws.resolve()}",
                    },
                    {
                        "type": "USER_INPUT",
                        "source": "USER_EXPLICIT",
                        "content": f"Also related to {root_id}",
                    },
                ],
            )
            # Case 6 (Round 4 Astra B1): Self-root declaration (`rootConversationId == cand`) with matching text -> MUST NOT delete!
            mk(
                self_root_cid,
                [
                    {
                        "type": "USER_INPUT",
                        "source": "USER_EXPLICIT",
                        "rootConversationId": self_root_cid,
                        "content": f"Debugging {ws.resolve()} {nonce} {root_id}",
                    }
                ],
            )
            # Case 7 (Round 5 Astra R5-B1): Ordinary `USER_EXPLICIT` input quoting workspace, nonce,
            # AND root UUID in freeform text WITHOUT structured parent metadata -> MUST NOT delete!
            mk(
                user_explicit_all_three_cid,
                [
                    {
                        "type": "USER_INPUT",
                        "source": "USER_EXPLICIT",
                        "content": f"Operator pasting diagnostic: Workspace {ws.resolve()} run {nonce} parent {root_id}",
                    }
                ],
            )
            # Case 8 (Round 5 Astra R5-B1): Non-USER_EXPLICIT step mentioning root UUID in text ONLY
            # without structured parent metadata -> MUST NOT delete!
            mk(
                agent_text_only_uuid_cid,
                [
                    {
                        "type": "USER_INPUT",
                        "source": "AGENT",
                        "content": f"Workspace {ws.resolve()} run {nonce} parent {root_id}",
                    }
                ],
            )
            # Case 9 (Round 5 Astra R5-B1): Transitive grandchild pointing to `legit_child_cid` (not
            # in `hook_reported_cids`): because inferred children are NEVER promoted into
            # `hook_reported_cids`, grandchild MUST NOT be deleted!
            mk(
                grandchild_cid,
                [
                    {
                        "type": "USER_INPUT",
                        "source": "AGENT",
                        "rootConversationId": legit_child_cid,
                        "content": f"Workspace {ws.resolve()} run {nonce} parent {legit_child_cid}",
                    }
                ],
            )
            # Case 10: Legitimate child subagent with positive native `source=AGENT` + structured
            # `rootConversationId=root_id` + nonce + workspace in ONE USER_INPUT and no contradiction.
            mk(
                legit_child_cid,
                [
                    {
                        "type": "USER_INPUT",
                        "source": "AGENT",
                        "rootConversationId": root_id,
                        "content": f"Workspace {ws.resolve()} run {nonce} parent {root_id}: subagent test",
                    }
                ],
            )

            children = C.collect_owned_agy_subagent_cids(
                before_brain_ids=before_b,
                before_conv_ids=before_c,
                hook_reported_cids={root_id},
                workspace_path=ws,
                run_nonce=nonce,
                brain_dir=bdir,
                conv_dir=cdir,
            )
            self.assertEqual(children, {legit_child_cid})

            def fake_clean(cmd: list[str], **_kw: object) -> SimpleNamespace:
                p = cdir / f"{cmd[-1]}.db"
                if p.exists():
                    p.unlink()
                return SimpleNamespace(returncode=0)

            # Call `safe_clean_agy_conversations` strictly with `hook_reported_cids={root_id}`
            # (NEVER merging inferred `children` into `hook_reported_cids`, `Astra R5-B1`)!
            res = C.safe_clean_agy_conversations(
                "agy",
                before_brain_ids=before_b,
                before_conv_ids=before_c,
                hook_reported_cids={root_id},
                workspace_path=ws,
                run_nonce=nonce,
                brain_dir=bdir,
                conv_dir=cdir,
                runner=fake_clean,
            )
            self.assertTrue(res["cleanup_all_zero"])
            self.assertEqual(res["owned_count"], 2)
            expected_preserved = {
                quoted_log_cid,
                contradictory_cid,
                split_records_cid,
                parentless_cid,
                split_parent_cid,
                self_root_cid,
                user_explicit_all_three_cid,
                agent_text_only_uuid_cid,
                grandchild_cid,
            }
            self.assertEqual(set(res["preserved_ambiguous_cids"]), expected_preserved)
            for preserved in expected_preserved:
                self.assertTrue((bdir / preserved).is_dir(), preserved)
                self.assertTrue((cdir / f"{preserved}.db").is_file(), preserved)

    def test_agy_command_correlation_rejects_anonymous_fallback_when_identified_call_exists(self) -> None:
        """Regression test for Astra R9-M2 / Opus R9 L2 across both transcript files."""
        import importlib.util

        matrix_path = Path(__file__).resolve().parent / "live-6-harness-matrix.py"
        spec = importlib.util.spec_from_file_location("m5_live_matrix_mod", matrix_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        find_fn = mod.find_agy_tool_result_for_command

        with tempfile.TemporaryDirectory(prefix="cy-m5-r9m2-") as td_s:
            td = Path(td_s)
            tx = td / "transcript.jsonl"
            tx_full = td / "transcript_full.jsonl"

            # Case 1: Anonymous completed command followed by an identical IDENTIFIED command
            # whose output has NOT arrived yet (`out_idx >= len(steps)`) -> MUST return None!
            tx.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-12-27T04:00:01Z",
                                "tool_calls": [
                                    {"name": "run_command", "args": {"CommandLine": "callyard show x1a"}}
                                ],
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "status": "DONE",
                                "created_at": "2026-12-27T04:00:02Z",
                                "exit_code": 1,
                                "content": "Command exited with 1: Forbidden",
                            }
                        ),
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-12-27T04:00:03Z",
                                "tool_calls": [
                                    {
                                        "id": "tc-pending-2",
                                        "name": "run_command",
                                        "args": {"CommandLine": "callyard show x1a"},
                                    }
                                ],
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertIsNone(find_fn(tx, ["show", "x1a"], "tc-pending-2", 0))

            # Case 2: Cross-file reconciliation: `transcript_full.jsonl` has anonymous completed
            # command while `transcript.jsonl` has an identified call (cancelled/pending) -> MUST return None!
            tx_full.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-12-27T04:00:01Z",
                                "tool_calls": [
                                    {"name": "run_command", "args": {"CommandLine": "callyard show y2b"}}
                                ],
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "status": "DONE",
                                "created_at": "2026-12-27T04:00:02Z",
                                "exit_code": 1,
                                "content": "Command exited with 1: Forbidden",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            tx.write_text(
                json.dumps(
                    {
                        "type": "PLANNER_RESPONSE",
                        "created_at": "2026-12-27T04:00:03Z",
                        "tool_calls": [
                            {
                                "id": "tc-cross-2",
                                "name": "run_command",
                                "args": {"CommandLine": '"callyard show y2b"'},
                            }
                        ],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertIsNone(find_fn(tx, ["show", "y2b"], "tc-cross-2", 0))

            # Case 3: Real `agy 1.6.4` schema — zero IDs in either file, single unique call -> returns output!
            tx_full.unlink()
            tx.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-12-27T04:00:01Z",
                                "tool_calls": [
                                    {"name": "run_command", "args": {"CommandLine": '"callyard show z3c"'}}
                                ],
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "status": "DONE",
                                "created_at": "2026-12-27T04:00:02Z",
                                "exit_code": 1,
                                "content": "Command exited with 1: not authorized to view message",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res = find_fn(tx, ["show", "z3c"], "tc-agy-live-1", 0)
            self.assertIsNotNone(res)
            assert res is not None
            self.assertIn("not authorized", res)

    def test_agy_command_correlation_rejects_cross_file_anonymous_ambiguity_r11_m3(self) -> None:
        """Regression test for Astra R11-M3: if `transcript_full.jsonl` has 1 completed anonymous
        call while `transcript.jsonl` has that completed call PLUS a pending anonymous call with
        identical argv, `find_agy_tool_result_for_command` MUST return None (never bind earlier output)."""
        import importlib.util

        matrix_path = Path(__file__).resolve().parent / "live-6-harness-matrix.py"
        spec = importlib.util.spec_from_file_location("m5_live_matrix_mod_r11", matrix_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        find_fn = mod.find_agy_tool_result_for_command

        with tempfile.TemporaryDirectory(prefix="cy-m5-r11m3-") as td_s:
            td = Path(td_s)
            tx = td / "transcript.jsonl"
            tx_full = td / "transcript_full.jsonl"

            # `transcript_full.jsonl` has ONLY the first completed anonymous command...
            tx_full.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-12-27T05:00:01Z",
                                "tool_calls": [
                                    {"name": "run_command", "args": {"CommandLine": "callyard show q9w"}}
                                ],
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "status": "DONE",
                                "created_at": "2026-12-27T05:00:02Z",
                                "exit_code": 1,
                                "content": "Command exited with 1: Forbidden",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            # ...while `transcript.jsonl` has BOTH the earlier completed call AND a subsequent
            # pending anonymous call with identical argv -> cross-file ambiguity MUST fail closed!
            tx.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-12-27T05:00:01Z",
                                "tool_calls": [
                                    {"name": "run_command", "args": {"CommandLine": "callyard show q9w"}}
                                ],
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "status": "DONE",
                                "created_at": "2026-12-27T05:00:02Z",
                                "exit_code": 1,
                                "content": "Command exited with 1: Forbidden",
                            }
                        ),
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-12-27T05:00:05Z",
                                "tool_calls": [
                                    {"name": "run_command", "args": {"CommandLine": "callyard show q9w"}}
                                ],
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertIsNone(find_fn(tx, ["show", "q9w"], "tc-anon-ambig", 0))

    def test_agy_command_correlation_rejects_split_distinct_and_conflicting_cross_file_calls_r12_m2(self) -> None:
        """Regression test for Astra R12-M2:
        1. Older completed anonymous call in `transcript_full.jsonl` + newer pending identical
           anonymous call in `transcript.jsonl` -> MUST return None.
        2. Conflicting completed outputs across `transcript_full.jsonl` vs `transcript.jsonl` -> MUST return None.
        3. Genuinely mirrored pair (identical OR compact truncated with `truncated_fields`) -> returns full output."""
        import importlib.util

        matrix_path = Path(__file__).resolve().parent / "live-6-harness-matrix.py"
        spec = importlib.util.spec_from_file_location("m5_live_matrix_mod_r12", matrix_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        find_fn = mod.find_agy_tool_result_for_command

        with tempfile.TemporaryDirectory(prefix="cy-m5-r12m2-") as td_s:
            td = Path(td_s)
            tx = td / "transcript.jsonl"
            tx_full = td / "transcript_full.jsonl"

            # Case 1: Older completed in full (T1) + newer pending in compact (T2) -> MUST return None!
            tx_full.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-12-27T05:00:01Z",
                                "tool_calls": [
                                    {"name": "run_command", "args": {"CommandLine": "callyard show m2a"}}
                                ],
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "status": "DONE",
                                "created_at": "2026-12-27T05:00:02Z",
                                "exit_code": 1,
                                "content": "Command exited with 1: Forbidden",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            tx.write_text(
                json.dumps(
                    {
                        "type": "PLANNER_RESPONSE",
                        "created_at": "2026-12-27T05:00:09Z",
                        "tool_calls": [
                            {"name": "run_command", "args": {"CommandLine": "callyard show m2a"}}
                        ],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertIsNone(find_fn(tx, ["show", "m2a"], "tc-split-1", 0))

            # Case 2: Conflicting completed outputs at same timestamp -> MUST return None!
            tx.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-12-27T05:00:01Z",
                                "tool_calls": [
                                    {"name": "run_command", "args": {"CommandLine": "callyard show m2a"}}
                                ],
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "status": "DONE",
                                "created_at": "2026-12-27T05:00:02Z",
                                "exit_code": 0,
                                "content": "Command exited with 0: Allowed",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertIsNone(find_fn(tx, ["show", "m2a"], "tc-conflict-1", 0))

            # Case 3: Genuine mirrored pair with truncated compact output -> returns full content!
            full_text = "Command exited with 1: not authorized to view private message #m2a (full details here)"
            tx_full.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-12-27T05:00:01Z",
                                "tool_calls": [
                                    {"name": "run_command", "args": {"CommandLine": "callyard show m2a"}}
                                ],
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "status": "DONE",
                                "created_at": "2026-12-27T05:00:02Z",
                                "exit_code": 1,
                                "content": full_text,
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            tx.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-12-27T05:00:01Z",
                                "tool_calls": [
                                    {"name": "run_command", "args": {"CommandLine": "callyard show m2a"}}
                                ],
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "status": "DONE",
                                "created_at": "2026-12-27T05:00:02Z",
                                "exit_code": 1,
                                "truncated_fields": ["content"],
                                "content": full_text[:48] + "... [truncated]",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertEqual(find_fn(tx, ["show", "m2a"], "tc-mirror-1", 0), full_text)

    def test_agy_command_correlation_rejects_contradictory_truncated_output_past_40_chars_r13_m2(
        self,
    ) -> None:
        """Regression test for Astra R13-M2: truncated output with matching 40+ char prefix but
        contradictory visible text (`active_for_caller=false` vs `active_for_caller=true`) MUST be rejected!"""
        import importlib.util

        matrix_path = Path(__file__).resolve().parent / "live-6-harness-matrix.py"
        spec = importlib.util.spec_from_file_location("m5_live_matrix_mod_r13_m2", matrix_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        find_fn = mod.find_agy_tool_result_for_command

        with tempfile.TemporaryDirectory(prefix="cy-m5-r13m2-") as td_s:
            td = Path(td_s)
            tx = td / "transcript.jsonl"
            tx_full = td / "transcript_full.jsonl"
            shared_prefix = "Command exited with 0: brb status snapshot for planned restart id=brb12345 "
            assert len(shared_prefix) > 60
            full_text = shared_prefix + "active_for_caller=false state=cancelled trailing_details=ok"
            contradictory_trunc = shared_prefix + "active_for_caller=true ... [truncated]"

            def write_pair(full_out: str, compact_out: str) -> None:
                call_step = {
                    "type": "PLANNER_RESPONSE",
                    "created_at": "2026-12-27T08:00:01Z",
                    "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": "callyard brb --status brb12345"}}
                    ],
                }
                tx_full.write_text(
                    "\n".join(
                        [
                            json.dumps(call_step),
                            json.dumps(
                                {
                                    "type": "GENERIC",
                                    "status": "DONE",
                                    "created_at": "2026-12-27T08:00:02Z",
                                    "exit_code": 0,
                                    "content": full_out,
                                }
                            ),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                tx.write_text(
                    "\n".join(
                        [
                            json.dumps(call_step),
                            json.dumps(
                                {
                                    "type": "GENERIC",
                                    "status": "DONE",
                                    "created_at": "2026-12-27T08:00:02Z",
                                    "exit_code": 0,
                                    "truncated_fields": ["content"],
                                    "content": compact_out,
                                }
                            ),
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )

            # Contradictory text past char 40 -> MUST return None!
            write_pair(full_text, contradictory_trunc)
            self.assertIsNone(find_fn(tx, ["brb", "--status", "brb12345"], "tc-r13-m2-1", 0))

            # Head+tail truncation with contradictory tail -> MUST return None!
            write_pair(full_text, shared_prefix + "... [truncated 10 chars] ...trailing_details=BAD")
            self.assertIsNone(find_fn(tx, ["brb", "--status", "brb12345"], "tc-r13-m2-2", 0))

            # Genuine prefix truncation matching ALL visible chars -> returns full_text!
            write_pair(full_text, shared_prefix + "active_for_caller=false... [truncated]")
            self.assertEqual(find_fn(tx, ["brb", "--status", "brb12345"], "tc-r13-m2-3", 0), full_text)

            # Genuine head+tail truncation matching both head and tail -> returns full_text!
            write_pair(full_text, shared_prefix + "... [truncated] ...trailing_details=ok")
            self.assertEqual(find_fn(tx, ["brb", "--status", "brb12345"], "tc-r13-m2-4", 0), full_text)

    def test_zero_tcp_listeners_fails_closed_on_lsof_error_r13_l1(self) -> None:
        """Regression test for Astra R13-L1: `lsof` exit code 2 or diagnostic stderr MUST fail closed!"""
        import importlib.util
        import os

        matrix_path = Path(__file__).resolve().parent / "live-6-harness-matrix.py"
        spec = importlib.util.spec_from_file_location("m5_live_matrix_mod_r13_l1", matrix_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        orig_run = mod.run_cmd
        try:
            # Exit code 2 + diagnostic stderr + empty stdout -> MUST return False!
            mod.run_cmd = lambda *_a, **_kw: SimpleNamespace(
                returncode=2, stdout="", stderr="lsof: illegal option\n"
            )
            self.assertFalse(mod.check_zero_tcp_listeners(os.getpid()))

            # Exit code 1 + stderr -> MUST return False!
            mod.run_cmd = lambda *_a, **_kw: SimpleNamespace(
                returncode=1, stdout="", stderr="lsof: WARNING: cannot stat\n"
            )
            self.assertFalse(mod.check_zero_tcp_listeners(os.getpid()))

            # Exit code 1 + empty stdout & empty stderr (BSD/macOS no-match) -> True!
            mod.run_cmd = lambda *_a, **_kw: SimpleNamespace(returncode=1, stdout="", stderr="")
            self.assertTrue(mod.check_zero_tcp_listeners(os.getpid()))

            # Exit code 0 with actual LISTEN socket row -> False!
            mod.run_cmd = lambda *_a, **_kw: SimpleNamespace(
                returncode=0,
                stdout="COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\ncallyard 123 jon 5u IPv4 0x1 0t0 TCP 127.0.0.1:9999 (LISTEN)\n",
                stderr="",
            )
            self.assertFalse(mod.check_zero_tcp_listeners(os.getpid()))
        finally:
            mod.run_cmd = orig_run


if __name__ == "__main__":
    unittest.main()
