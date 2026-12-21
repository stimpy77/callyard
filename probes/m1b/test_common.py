#!/usr/bin/env python3
r"""
Unit & fault-injection test suite for `probes/m1b/_common.py`.

Exercises all `H1` / `R2-H1` / `R2-H2` / `R2-H5` / `M1` / `M7` / `M8` safety invariants offline
without touching any real operator configuration files or opening any TCP listening ports:
  - Broker startup failure after `~/.claude.json` trust mutation
  - Session startup failure & purge failure
  - KeyboardInterrupt interruption mid-probe
  - Originally absent `~/.claude.json` (cleanly removed vs external creation before/after trust preserved!)
  - Concurrent operator edits BEFORE AND AFTER `trust_workspace()` preserved surgically (R2-H1)
  - `~/.claude/settings.json` tamper detection
  - `atomic_write_bytes` exact `0600` file permissions (no umask leak)
  - `safe_clean_agy_conversations` refuses pre-existing & unrelated static-marker conversations (R2-H2)
  - Redaction scanner catching terminal `/Users/example`, JSON-escaped `\/Users\/example`,
    mixed `\u002f` / `\u0055` Unicode escapes, URL-encoded `%2FUsers%2Fexample`, quoted JSON API keys,
    `github_pat_`, `Bearer`, and `Basic` authorization tokens (M8)
  - `RestartableUdsSQLiteBroker` (UDS-only, zero TCP ports) true stop/restart recovery +
    server-side root authorization refusing child `join`/`send` even when caller spoofs `is_child=False`
  - Dynamic `resolve_pi_tools_dir()` inventory discovery
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402


class TestClaudeConfigGuardFaultInjection(unittest.TestCase):
    def setUp(self) -> None:
        self.td = Path(tempfile.mkdtemp(prefix="cy-test-guard-"))
        self.claude_json = self.td / ".claude.json"
        self.settings_json = self.td / ".claude" / "settings.json"
        self.settings_json.parent.mkdir(parents=True, exist_ok=True)
        self.settings_json.write_text('{"hooks": {"keep": true}}\n', encoding="utf-8")
        self.ws = self.td / "probe-ws"
        self.ws.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self.td, ignore_errors=True)

    def test_broker_startup_failure_restores_exact_snapshot(self) -> None:
        orig = '{"projects": {"/keep": {"hasTrustDialogAccepted": true}}, "theme": "dark"}\n'
        self.claude_json.write_text(orig, encoding="utf-8")
        guard = C.ClaudeConfigGuard(
            claude_json_path=self.claude_json,
            settings_json_path=self.settings_json,
            lock_path=self.td / ".lock",
        )
        with self.assertRaisesRegex(RuntimeError, "simulated broker startup failure"):
            with guard:
                guard.trust_workspace(self.ws)
                self.assertIn(str(self.ws.resolve()), json.loads(self.claude_json.read_text())["projects"])
                raise RuntimeError("simulated broker startup failure")
        self.assertEqual(self.claude_json.read_text("utf-8"), orig)
        self.assertTrue(guard.claude_json_verified_clean)
        self.assertTrue(guard.exact_snapshot_restored)
        self.assertTrue(guard.settings_json_unchanged)
        self.assertEqual(guard.restored_mode, "exact_snapshot_restored")

    def test_session_startup_and_purge_failure_restores_cleanly(self) -> None:
        orig = '{"projects": {}}\n'
        self.claude_json.write_text(orig, encoding="utf-8")
        guard = C.ClaudeConfigGuard(
            claude_json_path=self.claude_json,
            settings_json_path=self.settings_json,
            lock_path=self.td / ".lock",
        )
        with self.assertRaisesRegex(OSError, "simulated purge failure"):
            with guard:
                guard.trust_workspace(self.ws)
                try:
                    raise RuntimeError("simulated session startup failure")
                finally:
                    raise OSError("simulated purge failure")
        self.assertEqual(self.claude_json.read_text("utf-8"), orig)
        self.assertTrue(guard.claude_json_verified_clean)

    def test_keyboard_interrupt_restores_cleanly(self) -> None:
        orig = '{"projects": {}, "numStartups": 5}\n'
        self.claude_json.write_text(orig, encoding="utf-8")
        guard = C.ClaudeConfigGuard(
            claude_json_path=self.claude_json,
            settings_json_path=self.settings_json,
            lock_path=self.td / ".lock",
        )
        with self.assertRaises(KeyboardInterrupt):
            with guard:
                guard.trust_workspace(self.ws)
                raise KeyboardInterrupt()
        self.assertEqual(self.claude_json.read_text("utf-8"), orig)
        self.assertTrue(guard.claude_json_verified_clean)

    def test_originally_absent_claude_json_removed(self) -> None:
        self.assertFalse(self.claude_json.exists())
        guard = C.ClaudeConfigGuard(
            claude_json_path=self.claude_json,
            settings_json_path=self.settings_json,
            lock_path=self.td / ".lock",
        )
        with guard:
            guard.trust_workspace(self.ws)
            self.assertTrue(self.claude_json.is_file())
            mode = stat.S_IMODE(self.claude_json.stat().st_mode)
            self.assertEqual(mode, 0o600)
        self.assertFalse(self.claude_json.exists())
        self.assertEqual(guard.restored_mode, "removed_newly_created")
        self.assertTrue(guard.exact_snapshot_restored)
        self.assertTrue(guard.claude_json_verified_clean)

    def test_concurrent_operator_edit_after_trust_is_preserved(self) -> None:
        orig = '{"projects": {"/existing": {"hasTrustDialogAccepted": true}}, "counter": 1}\n'
        self.claude_json.write_text(orig, encoding="utf-8")
        guard = C.ClaudeConfigGuard(
            claude_json_path=self.claude_json,
            settings_json_path=self.settings_json,
            lock_path=self.td / ".lock",
        )
        with guard:
            guard.trust_workspace(self.ws)
            cur = json.loads(self.claude_json.read_text("utf-8"))
            cur["counter"] = 2
            cur["projects"]["/operator/concurrent-project"] = {"hasTrustDialogAccepted": True}
            self.claude_json.write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
        final = json.loads(self.claude_json.read_text("utf-8"))
        self.assertEqual(guard.restored_mode, "surgical_concurrent_preserved")
        self.assertFalse(guard.exact_snapshot_restored)
        self.assertTrue(guard.claude_json_verified_clean)
        self.assertEqual(final["counter"], 2)
        self.assertIn("/operator/concurrent-project", final["projects"])
        self.assertIn("/existing", final["projects"])
        self.assertNotIn(str(self.ws.resolve()), final["projects"])

    def test_concurrent_operator_edit_before_trust_is_preserved_r2_h1(self) -> None:
        """R2-H1 Interleaving A: Initial {"n":1}, external edit to {"n":2} BEFORE trust_workspace()."""
        self.claude_json.write_text('{"n": 1}\n', encoding="utf-8")
        guard = C.ClaudeConfigGuard(
            claude_json_path=self.claude_json,
            settings_json_path=self.settings_json,
            lock_path=self.td / ".lock",
        )
        with guard:
            # Operator edits ~/.claude.json AFTER __enter__ but BEFORE trust_workspace()
            self.claude_json.write_text('{"n": 2}\n', encoding="utf-8")
            guard.trust_workspace(self.ws)
        final = json.loads(self.claude_json.read_text("utf-8"))
        self.assertEqual(final, {"n": 2})
        self.assertEqual(guard.restored_mode, "surgical_concurrent_preserved")
        self.assertFalse(guard.exact_snapshot_restored)
        self.assertTrue(guard.claude_json_verified_clean)

    def test_absent_then_external_create_before_trust_is_preserved_r2_h1(self) -> None:
        """R2-H1 Interleaving B: Originally absent, operator creates {"n":2} BEFORE trust_workspace()."""
        self.assertFalse(self.claude_json.exists())
        guard = C.ClaudeConfigGuard(
            claude_json_path=self.claude_json,
            settings_json_path=self.settings_json,
            lock_path=self.td / ".lock",
        )
        with guard:
            # Operator creates ~/.claude.json AFTER __enter__ but BEFORE trust_workspace()
            self.claude_json.write_text('{"n": 2}\n', encoding="utf-8")
            guard.trust_workspace(self.ws)
        self.assertTrue(self.claude_json.is_file())
        final = json.loads(self.claude_json.read_text("utf-8"))
        self.assertEqual(final, {"n": 2})
        self.assertEqual(guard.restored_mode, "surgical_concurrent_preserved")
        self.assertTrue(guard.claude_json_verified_clean)

    def test_absent_then_external_replace_with_empty_obj_is_preserved_r3_h1(self) -> None:
        """R3-H1: Originally absent, trust_workspace(), then external writer replaces with `{}`."""
        self.assertFalse(self.claude_json.exists())
        guard = C.ClaudeConfigGuard(
            claude_json_path=self.claude_json,
            settings_json_path=self.settings_json,
            lock_path=self.td / ".lock",
        )
        with guard:
            guard.trust_workspace(self.ws)
            self.claude_json.write_text("{}\n", encoding="utf-8")
        # Externally written `{}` MUST NOT be deleted!
        self.assertTrue(self.claude_json.is_file())
        self.assertEqual(self.claude_json.read_text("utf-8"), "{}\n")
        self.assertEqual(guard.restored_mode, "external_replacement_preserved")
        self.assertTrue(guard.claude_json_verified_clean)

    def test_race_between_read_and_commit_preserves_external_write_r3_h1(self) -> None:
        """R3-H1: External write between restoration read and unlink/replace must NEVER be lost."""
        # Case A: Originally absent, race right before unlink_new -> retry preserves external file!
        self.assertFalse(self.claude_json.exists())
        raced_once = [False]

        def race_absent(action: str) -> None:
            if action == "unlink_new" and not raced_once[0]:
                raced_once[0] = True
                self.claude_json.write_text('{"operator_new": true}\n', encoding="utf-8")

        guard_a = C.ClaudeConfigGuard(
            claude_json_path=self.claude_json,
            settings_json_path=self.settings_json,
            lock_path=self.td / ".lock-a",
            _before_commit_hook=race_absent,
        )
        with guard_a:
            guard_a.trust_workspace(self.ws)
        self.assertTrue(self.claude_json.is_file())
        self.assertEqual(json.loads(self.claude_json.read_text("utf-8")), {"operator_new": True})

        # Case B: Originally present, race right before restore_snapshot -> retry preserves edit!
        self.claude_json.write_text('{"projects": {}, "flag": 1}\n', encoding="utf-8")
        raced_b = [False]

        def race_present(action: str) -> None:
            if action == "restore_snapshot" and not raced_b[0]:
                raced_b[0] = True
                self.claude_json.write_text(
                    json.dumps({"projects": {str(self.ws.resolve()): {"hasTrustDialogAccepted": True}}, "flag": True}) + "\n",
                    encoding="utf-8",
                )

        guard_b = C.ClaudeConfigGuard(
            claude_json_path=self.claude_json,
            settings_json_path=self.settings_json,
            lock_path=self.td / ".lock-b",
            _before_commit_hook=race_present,
        )
        with guard_b:
            guard_b.trust_workspace(self.ws)
        final_b = json.loads(self.claude_json.read_text("utf-8"))
        # Must preserve boolean True (NOT integer 1!) and strip probe workspace
        self.assertIs(final_b["flag"], True)
        self.assertNotIn(str(self.ws.resolve()), final_b.get("projects", {}))

        # Case C: Continuous external writer racing every commit attempt -> fails safely WITHOUT overwriting!
        self.claude_json.write_text('{"projects": {}, "v": 0}\n', encoding="utf-8")
        ctr = [0]

        def endless_race(_action: str) -> None:
            ctr[0] += 1
            self.claude_json.write_text(
                json.dumps({"projects": {str(self.ws.resolve()): {}}, "v": ctr[0]}) + "\n",
                encoding="utf-8",
            )

        guard_c = C.ClaudeConfigGuard(
            claude_json_path=self.claude_json,
            settings_json_path=self.settings_json,
            lock_path=self.td / ".lock-c",
            _before_commit_hook=endless_race,
        )
        with self.assertRaisesRegex(RuntimeError, "aborted restore"):
            with guard_c:
                guard_c.trust_workspace(self.ws)
        self.assertFalse(guard_c.claude_json_verified_clean)
        self.assertEqual(guard_c.restored_mode, "aborted_concurrent_race")
        self.assertEqual(json.loads(self.claude_json.read_text("utf-8"))["v"], ctr[0])

    def test_settings_json_mutation_is_detected_and_fails(self) -> None:
        self.claude_json.write_text('{"projects": {}}\n', encoding="utf-8")
        guard = C.ClaudeConfigGuard(
            claude_json_path=self.claude_json,
            settings_json_path=self.settings_json,
            lock_path=self.td / ".lock",
        )
        with self.assertRaisesRegex(RuntimeError, "settings.json"):
            with guard:
                guard.trust_workspace(self.ws)
                self.settings_json.write_text('{"hooks": {"tampered": true}}\n', encoding="utf-8")
        self.assertFalse(guard.settings_json_unchanged)

    def test_atomic_write_private_mode_0600_under_permissive_umask(self) -> None:
        old_umask = os.umask(0o000)
        try:
            target = self.td / "secret.json"
            C.atomic_write_bytes(target, b'{"secret": 1}\n', mode=0o600)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        finally:
            os.umask(old_umask)


class TestAgySafeCleanupR2H2(unittest.TestCase):
    def test_unrelated_and_preexisting_conversations_never_deleted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cy-agy-clean-") as td_s:
            td = Path(td_s)
            bdir = td / "brain"
            cdir = td / "conversations"
            ws = td / "disposable-ws"
            ws.mkdir(parents=True)
            bdir.mkdir(parents=True)
            cdir.mkdir(parents=True)

            pre_id = "11111111-1111-1111-1111-111111111111"
            unrelated_new = "22222222-2222-2222-2222-222222222222"
            owned_hook = "33333333-3333-3333-3333-333333333333"
            owned_nonce = "44444444-4444-4444-4444-444444444444"
            run_nonce = "cy-run-a1b2c3d4e5f67890"

            def mk_conv(cid: str, content: str) -> None:
                tx = bdir / cid / ".system_generated" / "logs" / "transcript.jsonl"
                tx.parent.mkdir(parents=True, exist_ok=True)
                tx.write_text(content, encoding="utf-8")
                (cdir / f"{cid}.pb").write_bytes(b"pb")

            # Pre-existing operator conversation (even if falsely passed in hook_cids!)
            mk_conv(pre_id, f"operator work {run_nonce} {ws}")
            # Brand-new unrelated conversation containing old static marker
            mk_conv(unrelated_new, "unrelated user chat mentioning UNRELATED_AGY_M1B01")
            # Owned via workspace-local hook
            mk_conv(owned_hook, json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "hook-owned"}))
            # Owned via independent run_nonce in structured USER_INPUT + workspace ref
            mk_conv(
                owned_nonce,
                json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": f"probe {run_nonce}"})
                + "\n"
                + json.dumps({"type": "SYSTEM_MESSAGE", "content": f"cwd: {ws.resolve()}"})
                + "\n",
            )
            # R3-H2: Unrelated new UUID that merely quotes the workspace path (NO run_nonce in USER_INPUT!)
            unrelated_ws_quote = "55555555-5555-5555-5555-555555555555"
            mk_conv(
                unrelated_ws_quote,
                json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": f"look at {ws.resolve()}"}) + "\n",
            )
            # R3-H2: Unrelated new UUID mentioning run_nonce only in a non-USER_INPUT step (ambiguous -> preserve!)
            unrelated_sys_mention = "66666666-6666-6666-6666-666666666666"
            mk_conv(
                unrelated_sys_mention,
                json.dumps({"type": "PLANNER_RESPONSE", "content": f"quoting {run_nonce} and {ws.resolve()}"}) + "\n",
            )

            # R3-H2: Passing a workspace_path that incorporates run_nonce MUST raise ValueError!
            bad_ws = td / f"agy-ws-{run_nonce}"
            bad_ws.mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "independent of workspace_path"):
                C.safe_clean_agy_conversations(
                    "agy",
                    before_brain_ids={pre_id},
                    hook_reported_cids=set(),
                    workspace_path=bad_ws,
                    run_nonce=run_nonce,
                    brain_dir=bdir,
                    conv_dir=cdir,
                )

            cleaned_ids: list[str] = []

            def fake_runner(cmd: list[str], **_kw: object) -> SimpleNamespace:
                cid = cmd[-1]
                cleaned_ids.append(cid)
                pb = cdir / f"{cid}.pb"
                if pb.exists():
                    pb.unlink()
                return SimpleNamespace(returncode=0)

            res = C.safe_clean_agy_conversations(
                "agy",
                before_brain_ids={pre_id},
                hook_reported_cids={pre_id, owned_hook},
                workspace_path=ws,
                run_nonce=run_nonce,
                brain_dir=bdir,
                conv_dir=cdir,
                runner=fake_runner,
            )
            self.assertTrue(res["cleanup_all_zero"])
            self.assertEqual(set(cleaned_ids), {owned_hook, owned_nonce})
            # Pre-existing, static-marker, ws-quoting, and ambiguous non-USER_INPUT conversations MUST remain untouched!
            for keep in (pre_id, unrelated_new, unrelated_ws_quote, unrelated_sys_mention):
                self.assertTrue((bdir / keep).is_dir(), f"must preserve {keep}")
                self.assertTrue((cdir / f"{keep}.pb").is_file(), f"must preserve {keep}.pb")
            self.assertFalse((bdir / owned_hook).exists())
            self.assertFalse((bdir / owned_nonce).exists())

    def test_agy_settings_guard_type_sensitive_and_race_safe_r3_h1(self) -> None:
        """R3-H1: Changing JSON `1` -> `true` must NOT be overwritten by orig snapshot (`1 == True` trap!)."""
        with tempfile.TemporaryDirectory(prefix="cy-agy-set-") as td_s:
            td = Path(td_s)
            sp = td / "settings.json"
            ws = td / "probe-ws"
            ws.mkdir()
            orig = '{"flag": 1, "trustedWorkspaces": ["/real/proj"]}\n'
            sp.write_text(orig, encoding="utf-8")
            with C.AgySettingsGuard(ws, settings_path=sp, lock_path=td / ".lock") as g:
                d = json.loads(sp.read_text("utf-8"))
                d["flag"] = True  # Python `1 == True`, JSON int != bool!
                d["trustedWorkspaces"].append(str(ws.resolve()))
                sp.write_text(json.dumps(d, indent=2) + "\n", encoding="utf-8")
            self.assertTrue(g.verified_clean)
            self.assertEqual(g.restored_mode, "surgical_concurrent_preserved")
            after = json.loads(sp.read_text("utf-8"))
            self.assertIs(after["flag"], True)
            self.assertEqual(after["trustedWorkspaces"], ["/real/proj"])


class TestRedactionAndUdsBrokerAndEnv(unittest.TestCase):
    def test_redaction_catches_blind_spots_and_r2_m8(self) -> None:
        # Terminal home path without trailing slash
        self.assertTrue(C.scan_for_leaks("path is /Users/example"))
        self.assertEqual(C.redact("path is /Users/example"), "path is <home>")
        # JSON-escaped home path
        self.assertTrue(C.scan_for_leaks(r'{"p": "\/Users\/example\/proj"}'))
        self.assertNotIn("example", C.redact(r'{"p": "\/Users\/example\/proj"}'))
        # Mixed JSON Unicode character escapes (R2-M8)
        self.assertTrue(C.scan_for_leaks(r'{"p": "\u002fUsers/example/proj"}'))
        self.assertTrue(C.scan_for_leaks(r'{"p": "\u002f\u0055sers\u002fexample"}'))
        self.assertNotIn("example", C.redact(r'{"p": "\u002f\u0055sers\u002fexample"}'))
        # URL-encoded home path
        self.assertTrue(C.scan_for_leaks("file://%2FUsers%2Fexample%2Ffoo"))
        # Secret tokens including R2-M8 additions
        self.assertTrue(C.scan_for_leaks("token=sk-proj-abc12345678901234567890"))
        self.assertEqual(
            C.redact("token=sk-proj-abc12345678901234567890"),
            "token=<redacted:openai_or_anthropic_key>",
        )
        self.assertTrue(C.scan_for_leaks('{"OPENSCALE_API_KEY": "os_live_secret999999"}'))
        self.assertNotIn("os_live_secret999999", C.redact('{"OPENSCALE_API_KEY": "os_live_secret999999"}'))
        # R3-M6 additions: arbitrary quoted credential keys, short Basic auth, lowercase bearer/basic
        self.assertTrue(C.scan_for_leaks('{"ANTIGRAVITY_CSRF_TOKEN":"synthetic_secret_123"}'))
        self.assertNotIn("synthetic_secret_123", C.redact('{"ANTIGRAVITY_CSRF_TOKEN":"synthetic_secret_123"}'))
        self.assertTrue(C.scan_for_leaks('{"EXAMPLE_SECRET":"synthetic_secret_123"}'))
        self.assertNotIn("synthetic_secret_123", C.redact('{"EXAMPLE_SECRET":"synthetic_secret_123"}'))
        self.assertTrue(C.scan_for_leaks("Authorization: Basic dTpwYXNz"))
        self.assertNotIn("dTpwYXNz", C.redact("Authorization: Basic dTpwYXNz"))
        self.assertTrue(C.scan_for_leaks("authorization: bearer abcdef1234567890abcdef"))
        self.assertNotIn("abcdef1234567890abcdef", C.redact("authorization: bearer abcdef1234567890abcdef"))
        self.assertTrue(C.scan_for_leaks("token=github_pat_11ABCDEFGH01234567890123456789"))
        self.assertTrue(C.scan_for_leaks("Authorization: Bearer abcdef1234567890abcdef"))
        self.assertTrue(C.scan_for_leaks("Authorization: Basic dXNlcjpwYXNzd29yZDEyMw=="))
        self.assertEqual(C.scan_for_leaks("clean <home>/dev/callyard text Basic Auth 401"), [])

    def test_uds_sqlite_broker_restart_and_fail_closed_auth_r3_h3_h4(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cy-u-", dir="/tmp") as td:
            db = Path(td) / "broker.db"
            sock = Path(td) / "b.sock"
            b1 = C.RestartableUdsSQLiteBroker(sock, db)
            hook_tok = b1.hook_token
            hook_hdrs = {"X-Callyard-Hook-Token": hook_tok}
            b1.start()

            # R3-H3: With EMPTY registered_roots table, unregistered send & join MUST return 403!
            st_es, _ = C.uds_http_json(sock, "POST", "/cli-op", {"harness": "claude", "op": "send", "caller_id": "rogue", "msg_id": "m0", "body": "x"})
            self.assertEqual(st_es, 403)
            st_ej, _ = C.uds_http_json(sock, "POST", "/cli-op", {"harness": "claude", "op": "join", "caller_id": "rogue"})
            self.assertEqual(st_ej, 403)
            # R3-H3: Unauthenticated `/register-root` without hook token MUST return 403!
            st_unauth_reg, _ = C.uds_http_json(sock, "POST", "/register-root", {"harness": "claude", "root_id": "rogue"})
            self.assertEqual(st_unauth_reg, 403)

            # Authenticated hook registers root + upsert compaction state
            b1.store.upsert_session("s1", "pi", codeword="CW_123")
            b1.store.set_compaction_epoch("s1", 1)
            st_reg, _ = C.uds_http_json(sock, "POST", "/register-root", {"harness": "claude", "root_id": "root-sid-1"}, headers=hook_hdrs)
            self.assertEqual(st_reg, 200)
            closed = b1.stop()
            self.assertTrue(closed)

            # Brand-new UDS broker instance reading ONLY persisted SQLite DB (zero TCP ports!)
            b2 = C.RestartableUdsSQLiteBroker(sock, db, hook_token=hook_tok)
            b2.start()
            try:
                st, res = C.uds_http_json(sock, "GET", "/guidance-check?session_id=s1")
                self.assertEqual(st, 200)
                self.assertTrue(res["needs_guidance"])
                self.assertEqual(res["eff_epoch"], 1)
                self.assertEqual(res["codeword"], "CW_123")

                # Unauthenticated /guidance-ack rejected; authenticated succeeds
                st_bad_ack, _ = C.uds_http_json(sock, "POST", "/guidance-ack", {"session_id": "s1", "epoch": 1})
                self.assertEqual(st_bad_ack, 403)
                st, _ = C.uds_http_json(sock, "POST", "/guidance-ack", {"session_id": "s1", "epoch": 1}, headers=hook_hdrs)
                self.assertEqual(st, 200)
                st, res2 = C.uds_http_json(sock, "GET", "/guidance-check?session_id=s1")
                self.assertEqual(st, 200)
                self.assertFalse(res2["needs_guidance"])

                # R3-H3: Real Claude CLI payload shape (sharing root-sid-1 WITHOUT agent_id and WITHOUT hook call ticket!)
                # MUST be rejected with 403!
                st_no_tkt, body_no_tkt = C.uds_http_json(
                    sock,
                    "POST",
                    "/cli-op",
                    {"harness": "claude", "op": "send", "caller_id": "root-sid-1", "msg_id": "m_spoof", "body": "child spoof"},
                )
                self.assertEqual(st_no_tkt, 403)
                self.assertEqual(body_no_tkt["reason"], "broker_denied_missing_root_call_ticket")

                # Explicit agent_id ALSO rejected even if spoofed is_child=False
                st_c, body_c = C.uds_http_json(
                    sock,
                    "POST",
                    "/cli-op",
                    {"harness": "claude", "op": "join", "caller_id": "root-sid-1", "agent_id": "sub-agent-99", "is_child": False},
                )
                self.assertEqual(st_c, 403)
                self.assertEqual(body_c["error"], "subagent_forbidden")
                self.assertEqual(len(b2.store.list_messages("claude")), 0)

                # Legitimate root send: hook mints single-use call ticket -> CLI send succeeds ONCE, replay fails!
                st_tkt, _ = C.uds_http_json(
                    sock,
                    "POST",
                    "/authorize-call",
                    {"harness": "claude", "caller_id": "root-sid-1", "op": "send", "msg_id": "m1"},
                    headers=hook_hdrs,
                )
                self.assertEqual(st_tkt, 200)
                st_r, _ = C.uds_http_json(
                    sock,
                    "POST",
                    "/cli-op",
                    {"harness": "claude", "op": "send", "caller_id": "root-sid-1", "msg_id": "m1", "body": "hello"},
                )
                self.assertEqual(st_r, 200)
                # Replay of consumed single-use ticket fails closed!
                st_replay, _ = C.uds_http_json(
                    sock,
                    "POST",
                    "/cli-op",
                    {"harness": "claude", "op": "send", "caller_id": "root-sid-1", "msg_id": "m1", "body": "replay"},
                )
                self.assertEqual(st_replay, 403)
                self.assertEqual(len(b2.store.list_messages("claude")), 1)

                # R3-H4: Incoming correlation rejects forged look-alike headers & digest mismatches!
                env_body = "callyard from @peer #in_real type 1: real mail"
                b2.store.record_message(
                    msg_id="in_real", harness="claude", direction="inbound", kind="incoming",
                    sender="@peer", recipient="@root", body=env_body,
                )
                st_fake, _ = C.uds_http_json(
                    sock,
                    "POST",
                    "/incoming-correlated",
                    {"msg_id": "in_fake", "harness": "claude", "session_id": "root-sid-1", "hook_event": "UserPromptSubmit", "envelope_sha256": C.sha256_bytes(b"fake")},
                    headers=hook_hdrs,
                )
                self.assertEqual(st_fake, 403)
                st_bad_sha, _ = C.uds_http_json(
                    sock,
                    "POST",
                    "/incoming-correlated",
                    {"msg_id": "in_real", "harness": "claude", "session_id": "root-sid-1", "hook_event": "UserPromptSubmit", "envelope_sha256": C.sha256_bytes(b"wrong")},
                    headers=hook_hdrs,
                )
                self.assertEqual(st_bad_sha, 403)
                st_ok_in, _ = C.uds_http_json(
                    sock,
                    "POST",
                    "/incoming-correlated",
                    {"msg_id": "in_real", "harness": "claude", "session_id": "root-sid-1", "hook_event": "prompt.submit", "envelope_sha256": C.sha256_bytes(env_body.encode())},
                    headers=hook_hdrs,
                )
                self.assertEqual(st_ok_in, 200)
                self.assertEqual(len(b2.store.list_incoming_rejections("claude")), 2)
            finally:
                self.assertTrue(b2.stop())

    def test_resolve_pi_tools_dir_dynamic(self) -> None:
        info = C.resolve_pi_tools_dir()
        self.assertTrue(info["inventory_resolved"])
        self.assertIn("bash", info["builtin_tool_modules"])
        self.assertFalse(info["has_native_subagent_tool"])

    def test_make_disposable_env_strips_inherited_overrides(self) -> None:
        old = os.environ.get("OPENCODE_CONFIG")
        os.environ["OPENCODE_CONFIG"] = "/should/not/leak"
        try:
            with tempfile.TemporaryDirectory() as td:
                env = C.make_disposable_env("opencode", Path(td))
                self.assertNotIn("OPENCODE_CONFIG", env)
                self.assertNotIn("ANTHROPIC_API_KEY", env)
                self.assertTrue(env["OPENCODE_DB"].startswith(td))
        finally:
            if old is None:
                os.environ.pop("OPENCODE_CONFIG", None)
            else:
                os.environ["OPENCODE_CONFIG"] = old

    def test_opencode_compaction_completion_predicate_r2_h4(self) -> None:
        import importlib.util

        p01 = Path(__file__).resolve().parent / "01-subagents-hooks-guidance.py"
        spec = importlib.util.spec_from_file_location("m1b01_pred", p01)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        fn = mod.is_opencode_compaction_complete

        # Pending compaction + unrelated assistant message MUST be rejected
        pending = [
            {"id": "cmp_1", "type": "compaction", "status": "pending", "time": {"created": 100}},
            {"id": "msg_a", "type": "assistant", "text": "unrelated", "time": {"created": 105}},
        ]
        self.assertEqual(fn("cmp_1", pending, {"time": {"busy": 100, "idle": 90}}), (False, False, False))

        # Completed compaction WITHOUT summary or WITHOUT idle MUST be rejected
        no_sum = [
            {"id": "cmp_1", "type": "compaction", "status": "completed", "summary": "", "time": {"created": 100}},
            {"id": "idle_1", "type": "idle", "outcome": "succeeded", "time": {"created": 110}},
        ]
        self.assertEqual(fn("cmp_1", no_sum, {"time": {"busy": 100, "idle": 110}}), (False, False, False))

        no_idle = [
            {"id": "cmp_1", "type": "compaction", "status": "completed", "summary": "Summary text", "time": {"created": 100}},
        ]
        self.assertEqual(fn("cmp_1", no_idle, {"time": {"busy": 100, "idle": 90}}), (False, True, False))

        # R3-M4: Earlier idle + completed compaction BOTH lacking timestamps MUST be rejected!
        no_ts = [
            {"id": "idle_0", "type": "idle", "outcome": "succeeded"},
            {"id": "cmp_1", "type": "compaction", "status": "completed", "summary": "Summary text"},
        ]
        self.assertEqual(fn("cmp_1", no_ts, None), (False, True, False))

        # Completed compaction with non-empty summary AND subsequent succeeded idle MUST pass
        done = [
            {"id": "cmp_1", "type": "compaction", "status": "completed", "summary": "Summary text", "time": {"created": 100}},
            {"id": "idle_1", "type": "idle", "outcome": "succeeded", "time": {"created": 110}},
        ]
        self.assertEqual(fn("cmp_1", done, {"time": {"busy": 100, "idle": 110}}), (True, True, True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
