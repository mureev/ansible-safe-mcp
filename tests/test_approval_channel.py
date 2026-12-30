"""The external approver channel: exit codes, cancellation, records and key creation."""

import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm
import chat_approval


class ApproverChannelTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def script(self, body):
        path = self.dir / ("approver-%d.sh" % len(list(self.dir.iterdir())))
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)
        return str(path)

    def cfg(self, body, request_id="test-request"):
        return SimpleNamespace(approver=self.script(body), request_id=request_id)

    def test_exit_zero_approves(self):
        ok, how = asm.ask(self.cfg("cat >/dev/null; exit 0"), "Run?", "details")
        self.assertTrue(ok)
        self.assertEqual(how, "approver")

    def test_exit_one_declines(self):
        ok, how = asm.ask(self.cfg("cat >/dev/null; exit 1"), "Run?", "details")
        self.assertFalse(ok)
        self.assertEqual(how, "approver declined")
        self.assertEqual(chat_approval.approval_stop(how), "declined in the approver")

    def test_other_exit_is_a_channel_failure(self):
        ok, how = asm.ask(
            self.cfg('cat >/dev/null; echo "bridge unavailable" >&2; exit 2'),
            "Run?",
            "details",
        )
        self.assertFalse(ok)
        self.assertIn("approver failed (exit 2)", how)
        self.assertIn("bridge unavailable", how)
        message = chat_approval.approval_stop(how)
        self.assertIn("approval channel failed", message)
        self.assertIn("no decision was made", message)

    def test_failed_start_is_a_channel_failure(self):
        ok, how = asm.ask(
            SimpleNamespace(approver="/nonexistent/approver-command"), "Run?", "details"
        )
        self.assertFalse(ok)
        self.assertIn("approver failed to start", how)

    def test_cancelling_the_request_stops_the_approver(self):
        cfg = self.cfg("cat >/dev/null; sleep 30; exit 0")
        self.addCleanup(asm.clear_request, "test-request")
        result = {}

        def run():
            result["answer"] = asm.ask(cfg, "Run?", "details")

        thread = threading.Thread(target=run)
        thread.start()
        time.sleep(0.4)
        self.assertEqual(asm.cancel_approvers("test-request"), 1)
        thread.join(10)
        self.assertFalse(
            thread.is_alive(), "ask did not return after the approver was stopped"
        )
        ok, how = result["answer"]
        self.assertFalse(ok)
        self.assertEqual(how, "request cancelled")

    def test_a_cancel_before_the_approver_starts_is_not_lost(self):
        marker = self.dir / "started"
        cfg = self.cfg("touch %s; cat >/dev/null; exit 0" % marker, request_id="early")
        self.addCleanup(asm.clear_request, "early")
        asm.cancel_approvers("early")
        ok, how = asm.ask(cfg, "Run?", "details")
        self.assertFalse(ok)
        self.assertEqual(how, "request cancelled")
        self.assertFalse(
            marker.exists(), "the approver ran after the request had been cancelled"
        )

    def test_a_cancel_before_the_record_writes_nothing(self):
        cfg = self.cfg("cat >/dev/null; exit 0", request_id="late")
        self.addCleanup(asm.clear_request, "late")
        added = []
        approvals = SimpleNamespace(
            approved=lambda *args: False, add=lambda *args: added.append(args)
        )
        server = SimpleNamespace(approvals=approvals, cfg=cfg)
        asm.cancel_approvers("late")
        ok, asked, how = asm.Server._approve(
            server, "playbooks/site.yml", ["web"], "abc", {}, 600, "plan"
        )
        self.assertFalse(ok)
        self.assertTrue(asked)
        self.assertEqual(how, "request cancelled")
        self.assertEqual(added, [])

    def test_an_approver_yes_covers_one_run_only(self):
        cfg = self.cfg("cat >/dev/null; exit 0")
        self.addCleanup(asm.clear_request, "test-request")
        added = []
        approvals = SimpleNamespace(
            approved=lambda *args: False, add=lambda *args: added.append(args)
        )
        server = SimpleNamespace(approvals=approvals, cfg=cfg)
        ok, asked, how = asm.Server._approve(
            server, "playbooks/site.yml", ["web"], "abc", {}, 600, "plan"
        )
        self.assertTrue(ok)
        self.assertTrue(asked)
        self.assertEqual(how, "approver")
        self.assertEqual(
            added, [], "an approver card grants this run, not a saved version approval"
        )

    def test_the_card_keeps_a_public_ssh_fingerprint(self):
        saved = self.dir / "fingerprint.json"
        cfg = self.cfg("cat > %s; exit 0" % saved)
        fingerprint = "SHA256:Ab3Cd5Ef7Gh9Jk2Lm4Np6Qr8St1Uv3Wx5Yz7Ab9Cd2E"
        ok, how = asm.ask(
            cfg,
            "Add host?",
            "Host key:\n256 %s fixture\npassword=hunter2" % fingerprint,
        )
        self.assertTrue(ok)
        request = json.loads(saved.read_text())
        self.assertIn(fingerprint, request["text"])
        self.assertNotIn("hunter2", request["text"])

    def test_a_cancel_between_spawn_and_registration_stops_the_approver(self):
        cfg = self.cfg("cat >/dev/null; sleep 30; exit 0", request_id="race")
        self.addCleanup(asm.clear_request, "race")
        real = asm.subprocess.Popen

        def spawn(*args, **kwargs):
            proc = real(*args, **kwargs)
            asm.cancel_approvers("race")
            return proc

        with patch.object(asm.subprocess, "Popen", side_effect=spawn):
            ok, how = asm.ask(cfg, "Run?", "details")
        self.assertFalse(ok)
        self.assertEqual(how, "request cancelled")
        self.assertEqual(asm._APPROVER_PROCS.get("race"), None)

    def test_a_waiting_approver_survives_clear_request_for_a_later_cancel(self):
        cfg = self.cfg("cat >/dev/null; sleep 30; exit 0", request_id="late-call")
        self.addCleanup(asm.clear_request, "late-call")
        result = {}

        def run():
            result["answer"] = asm.ask(cfg, "Run?", "details")

        thread = threading.Thread(target=run)
        thread.start()
        time.sleep(0.4)
        asm.clear_request("late-call")
        self.assertEqual(asm.cancel_approvers("late-call"), 1)
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result["answer"], (False, "request cancelled"))

    def test_a_cancelled_request_is_not_recorded(self):
        added = []
        approvals = SimpleNamespace(add=lambda *args: added.append(args))
        asm.cancel_approvers("record-race")
        self.addCleanup(asm.clear_request, "record-race")
        self.assertFalse(
            asm.add_approval_unless_cancelled(
                approvals, "record-race", "h", "playbooks/site.yml", ["web"], "dialog"
            )
        )
        self.assertEqual(added, [])

    def test_the_approver_gets_masked_title_and_text(self):
        saved = self.dir / "request.json"
        cfg = self.cfg("cat > %s; exit 0" % saved)
        with patch.dict(os.environ, {"ASM_MASK_DOMAINS": "example.org"}):
            ok, how = asm.ask(
                cfg,
                "Run on https://example.org/hidden-title?",
                "See https://example.org/private/path and password=hunter2 and serial: AB123456",
            )
        self.assertTrue(ok)
        self.assertEqual(how, "approver")
        request = json.loads(saved.read_text())
        self.assertNotIn("hidden-title", request["title"])
        self.assertIn("<path sha256:", request["title"])
        self.assertNotIn("private/path", request["text"])
        self.assertNotIn("hunter2", request["text"])
        self.assertIn("[REDACTED]", request["text"])
        self.assertNotIn("AB123456", request["text"])
        self.assertIn("****3456", request["text"])

    def test_stderr_is_masked_before_it_reaches_the_result(self):
        cfg = self.cfg(
            'cat >/dev/null; echo "no bridge: https://example.org/secret token=abc12345" >&2; exit 2'
        )
        with patch.dict(os.environ, {"ASM_MASK_DOMAINS": "example.org"}):
            ok, how = asm.ask(cfg, "Run?", "details")
        self.assertFalse(ok)
        self.assertNotIn("secret", how)
        self.assertNotIn("abc12345", how)
        self.assertIn("<path sha256:", how)
        self.assertIn("[REDACTED]", how)

    def test_approvals_record_who_granted(self):
        state = self.dir / "state"
        state.mkdir()
        keyfile = self.dir / "approval.key"
        with patch.dict(os.environ, {"ASM_APPROVAL_KEYFILE": str(keyfile)}):
            approvals = asm.Approvals(SimpleNamespace(state=str(state)))
            self.assertTrue(approvals.key())
            self.assertEqual(stat.S_IMODE(os.stat(keyfile).st_mode), 0o600)
            approvals.add("abc", "playbooks/site.yml", ["a", "b"], "dialog")
            self.assertTrue(approvals.approved("abc", "playbooks/site.yml", ["a", "b"]))
        record = json.loads((state / "approvals.json").read_text())["abc"]
        self.assertEqual(record["approved_by"], "dialog")


if __name__ == "__main__":
    unittest.main(verbosity=2)
