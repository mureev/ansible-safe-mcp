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
        ok, how = asm.ask(self.cfg('cat >/dev/null; echo "bridge unavailable" >&2; exit 2'), "Run?", "details")
        self.assertFalse(ok)
        self.assertIn("approver failed (exit 2)", how)
        self.assertIn("bridge unavailable", how)
        message = chat_approval.approval_stop(how)
        self.assertIn("approval channel failed", message)
        self.assertIn("no decision was made", message)

    def test_failed_start_is_a_channel_failure(self):
        ok, how = asm.ask(SimpleNamespace(approver="/nonexistent/approver-command"), "Run?", "details")
        self.assertFalse(ok)
        self.assertIn("approver failed to start", how)

    def test_cancelling_the_request_stops_the_approver(self):
        cfg = self.cfg("cat >/dev/null; sleep 30; exit 0")
        result = {}

        def run():
            result["answer"] = asm.ask(cfg, "Run?", "details")

        thread = threading.Thread(target=run)
        thread.start()
        time.sleep(0.4)
        self.assertEqual(asm.cancel_approvers("test-request"), 1)
        thread.join(10)
        self.assertFalse(thread.is_alive(), "ask did not return after the approver was stopped")
        ok, how = result["answer"]
        self.assertFalse(ok)
        self.assertTrue(how.startswith("approver failed"), how)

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
