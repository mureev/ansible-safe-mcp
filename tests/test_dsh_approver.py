#!/usr/bin/env python3
"""Tests for the DeepSeek Harness bridge command (clients/dsh/dsh_approver.py).

They run it against a stand-in socket, so no hosts, no Ansible and no DeepSeek Harness are needed.
"""
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(HERE, "clients", "dsh", "dsh_approver.py")


class Bridge:
    """A one-shot Unix socket that answers one request."""

    def __init__(self, path, reply):
        self.path = path
        self.reply = reply
        self.request = None
        self.error = None
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(path)
        self.server.listen(1)
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.server.close()
        self.thread.join(timeout=5)

    def _serve(self):
        try:
            conn, _ = self.server.accept()
            conn.settimeout(5)
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            self.request = json.loads(buf.decode("utf-8"))
            if self.reply is not None:
                conn.sendall((json.dumps(self.reply) + "\n").encode("utf-8"))
            conn.close()
        except Exception as exc:  # noqa: BLE001 - the test reports it
            self.error = exc


class ApproverTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.sock = os.path.join(self.home, "approval.sock")

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, payload, sock=None):
        env = dict(os.environ)
        env.update({
            "DSH_HOME": self.home,
            "ASM_DSH_APPROVAL_SOCK": sock or self.sock,
            "ASM_DSH_APPROVAL_WAIT": "5",
        })
        return subprocess.run(
            [sys.executable, "-I", "-B", SCRIPT],
            input=payload, text=True, capture_output=True, env=env, timeout=30,
        )

    def test_approve(self):
        with Bridge(self.sock, {"decision": "approve", "outcome": "allowed-once"}) as bridge:
            result = self.run_script(json.dumps({"title": "Run it?", "text": "details"}))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(bridge.request, {"title": "Run it?", "text": "details"})

    def test_decline(self):
        with Bridge(self.sock, {"decision": "deny", "outcome": "rejected"}):
            result = self.run_script(json.dumps({"title": "Run it?", "text": "details"}))
        self.assertEqual(result.returncode, 1)
        self.assertIn("declined", result.stderr)

    def test_a_withdrawn_question_is_a_channel_failure(self):
        for index, outcome in enumerate(("cancelled", "unavailable")):
            sock = os.path.join(self.home, "approval-%d.sock" % index)
            with Bridge(sock, {"decision": "deny", "outcome": outcome}):
                result = self.run_script(json.dumps({"title": "Run it?", "text": "details"}), sock=sock)
            self.assertEqual(result.returncode, 2, outcome)
            self.assertIn("no decision", result.stderr)

    def test_missing_bridge_is_a_channel_failure(self):
        result = self.run_script(json.dumps({"title": "Run it?", "text": "details"}))
        self.assertEqual(result.returncode, 2)
        self.assertIn("bridge unavailable", result.stderr)

    def test_malformed_payload_denies_without_connecting(self):
        with Bridge(self.sock, {"decision": "approve", "outcome": "allowed-once"}) as bridge:
            result = self.run_script("not json")
        self.assertEqual(result.returncode, 2)
        self.assertIn("unreadable request", result.stderr)
        self.assertIsNone(bridge.request, "a malformed request must not reach the bridge")

    def test_non_object_payload_denies(self):
        result = self.run_script("[]")
        self.assertEqual(result.returncode, 2)
        self.assertIn("not an object", result.stderr)

    def test_empty_title_denies(self):
        result = self.run_script(json.dumps({"title": "  ", "text": "details"}))
        self.assertEqual(result.returncode, 2)
        self.assertIn("no title or text", result.stderr)

    def test_answer_socket_without_reply_denies(self):
        with Bridge(self.sock, None):
            result = self.run_script(json.dumps({"title": "Run it?", "text": "details"}))
        self.assertEqual(result.returncode, 2)

    def test_log_is_private_and_records_the_outcome(self):
        with Bridge(self.sock, {"decision": "approve", "outcome": "allowed-once"}):
            self.run_script(json.dumps({"title": "Run it?", "text": "details"}))
        log = os.path.join(self.home, "ansible-safe-approver.log")
        self.assertEqual(stat.S_IMODE(os.stat(log).st_mode), 0o600)
        with open(log) as handle:
            self.assertIn("approve 'Run it?'", handle.read())


if __name__ == "__main__":
    unittest.main(verbosity=2)
