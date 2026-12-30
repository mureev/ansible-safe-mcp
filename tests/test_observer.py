"""Offline confirmation tests with a temporary local observer and fake device modules."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collections"))
from ansible_collections.rollbacktimer.guard.plugins.action.confirm import (
    ActionModule,
    ActionBase,
)
from ansible_collections.rollbacktimer.guard.plugins.module_utils import observer


class Observation(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.endpoint = os.path.join(directory.name, "o")
        self.scope = dict(
            job="job",
            host="web",
            version="v",
            kind="linux",
            plan="r",
            planJobId="attempt",
            run="run",
        )

    def test_round_trip(self):
        invalid = ("replay", "extra", "deny", "other-plan", "other-attempt")
        replies = []
        requests = []
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(self.endpoint)
            listener.listen()
            listener.settimeout(2)

            def serve():
                for variant in (
                    "pass",
                    *invalid,
                    "pass",
                    "replay",
                    "pass",
                    "timeout",
                ):
                    with listener.accept()[0] as peer:
                        peer.settimeout(2)
                        # Wait for the client's write shutdown before replying and closing.
                        with peer.makefile("rb") as stream:
                            body = stream.read(4097)
                        if (
                            len(body) > 4096
                            or body.count(b"\n") != 1
                            or not body.endswith(b"\n")
                        ):
                            return
                        requests.append(json.loads(body))
                        replies.append(
                            b"PASS " + hashlib.sha256(body).hexdigest().encode() + b"\n"
                        )
                        if variant in ("other-plan", "other-attempt"):
                            if variant == "other-plan":
                                wrong = body.replace(b'"plan":"r"', b'"plan":"s"')
                            else:
                                wrong = body.replace(
                                    b'"planJobId":"attempt"', b'"planJobId":"earlier"'
                                )
                            peer.sendall(
                                b"PASS "
                                + hashlib.sha256(wrong).hexdigest().encode()
                                + b"\n"
                            )
                        elif variant == "timeout":
                            time.sleep(0.15)
                        else:
                            peer.sendall(
                                {
                                    "replay": replies[0],
                                    "extra": replies[-1] + b"x",
                                    "deny": b"DENY\n",
                                }.get(variant, replies[-1])
                            )

            worker = threading.Thread(target=serve)
            worker.start()
            self.assertTrue(observer.request(self.endpoint, self.scope, "prepare"))
            refused = [
                observer.request(self.endpoint, self.scope, "verify") for _ in invalid
            ]
            self.assertTrue(observer.request(self.endpoint, self.scope, "verify"))
            self.assertFalse(observer.request(self.endpoint, self.scope, "settle"))
            self.assertTrue(observer.request(self.endpoint, self.scope, "settle"))
            self.assertFalse(
                observer.request(self.endpoint, self.scope, "verify", timeout=0.05)
            )
            worker.join(3)
            self.assertFalse(worker.is_alive())
            for variant, accepted in zip(invalid, refused, strict=True):
                self.assertFalse(accepted, f"accepted {variant}")
            self.assertEqual(len({r["nonce"] for r in requests}), 10)
            self.assertEqual(requests[8]["phase"], "settle")
            for request in requests:
                self.assertEqual(
                    set(request["scope"]),
                    {"job", "version", "host", "kind", "plan", "planJobId", "run"},
                )
                self.assertEqual(request["scope"], self.scope)
        self.assertFalse(observer.request(self.endpoint, self.scope, "verify"))

    def test_consumer_response_controls_confirmation(self):
        """Real loopback HTTP and Unix observer. Management and device restore are simulated."""

        class Service(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        def consume():
            client = HTTPConnection(*server.server_address, timeout=2)
            try:
                client.request("GET", "/document")
                response = client.getresponse()
                return response.status, response.read()
            finally:
                client.close()

        def verify():
            with listener.accept()[0] as peer:
                peer.settimeout(2)
                with peer.makefile("rb") as stream:
                    body = stream.read(4097)
                request = json.loads(body)
                self.assertEqual(request["phase"], "verify")
                self.assertEqual(request["scope"], self.scope)
                observed = consume()
                reply = b"DENY\n"
                if observed == (200, b"new document"):
                    reply = b"PASS " + hashlib.sha256(body).hexdigest().encode() + b"\n"
                peer.sendall(reply)
                return observed

        def device(name, args, task_vars):
            nonlocal payload
            if name == "rollbacktimer.guard.status":
                return dict(id="job", state="armed")
            if name == "ansible.builtin.ping":
                return dict(ping="pong")
            self.assertEqual(args["id"], "job")
            if name == "rollbacktimer.guard.revert":
                payload = snapshot
                return dict(
                    id="job",
                    state="reverted",
                    changed=True,
                    last="reverted 2030-01-01T00:00:00Z job (check failed: independent observer) ",
                )
            self.assertEqual(name, "rollbacktimer.guard.confirm")
            return dict(
                id="job",
                state="confirmed",
                changed=True,
                last="confirmed 2030-01-01T00:00:00Z job ",
            )

        payload = b"old document"
        with (
            HTTPServer(("127.0.0.1", 0), Service) as server,
            socket.socket(socket.AF_UNIX) as listener,
            ThreadPoolExecutor(max_workers=2) as workers,
        ):
            listener.bind(self.endpoint)
            listener.listen()
            listener.settimeout(3)
            serving = workers.submit(server.serve_forever, 0.05)
            try:
                snapshot = payload
                self.assertEqual(consume(), (200, snapshot))
                for candidate, keep in (
                    (b"wrong document", False),
                    (b"new document", True),
                ):
                    payload = candidate
                    reading = workers.submit(verify)
                    action = ActionModule.__new__(ActionModule)
                    action._task = SimpleNamespace(
                        args=dict(id="job", require_observer=True), check_mode=False
                    )
                    action._connection = Mock()
                    action._module = Mock(side_effect=device)
                    with (
                        patch.object(ActionBase, "run", return_value={}),
                        patch.dict(
                            os.environ,
                            ASM_OBSERVATION=json.dumps([self.endpoint, self.scope]),
                        ),
                    ):
                        result = action.run(task_vars=dict(inventory_hostname="web"))
                    self.assertEqual(reading.result(timeout=3), (200, candidate))
                    action._connection.reset.assert_called_once_with()
                    self.assertEqual(
                        [c.args[0] for c in action._module.call_args_list],
                        [
                            "rollbacktimer.guard.status",
                            "ansible.builtin.ping",
                            "rollbacktimer.guard.confirm"
                            if keep
                            else "rollbacktimer.guard.revert",
                        ],
                        "observer decision ignored",
                    )
                    self.assertEqual(result["confirmed"], keep)
                    if not keep:
                        self.assertTrue(result.get("failed"))
                        self.assertTrue(result["reverted"])
                    self.assertEqual(consume(), (200, candidate if keep else snapshot))
            finally:
                server.shutdown()
                serving.result(timeout=3)

    def test_prior_confirmation_is_not_fresh_evidence(self):
        action = ActionModule.__new__(ActionModule)
        action._task = SimpleNamespace(
            args=dict(id="job", require_observer=True), check_mode=False
        )
        action._module = Mock(
            return_value=dict(state="idle", last="confirmed 2030-01-01T00:00:00Z job")
        )
        with patch.object(ActionBase, "run", return_value={}):
            result = action.run(task_vars=dict(inventory_hostname="web"))
        self.assertTrue(result.get("failed"), "accepted prior confirmation")
        self.assertFalse(result["confirmed"])

        action._task.args["require_observer"] = False
        with patch.object(ActionBase, "run", return_value={}):
            result = action.run(task_vars=dict(inventory_hostname="web"))
        self.assertIs(result["confirmed"], True)
        self.assertEqual(result["id"], "job")
        self.assertFalse(result["changed"])

    def test_wrong_device_receipt_cannot_inherit_requested_id(self):
        for receipt in (
            {},
            dict(id="other"),
            dict(id="job", reverted=True),
            dict(id="job", confirmed=False),
            dict(id="job", unreachable=True),
            dict(id="job", skipped=True),
        ):
            action = ActionModule.__new__(ActionModule)
            action._task = SimpleNamespace(
                args=dict(id="job", require_observer=True), check_mode=False
            )
            action._connection = Mock()
            action._module = Mock(
                side_effect=[
                    dict(state="armed", id="job"),
                    dict(ping="pong"),
                    dict(state="confirmed", changed=True, **receipt),
                ]
            )
            with (
                patch.object(ActionBase, "run", return_value={}),
                patch.dict(
                    os.environ, ASM_OBSERVATION=json.dumps([self.endpoint, self.scope])
                ),
                patch.object(observer, "request", return_value=True),
            ):
                result = action.run(task_vars=dict(inventory_hostname="web"))
            self.assertTrue(result.get("failed"), "accepted wrong receipt")
            self.assertFalse(result["confirmed"])

    def test_denial_needs_an_exact_revert_receipt(self):
        for receipt in (
            {},
            dict(id="other"),
            dict(id="job", failed=True),
            dict(id="job", unreachable=True),
            dict(id="job", confirmed=True),
            dict(id="job", reverted=False),
        ):
            action = ActionModule.__new__(ActionModule)
            action._task = SimpleNamespace(
                args=dict(id="job", require_observer=True), check_mode=False
            )
            action._connection = Mock()
            action._module = Mock(
                side_effect=[
                    dict(state="armed", id="job"),
                    dict(ping="pong"),
                    dict(state="reverted", changed=True, **receipt),
                ]
            )
            with (
                patch.object(ActionBase, "run", return_value={}),
                patch.dict(os.environ, {}, clear=True),
            ):
                result = action.run(task_vars=dict(inventory_hostname="web"))
            self.assertFalse(result["reverted"], "accepted wrong revert")
            self.assertEqual(result["state"], "unknown")
            self.assertIn("could not be verified", result["msg"])

    def test_device_confirmation_boundary(self):
        for decision, change, outcome in (
            (True, {}, "confirm"),
            (False, {}, "revert"),
            (True, {"host": "other"}, "revert"),
            (True, {"host": ""}, "revert"),
            (True, {"job": "other"}, "revert"),
            (True, {"job": ""}, "revert"),
            (True, {"plan": ""}, "revert"),
            (None, {}, "revert"),
        ):
            action = ActionModule.__new__(ActionModule)
            action._task = SimpleNamespace(
                args=dict(id="job", require_observer=True), check_mode=False
            )
            action._connection = Mock()
            action._module = Mock(
                side_effect=[
                    dict(state="armed", id="job"),
                    dict(ping="pong"),
                    dict(
                        id="job",
                        changed=True,
                        state="confirmed" if outcome == "confirm" else "reverted",
                    ),
                ]
            )
            env = (
                {}
                if decision is None
                else {
                    "ASM_OBSERVATION": json.dumps([self.endpoint, self.scope | change])
                }
            )
            with (
                patch.object(ActionBase, "run", return_value={}),
                patch.dict(os.environ, env, clear=True),
                patch.object(observer, "request", return_value=decision) as request,
            ):
                result = action.run(task_vars=dict(inventory_hostname="web"))
            self.assertEqual(
                action._module.call_args.args[0],
                "rollbacktimer.guard." + outcome,
                f"invalid scope {change}",
            )
            self.assertEqual(result["confirmed"], outcome == "confirm")
            if decision is not None and not change:
                request.assert_called_once_with(self.endpoint, self.scope, "verify")
            else:
                request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
