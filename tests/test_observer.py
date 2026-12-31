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
from unittest.mock import call, patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collections"))
from ansible_collections.rollbacktimer.guard.plugins.action.confirm import (
    ActionModule,
    ActionBase,
)
from ansible_collections.rollbacktimer.guard.plugins.module_utils import guard, observer
from ansible_collections.rollbacktimer.guard.plugins.modules import confirm, revert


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

    def observed_change(self, decision, receipt):
        action = ActionModule.__new__(ActionModule)
        action._task = SimpleNamespace(
            args=dict(id="job", require_observer=True, state_dir="/fixture"),
            check_mode=False,
        )
        action._connection = Mock()
        action._module = Mock(
            side_effect=[dict(state="armed", id="job"), dict(ping="pong"), receipt]
        )
        variables = dict(inventory_hostname="web")
        with (
            patch.object(ActionBase, "run", return_value={}),
            patch.dict(
                os.environ, ASM_OBSERVATION=json.dumps([self.endpoint, self.scope])
            ),
            patch.object(observer, "request", return_value=decision) as request,
        ):
            result = action.run(task_vars=variables)
        request.assert_called_once_with(self.endpoint, self.scope, "verify")
        args = dict(id="job", state_dir="/fixture")
        if not decision:
            args["why"] = "check failed: independent observer"
        operation = "confirm" if decision else "revert"
        self.assertEqual(
            action._module.call_args_list,
            [
                call(
                    "rollbacktimer.guard.status",
                    dict(state_dir="/fixture"),
                    variables,
                ),
                call("ansible.builtin.ping", {}, variables),
                call("rollbacktimer.guard." + operation, args, variables),
            ],
        )
        return result

    def test_wrong_device_receipt_cannot_inherit_requested_id(self):
        self.check_receipts(
            True, confirm, "confirmed", "reverted", "accepted wrong receipt"
        )

    def test_denial_needs_an_exact_revert_receipt(self):
        self.check_receipts(
            False, revert, "reverted", "confirmed", "accepted wrong revert"
        )

    def check_receipts(self, decision, plugin, state, opposite, message):
        reason = "check failed: independent observer"
        last = f"{state} 2030-01-01T00:00:00Z job"
        if not decision:
            last += f" ({reason})"
        data = dict(id="job", state=state, last=last)
        module = Mock(
            check_mode=False,
            params=dict(id="job", state_dir="/fixture", why=reason),
        )
        with (
            patch.object(plugin, "AnsibleModule", return_value=module),
            patch.object(guard, "run", return_value=(0, data, "", "")),
        ):
            plugin.main()
        module.exit_json.assert_called_once_with(changed=True, **data)
        receipt = module.exit_json.call_args.kwargs
        for valid in (receipt, dict(state=state, changed=True, id="job")):
            with self.subTest(valid=valid):
                result = self.observed_change(decision, valid)
                self.assertEqual(result["state"], state)
                self.assertIs(result[state], True)
                self.assertEqual(result["id"], "job")
        for bad in (
            {k: v for k, v in receipt.items() if k != "changed"},
            {k: v for k, v in receipt.items() if k != "id"},
            receipt | {"id": "other"},
            receipt | {"changed": 1},
            receipt | {"failed": True},
            receipt | {"unreachable": True},
            receipt | {"skipped": True},
            receipt | {state: False},
            receipt | {opposite: True},
            receipt | {"last": last + " extra"},
            receipt
            | {
                "last": last.replace(reason, "other")
                if not decision
                else last.replace("job", "other")
            },
        ):
            result = self.observed_change(decision, bad)
            self.assertEqual(result["state"], "unknown", message)
            self.assertTrue(result["failed"])
            self.assertFalse(result["confirmed"])
            if not decision:
                self.assertFalse(result["reverted"])
                self.assertIn("could not be verified", result["msg"])

    def test_restore_failure_reports_snapshot_retained(self):
        result = self.observed_change(
            False, dict(state="revert-failed", id="job", failed=True)
        )
        self.assertEqual(result["state"], "revert-failed")
        self.assertFalse(result["reverted"])
        self.assertIn("snapshot retained", result["msg"])

    def test_device_confirmation_boundary(self):
        for decision, change, outcome in (
            (True, {}, "confirm"),
            ([False], {}, "revert"),
            ([True], {}, "revert"),
            ([True, False], {}, "revert"),
            ([True, True], {}, "confirm"),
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
            gated = isinstance(decision, list)
            config = [self.endpoint, self.scope | change]
            if gated:
                config.append("/decision")
                if decision == [True]:
                    config.append("/extra")
            env = {} if decision is None else {"ASM_OBSERVATION": json.dumps(config)}
            with (
                patch.object(ActionBase, "run", return_value={}),
                patch.dict(os.environ, env, clear=True),
                patch.object(
                    observer,
                    "request",
                    return_value=decision,
                    side_effect=decision if gated else None,
                ) as request,
            ):
                result = action.run(task_vars=dict(inventory_hostname="web"))
            self.assertEqual(
                action._module.call_args.args[0],
                "rollbacktimer.guard." + outcome,
                f"invalid scope {change}",
            )
            self.assertEqual(result["confirmed"], outcome == "confirm")
            if gated:
                self.assertEqual(
                    request.call_args_list,
                    [
                        call(self.endpoint, self.scope, "verify"),
                        call("/decision", self.scope, "verify"),
                    ][: len(decision)],
                )
            elif decision is not None and not change:
                request.assert_called_once_with(self.endpoint, self.scope, "verify")
            else:
                request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
