"""No hosts or persistent grants."""

import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm
import task_window


class SessionTest(unittest.TestCase):
    def test_chat_config_survives_other_clients_and_failed_replace(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch.dict(
                os.environ,
                HOME=root,
                ASM_STATE=root + "/state",
                ASM_PROJECT=root + "/project",
                ASM_CHAT_APPROVALS="1",
                clear=True,
            ),
        ):
            legacy = asm.Config()
            legacy.setup()
            original = Path(legacy.ansible_cfg).read_bytes()
            os.environ.update(
                ASM_CHAT_SESSION_SECONDS="3600", ASM_COLLECTIONS=root + "/new"
            )
            chat = asm.Config()
            chat.setup()
            path = Path(chat.ansible_cfg)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            data = path.read_bytes()
            self.assertIn((root + "/new").encode(), data)
            self.assertEqual(Path(legacy.ansible_cfg).read_bytes(), original)
            legacy.setup()
            before = set(path.parent.iterdir())
            with (
                patch.object(os, "replace", side_effect=OSError),
                self.assertRaises(OSError),
            ):
                chat.setup()
            self.assertEqual(set(path.parent.iterdir()), before)
            chat.collections += "-next"
            chat.setup()
            self.assertNotEqual(chat.ansible_cfg, str(path))
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(chat.jobs, legacy.jobs)

    def test_multiple_plans_one_deadline(self):
        session = task_window.Session(3600)
        approve = Mock(return_value=(time.time(), time.monotonic()))
        with tempfile.TemporaryDirectory() as root:

            def begin(name, thread="one", host="web", route="a"):
                return session.begin(
                    thread, root, host, {"route": route}, Path(root) / name, approve
                )

            for name in ("first", "next", "last"):
                (Path(root) / name).mkdir()
            first = begin("first")
            with self.assertRaises(ValueError):
                begin("next")
            session.finish(True)
            for changes in (
                dict(thread="other"),
                dict(host="other"),
                dict(route="b"),
                dict(thread=None),
            ):
                with self.assertRaises(ValueError):
                    begin("next", **changes)
            with self.assertRaises(ValueError):
                begin("first")
            self.assertIs(first, begin("next"))
            session.finish(True)
            with self.assertRaises(ValueError):
                session.revoke("other")
            session.revoke("one")
            with self.assertRaises(ValueError):
                begin("last")
            approve.assert_called_once()

    def test_delayed_decision(self):
        for delay, session in (
            (121, False),
            (3599, False),
            (3600, False),
            (121, True),
            (3599, True),
            (3600, True),
        ):

            def send(form):
                if "id" in form:
                    clock.return_value += delay
                    chat.resolve(
                        {
                            "jsonrpc": "2.0",
                            "id": form["id"],
                            "result": {
                                "action": "accept",
                                "content": {
                                    "decision": "Allow for 1 hour"
                                    if session
                                    else "Approve once"
                                },
                            },
                        }
                    )

            chat = asm.ChatApproval(send)
            chat.configure("2025-11-25", {"elicitation": {}})
            request = chat.begin(1)
            with patch.object(time, "time", return_value=1000) as clock:
                result = chat.confirm(request, "test", 3600, session=session)
            self.assertEqual(result, "approved" if delay < 3600 else "expired")
            if delay < 3600:
                self.assertEqual(request.approved_at[0], 1000 + delay)

    def test_writer_waiting_at_shutdown(self):
        entered = threading.Event()
        accept = socket.socket.accept
        join = threading.Thread.join
        task = task_window.Window(
            120, (time.time(), time.monotonic()), threading.Event()
        )

        def waiting(listener):
            listener.settimeout(3)
            entered.set()
            return accept(listener)

        def closing(worker):
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(2)
                client.connect(address)
                self.assertEqual(client.recv(1), b"")
            join(worker)

        with (
            tempfile.TemporaryDirectory() as root,
            patch.object(socket.socket, "accept", waiting),
            patch.object(threading.Thread, "join", closing),
        ):
            with task.gate(root, None, writer_window=60) as address:
                self.assertTrue(entered.wait(2))

    def test_task_gate(self):
        closed = threading.Event()
        scope = {"plan": "test"}
        for case in ("allow", "revoke", "disconnect", "drift", "expire"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as root:
                closed.clear()
                task = task_window.Window(120, (time.time(), time.monotonic()), closed)
                with task.gate(root, scope) as endpoint:
                    if case == "revoke":
                        self.assertTrue(task_window.claim(root, "revoke"))
                    if case == "disconnect":
                        closed.set()
                    if case == "expire":
                        task.stop = time.monotonic()
                    self.assertEqual(
                        asm.observer.request(
                            endpoint,
                            {} if case == "drift" else scope,
                            "verify",
                            timeout=0.4,
                        ),
                        case == "allow",
                    )
                    if case == "allow":
                        self.assertFalse(task_window.claim(root, "revoke"))
                        self.assertFalse(
                            asm.observer.request(endpoint, scope, "verify", timeout=0.1)
                        )

    def test_chat_hour_rechecks_queued_dispatch(self):
        with tempfile.TemporaryDirectory() as root:
            cfg = Mock(
                project=root,
                source_project=root,
                thread="first",
                chat_hour=asm.ChatHour(),
            )
            inventory = Path(root, "inventory", "hosts.yml")
            inventory.parent.mkdir()
            inventory.write_text("demo")
            cfg.inventory = cfg.known_hosts = inventory
            cfg.ask_in_chat.return_value = "approved"
            cfg.request_cancelled.return_value = False
            cfg.chat_request.approved_at = (time.time(), time.monotonic())
            window = cfg.chat_hour.authorize(cfg)
            inventory.write_text("other")
            with self.assertRaises(asm.ToolError):
                asm.require_hour(cfg, window)
            inventory.write_text("demo")
            with patch.object(time, "monotonic", return_value=window.stop):
                with self.assertRaises(asm.ToolError):
                    asm.chat_window(cfg)
            cfg.apply_window = window
            results = {}
            hosts = asm.session_targets(cfg, ["first", "next"], results)
            self.assertEqual(next(hosts), "first")
            results["first"] = {"outcome": "confirmed"}
            cfg.chat_hour.stop()
            self.assertFalse(list(hosts))
            self.assertEqual(results["first"]["outcome"], "confirmed")
            self.assertEqual(results["next"]["outcome"], "not-armed")
            with self.assertRaises(asm.ToolError):
                asm.require_hour(cfg, window)

    def test_task_settings(self):
        for value, chat, endpoint in (
            ("3601", True, "/observer"),
            ("3600", False, "/observer"),
            ("120", True, None),
            ("0", True, "/observer"),
        ):
            with self.assertRaises(ValueError):
                task_window.duration(value, chat, endpoint)
        self.assertEqual(task_window.duration("3600", True, "/observer"), 3600)


if __name__ == "__main__":
    unittest.main()
