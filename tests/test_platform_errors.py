"""Offline checks for diagnostic channels and fallback outcomes."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
with (
    patch.object(
        sys, "path", [str(ROOT / "server"), str(ROOT / "collections"), *sys.path]
    ),
    patch.dict(os.environ, ANSIBLE_LOCAL_TEMP=tempfile.gettempdir()),
):
    import approval_scope
    import lint
    import routeros
    import windows
    from ansible_collections.rollbacktimer.guard.plugins.module_utils import (
        guard,
        observer,
    )
    from ansible_collections.rollbacktimer.guard.plugins.modules import arm


MARK = "PRIVATE_FIXTURE"


class PlatformErrors(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_bad_policy_is_refused_without_echo(self):
        policy = self.root / MARK
        policy.write_text("{" + MARK)
        policy.chmod(0o600)
        with (
            self.assertLogs("approval_scope") as log,
            self.assertRaises(ValueError) as error,
        ):
            approval_scope.chat_digests(policy)
        self.assertIn("JSONDecodeError", log.output[0])
        self.assertNotIn(MARK, str(log.output) + str(error.exception))

    def test_invalid_yaml_and_unreadable_template_block_lint(self):
        templates = self.root / "roles" / "web" / "templates"
        templates.mkdir(parents=True)
        (templates / "index.j2").write_text(MARK)
        self.assertEqual(lint.lint_tree(self.root), [])
        with self.assertLogs("lint") as log:
            with patch("builtins.open", side_effect=PermissionError(MARK)):
                findings = lint.lint_tree(self.root)
                findings.extend(lint.lint_yaml_file("x", "task.yml"))
            for text in ("value: ] " + MARK, "value: !!int " + MARK):
                findings.extend(lint.lint_yaml_text(text, "task.yml"))
        self.assertEqual(len(findings), 4)
        self.assertIn("PermissionError", log.output[0])
        self.assertNotIn(MARK, str(log.output) + lint.format_findings(findings))

    def test_transport_timeout_preserves_return_shape(self):
        for run, expected in (
            (routeros.run_command, (False,)),
            (routeros.ssh_exec, (124,)),
            (routeros.ssh_exec_bytes, (124, b"")),
            (windows.win_exec, (124,)),
        ):
            with (
                self.subTest(run=run),
                patch.object(
                    subprocess, "run", side_effect=subprocess.TimeoutExpired([MARK], 1)
                ) as call,
                self.assertLogs(run.__module__) as log,
            ):
                result = run(
                    {"ansible_host": "test.invalid"},
                    "test",
                    "known_hosts",
                    MARK,
                    timeout=1,
                )
                call.assert_called_once()
                self.assertEqual(result, (*expected, "timed out after 1s"))
                self.assertIn("TimeoutExpired", log.output[0])
                self.assertNotIn(MARK, str(log.output))

    def test_observer_failure_refuses_without_endpoint(self):
        with (
            patch.object(observer.socket, "socket", side_effect=OSError(MARK)),
            self.assertLogs(observer.__name__) as log,
        ):
            self.assertFalse(observer.request("/" + MARK, {}, "verify"))
        self.assertIn("OSError", log.output[0])
        self.assertNotIn(MARK, str(log.output))

    def test_optional_state_absence_is_idle_read_failure_is_not(self):
        self.assertEqual(guard.read_state(self.root / "absent"), {"state": "idle"})
        self.assertEqual(guard.read_state(self.root), {"state": "idle"})
        with patch("builtins.open", side_effect=PermissionError(MARK)):
            with self.assertRaisesRegex(
                RuntimeError, r"^Read guard state failed \(PermissionError\)$"
            ):
                guard.read_state(self.root)
            with self.assertRaisesRegex(
                RuntimeError, r"^Read installed guard failed \(PermissionError\)$"
            ):
                guard.install(None, self.root / "guard")
        with patch.object(os, "listdir", side_effect=PermissionError(MARK)):
            with self.assertRaisesRegex(
                RuntimeError, r"^List guard state failed \(PermissionError\)$"
            ):
                guard.read_state(self.root)

    def test_cleanup_warning_preserves_arm_result(self):
        module = Mock(
            check_mode=False,
            params=dict(
                id="demo",
                window="3m",
                state_dir=str(self.root),
                paths=[],
                services=[],
                firewall=False,
                fence=False,
            ),
        )
        with (
            patch.object(arm, "AnsibleModule", return_value=module),
            patch.object(
                guard, "run", return_value=(0, {"state": "armed", "id": "demo"}, "", "")
            ),
            patch.object(arm.shutil, "rmtree", side_effect=PermissionError(MARK)),
        ):
            arm.main()
        module.warn.assert_called_once_with(
            "Guard request cleanup failed (PermissionError)"
        )
        module.fail_json.assert_not_called()
        self.assertTrue(module.exit_json.call_args.kwargs["armed"])
        self.assertEqual(module.exit_json.call_args.kwargs["id"], "demo")

    def test_console_errors_do_not_log_raw_data(self):
        session = routeros.SafeModeSession([])
        session.proc = Mock()
        session.proc.stdin.write.side_effect = BrokenPipeError(MARK)
        session.proc.terminate.side_effect = PermissionError(MARK)
        session.proc.kill.side_effect = PermissionError(MARK)
        session.proc.poll.return_value = None
        session.state = "safe"
        with (
            self.assertLogs("routeros") as log,
            patch.object(routeros.time, "sleep"),
            patch.object(os, "read", side_effect=OSError(MARK)),
        ):
            self.assertFalse(session._send("test"))
            self.assertFalse(session.kill())
            session._reader()
        self.assertEqual(session.state, "lost")
        self.assertEqual(len(log.output), 4)
        self.assertNotIn(MARK, str(log.output))

    def test_expected_windows_encodings_and_invalid_deadline(self):
        self.assertEqual(windows.decode_output("~dGVzdA==\n~invalid"), "test\n~invalid")
        self.assertEqual(windows.decode_console("Привет".encode("cp866")), "Привет")
        self.assertEqual(windows.decode_console("☺".encode()), "☺")
        with self.assertLogs("windows") as log:
            self.assertEqual(windows.seconds_left({"deadline_iso": MARK}), 0)
        self.assertIn("ValueError", log.output[0])
        self.assertNotIn(MARK, str(log.output))
