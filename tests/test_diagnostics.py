"""Offline diagnostic boundaries. No subprocess, inventory or host required."""

import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "private-marker.yml"
        self.cfg = SimpleNamespace(
            state=tmp.name, project=tmp.name, playbook_bin="ansible"
        )
        output = io.StringIO()
        capture = redirect_stdout(output)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)
        self.addCleanup(lambda: self.assertEqual(output.getvalue(), ""))

    def test_optional_absence_is_quiet_but_invalid_yaml_is_reported(self):
        with self.assertNoLogs(asm.__name__):
            self.assertEqual(asm.read_config(self.path, "policy", optional=True), {})
            self.assertTrue(asm._remove_scratch(self.path))
        self.path.write_text("key: [private-marker, }")
        with self.assertLogs(asm.__name__) as log:
            with self.assertRaises(asm.ToolError) as error:
                asm.read_config(self.path, "policy", optional=True)
            self.assertEqual(asm.params_schema(self.path), {})
        self.assertIn("cannot read policy as YAML", str(error.exception))
        self.assertIn("read configuration failed (ParserError)", log.output[0])
        self.assertIn("parse parameters failed (ParserError)", log.output[1])
        self.assertNotIn("private-marker", str(log.output) + str(error.exception))

    def test_cleanup_warning_preserves_original_failure(self):
        server = asm.Server.__new__(asm.Server)
        server.cfg = self.cfg
        with (
            patch.object(
                asm, "playbook_path", side_effect=asm.ToolError("invalid input")
            ),
            patch.object(
                asm.shutil, "rmtree", side_effect=PermissionError(str(self.path))
            ),
            self.assertLogs(asm.__name__) as log,
            self.assertRaisesRegex(asm.ToolError, "invalid input"),
        ):
            server._stage_plan({})
        self.assertIn(
            "remove scratch directory failed (PermissionError)", log.output[0]
        )
        self.assertNotIn("private-marker", str(log.output))

    def test_plan_cleans_partial_vars_and_runner_failure(self):
        server = asm.Server.__new__(asm.Server)
        server.cfg = self.cfg

        def partial(path, *_):
            Path(path).write_text("private-marker")
            raise PermissionError()

        for target, failure in (
            ("write_vars", partial),
            ("run_playbook", PermissionError()),
        ):
            with (
                patch.object(asm, target, side_effect=failure),
                self.assertRaises(PermissionError),
            ):
                server._plan("site.yml", "web", {})
            self.assertEqual(list((self.root / "tmp").iterdir()), [])

    def test_unstructured_output_never_becomes_a_diagnostic(self):
        server = asm.Server.__new__(asm.Server)
        server.cfg = self.cfg
        result = subprocess.CompletedProcess([], 2, "private-marker", "private-marker")
        with (
            patch.object(asm, "ansible_env", return_value={}),
            patch.object(asm.subprocess, "run", return_value=result),
        ):
            with self.assertRaises(asm.ToolError) as error:
                asm.list_targets(self.cfg, "site.yml", None)
            self.assertIn("exit 2", str(error.exception))
            self.assertNotIn("private-marker", str(error.exception))
            for rc in (2, 0):
                result.returncode = rc
                with self.assertRaises(asm.ToolError) as error:
                    server._plan("site.yml", "web", {})
                self.assertIn(
                    "no valid ASM_JSON report (exit %d)" % rc, str(error.exception)
                )
                self.assertNotIn("private-marker", str(error.exception))
                result.stdout = 'private-marker\nASM_JSON:{"tasks":[]}'
                doc, err, actual = asm.run_playbook(self.cfg, "site.yml", "vars")
                self.assertEqual((doc, actual), ({"tasks": []}, rc))
                self.assertEqual(err, "ansible-playbook failed (exit 2)" if rc else "")
                result.stdout = "private-marker"
            result.stdout = "hosts (1):\n  web"
            self.assertEqual(asm.list_targets(self.cfg, "site.yml", None), ["web"])
        self.assertEqual(list((self.root / "tmp").iterdir()), [])

    def test_syntax_check_reports_only_exit_code_and_removes_vars(self):
        server = asm.Server.__new__(asm.Server)
        server.cfg = self.cfg
        request = dict(
            action="write", path="playbooks/demo.yml", content="- hosts: web\n"
        )
        result = subprocess.CompletedProcess([], 4, "private-marker", "private-marker")
        with (
            patch.object(server, "_record_result"),
            patch.object(asm, "ansible_env", return_value={}),
            patch.object(asm.subprocess, "run", return_value=result) as run,
        ):
            response = server._playbook(request)
            self.assertIn(
                "Syntax check failed: ansible-playbook exited with code 4.", response
            )
            self.assertNotIn("private-marker", response)
            self.assertIn("--syntax-check", run.call_args.args[0])
            result.returncode = 0
            self.assertIn("Syntax: ok.", server._playbook(request))
            run.side_effect = subprocess.TimeoutExpired(["private-marker"], 60)
            with self.assertRaises(subprocess.TimeoutExpired):
                server._playbook(request)
        self.assertEqual(list((self.root / "tmp").iterdir()), [])

    def test_partial_vars_removed_before_any_dispatch(self):
        server = asm.Server.__new__(asm.Server)
        server.cfg = self.cfg
        job = dict(status="running", targets=["web"])

        def partial(path, *_):
            Path(path).write_text("private-marker")
            raise PermissionError()

        with (
            patch.object(server, "_load_job", return_value=job),
            patch.object(asm, "check_inventory"),
            patch.object(asm, "load_inventory"),
            patch.object(asm, "hosts_of", return_value={"web": {}}),
            patch.object(asm, "write_vars", side_effect=partial),
            patch.object(asm, "run_playbook") as run,
        ):
            for operation in (
                lambda: server._test_host("web"),
                lambda: server._look_ansible("web", "guard", [], {}),
                lambda: server.t_job(dict(id="abcd1234", action="revert")),
                lambda: server.t_job(dict(id="abcd1234", action="extend")),
            ):
                with self.assertRaises(PermissionError):
                    operation()
                self.assertEqual(list((self.root / "tmp").iterdir()), [])
            run.assert_not_called()

    def test_timeout_does_not_log_command_or_retry(self):
        timeout = subprocess.TimeoutExpired(["private-marker"], 2)
        with (
            patch.object(asm, "ansible_env", return_value={}),
            patch.object(asm.subprocess, "run", side_effect=timeout) as run,
            self.assertLogs(asm.__name__) as log,
        ):
            result = asm.run_playbook(self.cfg, "site.yml", "vars", timeout=2)
            run.assert_called_once()
            with self.assertRaises(subprocess.TimeoutExpired):
                asm.list_targets(self.cfg, "site.yml", None)
        self.assertEqual(result, (None, "ansible-playbook timed out after 2s", -1))
        self.assertEqual(list((self.root / "tmp").iterdir()), [])
        self.assertIn("run playbook failed (TimeoutExpired)", log.output[0])
        self.assertNotIn("private-marker", str(log.output))


if __name__ == "__main__":
    unittest.main()
