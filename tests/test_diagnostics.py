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
