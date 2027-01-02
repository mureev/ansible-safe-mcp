"""Public routes must not inherit broader approvals or run project tasks."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm


class Routes(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        project = root / "project"
        stack.enter_context(
            patch.dict(
                os.environ,
                dict(
                    ASM_PROJECT=str(project),
                    ANSIBLE_HOME=str(root / "ansible"),
                    ASM_STATE=str(root / "state"),
                    ASM_CHAT_APPROVALS="1",
                ),
            )
        )
        self.server = asm.Server()
        cfg = self.server.cfg
        self.ask = Mock(return_value="declined")
        cfg.ask_in_chat = self.ask
        hosts = {
            n: dict(
                ansible_host="192.0.2." + str(i),
                asm_look_user="reader",
                asm_change_user="writer",
            )
            for i, n in enumerate(["auth", "api-key"], 1)
        }
        Path(cfg.inventory).write_text(json.dumps({"all": {"hosts": hosts}}))
        Path(cfg.known_hosts).write_text(
            "192.0.2.1 ssh-ed25519 first\n192.0.2.2 ssh-ed25519 second\n"
        )
        self.route = dict(
            source="auth",
            target="api-key",
            profile="public-file",
            path="/srv/demo/in.bin",
            destination="/srv/demo/out.bin",
            pin="ab" * 32,
        )
        self.settings = project / "ansible-safe.yml"
        self.save()
        self.args = dict(playbook="files/sample.yml", limit="api-key")
        stack.enter_context(patch.object(asm, "list_targets", return_value=["api-key"]))
        stack.enter_context(
            patch.object(
                asm.Server,
                "_plan",
                return_value=asm.PlanResult(
                    {
                        "api-key": dict(
                            failed=[],
                            unreachable=False,
                            changes=[],
                            paths=set(),
                            services=[],
                            flags=set(),
                        )
                    },
                    True,
                ),
            )
        )

    def save(self):
        self.settings.write_text(json.dumps({"files": {"sample": self.route}}))

    def test_exact_fresh(self):
        s = self.server
        self.assertIn("files/sample.yml", s.t_playbook({"action": "list"}))
        summary = s.t_plan(self.args).structured
        with self.assertRaisesRegex(asm.ToolError, "plan_job_id"):
            s.t_apply(self.args)
        args = dict(self.args, plan_id=summary["planId"], plan_job_id=summary["jobId"])
        with (
            patch.object(s.approvals, "approved", return_value=True),
            patch.object(asm.file_routes.file_source, "read") as read,
            self.assertRaisesRegex(asm.ToolError, "declined"),
        ):
            s.t_apply(args)
        read.assert_not_called()
        message = self.ask.call_args.args[0]
        self.assertIn("auth → /srv/demo/in.bin", message)
        self.assertIn("api-key → /srv/demo/out.bin", message)
        self.assertIn(bytes.fromhex(self.route["pin"]).hex(":"), message)
        self.route["pin"] = "bc" * 32
        self.save()
        with self.assertRaisesRegex(asm.ToolError, "Plan ID"):
            s.t_apply(args)
        self.ask.assert_called_once()

    def test_masked_path_stops_before_prompt(self):
        self.route["path"] = "/srv/demo/550e8400-e29b-41d4-a716-446655440000.bin"
        self.save()
        plan = self.server.t_plan(self.args).structured
        with (
            patch.object(asm.file_routes.file_source, "read") as read,
            self.assertRaisesRegex(asm.ToolError, "full route"),
        ):
            self.server.t_apply(
                dict(self.args, plan_id=plan["planId"], plan_job_id=plan["jobId"])
            )
        self.ask.assert_not_called()
        read.assert_not_called()

    def test_change_during_decision(self):
        plan = self.server.t_plan(self.args).structured

        def approve(message):
            self.route["destination"] = "/srv/demo/changed.bin"
            self.save()
            return "approved"

        self.ask.side_effect = approve
        with (
            patch.object(asm.threading.Thread, "start", lambda thread: thread.run()),
            patch.object(asm.file_routes.file_source, "read") as read,
        ):
            result = self.server.t_apply(
                dict(self.args, plan_id=plan["planId"], plan_job_id=plan["jobId"])
            )
        self.assertIn("inputs or approval policy changed", str(result))
        read.assert_not_called()

    def test_payload_never_in_progress(self):
        from plugins.callback.asm_json import CallbackModule

        callback = CallbackModule()
        callback._p = Mock()
        result = Mock()
        result._task.no_log = True
        result._result = {"msg": "payload marker"}
        result._host.get_name.return_value = "api-key"
        callback.v2_playbook_on_task_start(
            Mock(action="ansible.builtin.command"), False
        )
        callback.v2_runner_on_failed(result)
        self.assertNotIn("payload marker", str(callback._p.call_args))
        self.assertNotIn("payload marker", str(callback.tasks))

    def test_no_overrides(self):
        for extra in (
            dict(limit="all"),
            dict(tags=["partial"]),
            dict(params={"src": "other"}),
            dict(paths=["/etc"]),
        ):
            with self.assertRaisesRegex(asm.ToolError, "no overrides|not declared"):
                self.server.t_plan({**self.args, **extra})
        self.route["path"] = "/etc/keys/key.pem"
        self.save()
        with self.assertRaisesRegex(asm.ToolError, "Invalid files"):
            self.server.t_plan(self.args)


if __name__ == "__main__":
    unittest.main()
