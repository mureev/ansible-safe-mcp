"""Apply asks before remote work and arms the guard only after a successful dry run."""

import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm


class ApprovalOrderTest(unittest.TestCase):
    def context(self, manager):
        value = manager.__enter__()
        self.addCleanup(manager.__exit__, None, None, None)
        return value

    def setUp(self):
        self.real_version_hash = asm.version_hash
        project = self.context(tempfile.TemporaryDirectory())
        self.server = asm.Server.__new__(asm.Server)
        self.server.cfg = SimpleNamespace(project=project, jobs=project, playbook_bin="test-ansible")
        os.makedirs(Path(project) / "test-job")
        self.server.audit = Mock()
        self.server.approvals = Mock()
        self.server.approvals.approved.return_value = False
        self.server._load_job = Mock(return_value={"kind": "linux", "tags": ["--tags", "web"]})
        self.server._set = Mock()
        self.server._finish = Mock()
        self.order = []
        self.ready = threading.Event()
        self.server._approve = Mock(side_effect=self.approve)
        self.server._plan = Mock(side_effect=self.plan)
        self.inventory = {"web": {"asm_kind": "linux"}}
        for symbol, value in (("check_inventory", None), ("hosts_of", self.inventory), ("load_inventory", {}),
                              ("version_hash", "approved")):
            self.context(patch.object(asm, symbol, return_value=value))
        self.launch = self.context(patch.object(asm.subprocess, "Popen", side_effect=self.start))
        self.context(patch.object(asm, "ansible_env", return_value={}))

    def approve(self, *args):
        self.assertTrue(self.ready.is_set())
        self.assertIn("Publish a config", args[-1])
        self.assertIn("Checks: ssh", args[-1])
        self.order.append("approve")
        return True, True, "test"

    def plan(self, path, limit, params, tags, *, require_success):
        self.assertTrue(require_success)
        self.assertEqual(limit, "web")
        self.assertEqual(tags, ["--tags", "web"])
        self.order.append("plan")
        return {}

    def start(self, cmd, **kwargs):
        self.order.append("run")
        wrapper = Path(cmd[1]).read_text()
        self.assertLess(wrapper.index("mureev.confirmed.arm"), wrapper.index("import_playbook:"))
        self.assertIn("mureev.confirmed.confirm", wrapper)
        # The real subprocess owns duplicates of these handles.
        kwargs["stdout"].close()
        kwargs["stderr"].close()
        return SimpleNamespace(pid=123)

    def run_flow(self):
        self.server._apply_flow("test-job", "/test.yml", "playbooks/test.yml", {}, ["web"], 60,
                                ["ssh"], [], [], "approved", self.inventory,
                                "Publish a config", self.ready)

    def test_approval_precedes_plan_and_guarded_apply(self):
        self.run_flow()
        self.assertEqual(self.order, ["approve", "plan", "run"])
        self.server._finish.assert_called_once()
        self.assertFalse(any("pid" in call.kwargs for call in self.server._set.call_args_list))

    def test_declining_skips_the_remote_dry_run(self):
        self.server._approve.side_effect = None
        self.server._approve.return_value = False, True, "test"
        self.run_flow()
        self.server._plan.assert_not_called()
        self.launch.assert_not_called()
        self.assertEqual(self.server._set.call_args.kwargs["status"], "declined")

    def test_previously_approved_version_does_not_open_a_dialog(self):
        self.server.approvals.approved.return_value = True
        self.server._approve = asm.Server._approve.__get__(self.server)
        with patch.object(asm, "ask") as ask:
            self.run_flow()
        ask.assert_not_called()
        self.assertEqual(self.order, ["plan", "run"])

    def test_one_scope_approval_covers_separate_guarded_runs(self):
        scope = ["web", "worker"]
        self.inventory["worker"] = {"asm_kind": "linux"}
        approved = set()
        self.server.approvals.approved.side_effect = lambda h, rel, hosts: (h, rel, tuple(hosts)) in approved
        self.server.approvals.add.side_effect = lambda h, rel, hosts: approved.add((h, rel, tuple(hosts)))
        self.server._approve = asm.Server._approve.__get__(self.server)
        self.server._plan.side_effect = lambda _path, limit, *args, **kw: self.order.append(limit) or {}
        options = {"approval_options": {"checks": ["ssh"], "paths": [], "services": []}}
        with patch.object(asm, "ask", return_value=(True, "test")) as ask:
            for host in ["web", "worker", "web"]:
                self.server._apply_flow("test-job", "/test.yml", "playbooks/test.yml", {}, [host], 60,
                                        ["ssh"], [], [], "approved", {host: self.inventory[host]}, "", self.ready,
                                        scope, options)
        self.assertEqual(ask.call_count, 1)
        self.assertIn("This run changes only web", ask.call_args.args[-1])
        self.assertEqual(self.order, ["web", "run", "worker", "run", "web", "run"])
        self.assertEqual([call.args[0][-3] for call in self.launch.call_args_list], ["web", "worker", "web"])

    def test_scope_requires_one_linux_target_in_the_approved_set(self):
        self.inventory["worker"] = {"asm_kind": "linux"}
        self.inventory["pc"] = {"asm_kind": "windows"}
        with patch.object(asm, "list_targets", return_value=["web", "worker"]):
            scope, options = self.server._approval_scope({"approval_limit": "web:worker"}, "/test.yml", ["web"])
            self.assertEqual(scope, ["web", "worker"])
            self.assertEqual(options["approval_options"]["checks"], ["ssh"])
            with self.assertRaisesRegex(asm.ToolError, "single host"):
                self.server._approval_scope({"approval_limit": "web:worker"}, "/test.yml", scope)
            with self.assertRaisesRegex(asm.ToolError, "must cover"):
                self.server._approval_scope({"approval_limit": "web:worker"}, "/test.yml", ["pc"])
        with patch.object(asm, "list_targets", return_value=["web", "pc"]):
            with self.assertRaisesRegex(asm.ToolError, "only Linux"):
                self.server._approval_scope({"approval_limit": "web:pc"}, "/test.yml", ["web"])

    def test_scope_approval_binds_the_guard_options(self):
        project = Path(self.server.cfg.project)
        (project / "playbooks").mkdir()
        (project / "playbooks/test.yml").write_text("- hosts: web:worker\n")
        with patch.object(asm, "version_hash", self.real_version_hash):
            def digest(checks, targets=("web", "worker")):
                return asm.version_hash(self.server.cfg, "playbooks/test.yml", targets,
                                        approval_options={"checks": checks})

            self.assertNotEqual(digest(["ssh"]), digest(["ssh", "service:app"]))
            self.assertNotEqual(digest(["ssh"]), digest(["ssh"], ("web",)))

    def test_snapshot_uses_copy_destinations_instead_of_controller_headers(self):
        for action in ("ansible.builtin.copy", "ansible.builtin.template"):
            with self.subTest(action=action):
                report = {"tasks": [{
                    "name": "Install a unit",
                    "action": action,
                    "hosts": {"web": {
                        "status": "changed",
                        "args": {"dest": "/etc/systemd/system/example.timer"},
                        "diff": {"after_header": "/tmp/controller/example.timer.j2"},
                    }},
                }]}
                plan = asm.summarize_plan(report)["web"]
                self.assertEqual(plan["paths"], {"/etc/systemd/system/example.timer"})
                self.assertEqual(plan["services"], ["example.timer"])

    def test_failed_dry_run_skips_the_guarded_apply(self):
        self.server._plan.side_effect = asm.ToolError("dry run failed")
        self.run_flow()
        self.launch.assert_not_called()
        self.assertIn("dry run failed", self.server._set.call_args.kwargs["error"])

    def test_changed_playbook_stops_before_dry_run(self):
        with patch.object(asm, "version_hash", return_value="different"):
            self.run_flow()
        self.server._plan.assert_not_called()
        self.launch.assert_not_called()
        self.assertIn("approved playbook", self.server._set.call_args.kwargs["error"])

    def test_changed_target_inventory_stops_after_dry_run(self):
        with patch.object(asm, "hosts_of", side_effect=[self.inventory, {"web": {"asm_kind": "windows"}}]):
            self.run_flow()
        self.assertEqual(self.order, ["approve", "plan"])
        self.launch.assert_not_called()

    def test_apply_rejects_nonzero_check_exit_even_with_a_json_report(self):
        server = asm.Server.__new__(asm.Server)
        server.cfg = SimpleNamespace(state=self.server.cfg.project)
        with patch.object(asm, "run_playbook", return_value=({"tasks": []}, "", 2)):
            self.assertEqual(server._plan("/test.yml", "web", {}), {})
            with self.assertRaisesRegex(asm.ToolError, "nothing was changed"):
                server._plan("/test.yml", "web", {}, require_success=True)

    def test_apply_stops_for_unreachable_host_even_with_zero_exit(self):
        server = asm.Server.__new__(asm.Server)
        server.cfg = SimpleNamespace(state=self.server.cfg.project)
        report = {"tasks": [{"hosts": {"web": {"status": "unreachable", "msg": "no connection"}}}]}
        with patch.object(asm, "run_playbook", return_value=(report, "", 0)):
            with self.assertRaisesRegex(asm.ToolError, "UNREACHABLE"):
                server._plan("/test.yml", "web", {}, require_success=True)


if __name__ == "__main__":
    unittest.main()
