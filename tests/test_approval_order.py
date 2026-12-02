"""Apply asks before remote work and arms the guard only after a successful dry run."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
import shlex
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm
import guarded_ssh


class ApprovalOrderTest(unittest.TestCase):
    def context(self, manager):
        value = manager.__enter__()
        self.addCleanup(manager.__exit__, None, None, None)
        return value

    def setUp(self):
        self.real_version_hash = asm.version_hash
        project = self.context(tempfile.TemporaryDirectory())
        self.server = asm.Server.__new__(asm.Server)
        self.server.cfg = SimpleNamespace(project=project, jobs=project, playbook_bin="test-ansible",
                                          known_hosts=str(Path(project) / "known hosts"))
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
        self.assertIn("ControlMaster=no -o ControlPath=none", wrapper)
        plays = asm.yaml.load(wrapper, Loader=asm.lint.Loader)
        self.assertTrue(plays[0]["tasks"][0]["mureev.confirmed.arm"]["fence"])
        self.assertEqual(plays[1]["vars"]["ansible_connection"], "ssh")
        self.assertTrue(Path(plays[1]["vars"]["ansible_ssh_executable"]).is_file())
        self.assertNotIn("ansible_ssh_executable", plays[2]["vars"])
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

    def test_temporary_grant_uses_guard_without_caching_approval(self):
        self.context(patch.object(asm, "permits_alternate_approval_tags", return_value=True))
        project = Path(self.server.cfg.project)
        self.server.cfg.source_project = str(project)
        self.server.cfg.check_grant = str(project / "grant.json")
        review = asm.check_grant.apply_review_id("approved", {}, 60)
        digest = asm.check_grant.apply_digest(project, review)
        now = int(time.time())
        grant = Path(self.server.cfg.check_grant)
        grant.write_text(json.dumps({"issued": now, "expires": now + 30, "digests": [digest]}))
        grant.chmod(0o600)
        self.run_flow()
        self.assertEqual(self.order, ["plan", "run"])
        self.server._approve.assert_not_called()
        self.server.approvals.add.assert_not_called()

    def test_temporary_grant_revoked_during_dry_run_stops_apply(self):
        self.context(patch.object(asm, "permits_alternate_approval_tags", return_value=True))
        with patch.object(self.server, "_has_apply_grant", side_effect=[True, False]):
            self.run_flow()
        self.assertEqual(self.order, ["plan"])
        self.launch.assert_not_called()
        self.server._approve.assert_not_called()
        self.assertIn("revoked", self.server._set.call_args.kwargs["error"])

    def test_plan_reports_temporary_grant_with_default_window(self):
        self.server.cfg.check_grant = "test grant"
        self.server._prepare = Mock(return_value=("/test.yml", "playbooks/test.yml", "web", {}, ["web"], []))
        with patch.object(self.server, "_plan", return_value={}), \
                patch.object(self.server, "_has_apply_grant", return_value=True) as grant, \
                patch.object(asm, "permits_alternate_approval_tags", return_value=True):
            self.assertIn("approved by a temporary owner grant", self.server._plan_text({}))
        grant.assert_called_once_with(asm.check_grant.apply_review_id("approved", {}, 600))

    def test_chat_approval_precedes_guard_and_is_never_cached(self):
        self.context(patch.object(asm, "permits_alternate_approval_tags", return_value=True))
        project = Path(self.server.cfg.project)
        self.server.cfg.source_project = str(project)
        self.server.cfg.chat_policy = str(project / "chat-policy.json")
        review = asm.check_grant.apply_review_id("approved", {}, 60)
        digest = asm.check_grant.apply_digest(project, review)
        now = int(time.time())
        grant = Path(self.server.cfg.chat_policy)
        grant.write_text(json.dumps({"issued": now, "expires": now + 30, "digests": [digest]}))
        grant.chmod(0o600)
        self.server._prepare = Mock(return_value=("/test.yml", "playbooks/test.yml", "web", {}, ["web"],
                                                  ["--tags", "web"]))
        self.server._save_job = Mock()
        args = {"playbook": "playbooks/test.yml", "limit": "web", "window": "60s"}
        for outcome in ("declined", "dismissed", "expired", "invalid", "unsupported"):
            with self.assertRaisesRegex(asm.ToolError, outcome):
                self.server._start_apply(args, None, Mock(return_value=outcome))
        self.server._save_job.assert_not_called()
        self.launch.assert_not_called()
        self.server._plan.assert_not_called()
        self.server._approve.assert_not_called()

        def confirm(message):
            self.assertTrue(message.startswith("Run once on web?\ntest.yml\n"))
            self.assertIn("Version · approved", message)
            self.assertIn("Rollback window · 1m", message)
            self.assertIn("Run tags · web", message)
            self.order.append("chat")
            return "approved"

        _, ready = self.server._start_apply(args, None, confirm)
        self.assertTrue(ready.wait(2))
        self.assertEqual(self.order, ["chat", "plan", "run"])
        self.server._approve.assert_not_called()
        self.server.approvals.add.assert_not_called()
        self.assertEqual(self.server._save_job.call_args.args[0]["approval"], "chat")

    def test_chat_approval_requires_same_scope_and_live_policy(self):
        review = asm.check_grant.apply_review_id("approved", {}, 60)
        for accepted, policy, expected in ((review, [True, False], ["plan"]),
                                           ("another review", [True], [])):
            self.order.clear()
            with patch.object(self.server, "_chat_apply_selected", side_effect=policy):
                self.server._apply_flow("test-job", "/test.yml", "playbooks/test.yml", {}, ["web"], 60,
                                        ["ssh"], [], [], "approved", self.inventory, "", self.ready,
                                        chat_review=accepted)
            self.assertEqual(self.order, expected)
            self.launch.assert_not_called()
            self.server._approve.assert_not_called()

    def test_t2_and_non_linux_are_never_chat_review_candidates(self):
        rel, host, version = "playbooks/test.yml", "web", "version"
        checks = [("routeros", [], [host], rel), ("linux", ["--tags", "up,t2"], [host], rel),
                  ("linux", [], [host, "other"], rel), ("linux", [], [host], "oneoffs/what.yml")]
        for kind, tags, scope, path in checks:
            self.assertIsNone(self.server._exact_review(path, [host], scope, kind, tags, version, {}, 60))

    def test_selected_t2_falls_back_to_local_without_chat_or_owner_grant(self):
        self.server._prepare = Mock(return_value=("/test.yml", "playbooks/test.yml", "web", {}, ["web"],
                                                  ["--tags", "web"]))
        self.server._save_job = Mock()
        confirm = Mock(return_value="approved")
        with patch.object(asm, "permits_alternate_approval_tags", return_value=False), \
                patch.object(self.server, "_chat_apply_selected", return_value=True), \
                patch.object(self.server, "_has_apply_grant", return_value=True) as grant, \
                patch.object(self.server, "_approve", return_value=(False, True, "local test")) as local, \
                patch.object(asm.threading, "Thread") as thread:
            self.server._start_apply({"playbook": "playbooks/test.yml", "limit": "web"}, None, confirm)
            worker = thread.call_args.kwargs
            worker["target"](*worker["args"], **worker["kwargs"])
        confirm.assert_not_called()
        grant.assert_not_called()
        local.assert_called_once()
        self.launch.assert_not_called()

    def test_t2_without_chat_policy_stays_on_local_route(self):
        for owner_grant in (True, False):
            with self.subTest(owner_grant=owner_grant), \
                    patch.object(asm, "permits_alternate_approval_tags", return_value=False) as inspect, \
                    patch.object(self.server, "_has_apply_grant", return_value=owner_grant), \
                    patch.object(self.server, "_approve", return_value=(False, True, "local")) as local:
                self.run_flow()
                self.assertEqual(inspect.call_count, int(owner_grant))
                local.assert_called_once()
        self.server._plan.assert_not_called()
        self.launch.assert_not_called()

    def test_invalid_chat_policy_blocks_a_cached_apply(self):
        path = Path(self.server.cfg.project) / "chat-policy.json"
        path.write_text('{"digests": ["invalid"]}')
        path.chmod(0o600)
        self.server.cfg.chat_approvals = True
        self.server.cfg.chat_policy = str(path)
        self.server.approvals.approved.return_value = True
        self.run_flow()
        self.assertIn("fix chat-policy.json", self.server._set.call_args.kwargs["error"])
        self.server._plan.assert_not_called()
        self.launch.assert_not_called()

    def test_chat_check_uses_reviewed_bytes_on_one_host_and_never_caches(self):
        project = Path(self.server.cfg.project)
        name, code, library = "reviewed", "printf fixture", "# library"
        self.inventory["web"].update(asm_change_user="admin")
        self.server._resolve = Mock(return_value=["web"])
        self.server.cfg.chat_policy = str(project / "chat-policy.json")
        version = asm.check_version("linux", name, code, library)
        digest = asm.check_grant.digest(project, "checks/linux/reviewed.sh", version, "web", self.inventory["web"])
        now = int(time.time())
        grant = Path(self.server.cfg.chat_policy)
        grant.write_text(json.dumps({"issued": now, "expires": now + 30, "digests": [digest]}))
        grant.chmod(0o600)
        with patch.object(asm, "load_check", return_value=(code, library)) as source, \
                patch.object(asm.routeros, "ssh_exec", return_value=(0, "fixture output")) as ssh, \
                patch.object(asm, "ask") as local:
            with self.assertRaisesRegex(asm.ToolError, "declined"):
                self.server._approve_check_in_chat("group", name, {}, Mock(return_value="declined"))
            ssh.assert_not_called()
            local.assert_not_called()
            confirm = Mock(return_value="approved")
            approved = self.server._approve_check_in_chat("group", name, {}, confirm)
            self.assertEqual(approved, digest)
            self.assertEqual(confirm.call_args.args[0],
                             f"Run check once on web?\nreviewed\n\nRuns as root\nVersion · {version[:12]}")
            source.return_value = ("changed", library)
            with self.assertRaisesRegex(asm.ToolError, "changed"):
                self.server._look_check("group", name, 30, approved)
            ssh.assert_not_called()
            local.assert_not_called()
            source.return_value = (code, library)
            self.assertIn("fixture output", self.server._look_check("group", name, 30, approved))
            self.assertEqual(ssh.call_args.kwargs["stdin"], library + "\n" + code)
            self.server.approvals.add.assert_not_called()
            with patch.object(self.server, "_background", return_value="job-id") as start:
                self.assertEqual(self.server.t_look({"hosts": "group", "check": name}, confirm), "job-id")
                self.assertFalse(start.call_args.kwargs["wait_for_result"])
            ssh.reset_mock()
            self.inventory["other"] = {"asm_kind": "linux", "asm_change_user": "admin"}
            self.server._resolve.return_value = ["web", "other"]
            self.server.approvals.approved.return_value = True
            with self.assertRaisesRegex(asm.ToolError, "requires chat approval for one host"):
                self.server._look_check("group", name, 30)
            ssh.assert_not_called()

    def test_check_version_rejects_nul_delimiters(self):
        for script, library in (("script\0", "library"), ("script", "library\0")):
            with self.assertRaisesRegex(asm.ToolError, "NUL"):
                asm.check_version("linux", "check", script, library)

    def test_an_unlisted_check_routes_to_chat_only_when_it_needs_approval(self):
        self.server.cfg.chat_approvals = True
        self.server.cfg.chat_policy = str(Path(self.server.cfg.project) / "chat-policy.json")
        self.inventory["web"]["asm_change_user"] = "admin"
        self.server._resolve = Mock(return_value=["web"])
        confirm = Mock(return_value="approved")
        with patch.object(asm, "load_check", return_value=("printf check", "# library")), \
                patch.object(asm.routeros, "ssh_exec", return_value=(0, "fixture output")) as ssh, \
                patch.object(asm, "ask") as local:
            approved = self.server._approve_check_in_chat("web", "new-check", {}, confirm)
            confirm.assert_called_once()
            self.assertTrue(confirm.call_args.args[0].startswith("Run check once on web?\nnew-check\n"))
            self.assertIn("fixture output", self.server._look_check("web", "new-check", 30, approved))
            ssh.assert_called_once()
            local.assert_not_called()
            self.server.approvals.approved.return_value = True
            self.assertIsNone(self.server._approve_check_in_chat("web", "new-check", {}, confirm))
            confirm.assert_called_once()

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
            for index, host in enumerate(["web", "worker", "web"]):
                job_id = f"scoped-job-{index}"
                (Path(self.server.cfg.jobs) / job_id).mkdir()
                self.server._apply_flow(job_id, "/test.yml", "playbooks/test.yml", {}, [host], 60,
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

    def test_ordinary_apply_approval_also_binds_guard_options_and_target(self):
        self.inventory["web"]["ansible_port"] = 22
        project = Path(self.server.cfg.project)
        (project / "playbooks").mkdir()
        (project / "playbooks/test.yml").write_text("- hosts: web\n")
        with patch.object(asm, "version_hash", self.real_version_hash):
            def digest(options):
                targets, hash_options = self.server._approval_scope(options, "/test.yml", ["web"])
                return asm.version_hash(self.server.cfg, "playbooks/test.yml", targets, **hash_options)

            baseline = digest({})
            self.assertEqual(baseline, digest({"checks": ["ssh"], "paths": [], "services": []}))
            self.assertNotEqual(baseline, digest({"checks": ["service:app"]}))
            self.assertNotEqual(baseline, digest({"paths": ["/etc/example"]}))
            self.assertNotEqual(baseline, digest({"services": ["app"]}))
            self.inventory["web"]["ansible_port"] = 2022
            self.assertNotEqual(baseline, digest({}))

    def test_approval_covers_transitive_imports_and_files_available_to_plays(self):
        directory = Path(self.server.cfg.project) / "playbooks"
        directory.mkdir()
        (directory / "test.yml").write_text("- import_playbook: child.yml\n")
        (directory / "child.yml").write_text("- ansible.builtin.import_playbook: leaf.yml\n")
        leaf = directory / "leaf.yml"
        leaf.write_text("- hosts: web\n  name: First version\n")
        digest = lambda: self.real_version_hash(self.server.cfg, "playbooks/test.yml", ["web"])
        baseline = digest()
        (directory / "other.yml").write_text("- hosts: web\n")
        self.assertNotEqual(baseline, digest())
        baseline = digest()
        leaf.write_text("- hosts: web\n  name: Second version\n")
        self.assertNotEqual(baseline, digest())
        (directory / "child.yml").write_text('- import_playbook: "{{ selected }}.yml"\n')
        with self.assertRaisesRegex(asm.ToolError, "static project-relative"):
            asm.imported_playbooks(self.server.cfg.project, "playbooks/test.yml")

    def test_job_inputs_keep_relative_paths_and_use_captured_bytes(self):
        root = Path(self.server.cfg.project)
        project = root / "ansible"
        plays = project / "playbooks"
        plays.mkdir(parents=True)
        (plays / "test.yml").write_text("- import_playbook: update.yml\n")
        body = plays / "update.yml"
        body.write_text("- hosts: web\n")
        extras = root / "stacks"
        extras.mkdir()
        asset = extras / "config"
        asset.write_text("reviewed\n")
        asset.chmod(0o750)
        (project / "ansible-safe.yml").write_text("approve_also: [../stacks]\n")
        (project / "inventory").mkdir()
        inventory = project / "inventory" / "hosts.yml"
        inventory.write_text("all: {hosts: {web: {}}}\n")
        (project / "oneoffs").mkdir()
        (project / "oneoffs" / "unrelated.yml").write_text("- hosts: web\n")
        cfg = SimpleNamespace(project=str(project), state=str(root / "state"))
        staged = asm.stage_project(cfg, "playbooks/test.yml", str(root / "captured"))
        staged_project = Path(staged.project)
        digest = lambda stage: self.real_version_hash(stage, "playbooks/test.yml", ["web"])
        original = digest(staged)
        same_version = asm.stage_project(cfg, "playbooks/test.yml", str(root / "other-job"))
        self.assertEqual(original, digest(same_version))
        body.write_text("- hosts: different\n")
        asset.write_text("edited\n")
        inventory.write_text("all: {hosts: {different: {}}}\n")
        self.assertEqual(original, digest(staged))
        self.assertEqual((staged_project / "playbooks" / "update.yml").read_text(), "- hosts: web\n")
        staged_asset = staged_project / "playbooks" / ".." / ".." / "stacks" / "config"
        self.assertEqual(staged_asset.read_text(), "reviewed\n")
        self.assertEqual(staged_asset.stat().st_mode & 0o777, 0o750)
        self.assertIn("web", Path(staged.inventory).read_text())
        self.assertFalse((staged_project / "oneoffs").exists())
        next_run = asm.stage_project(cfg, "playbooks/test.yml", str(root / "next"))
        self.assertNotEqual(original, digest(next_run))

    def test_job_inputs_reject_symlinks_in_approved_assets(self):
        root = Path(self.server.cfg.project)
        project = root / "project"
        project.mkdir()
        (project / "roles").mkdir()
        (project / "roles" / "asset").symlink_to(root / "outside")
        cfg = SimpleNamespace(project=str(project), state=str(root / "state"))
        with self.assertRaisesRegex(asm.ToolError, "symlinks or special files"):
            asm.stage_project(cfg, "playbooks/test.yml", str(root / "captured"))

    def test_job_extend_uses_original_inventory(self):
        root = Path(self.server.cfg.project)
        self.server.cfg.inventory = str(root / "live-inventory.yml")
        frozen = root / "test-job" / "inventory.yml"
        frozen.write_text("all: {hosts: {web: {ansible_host: original.example}}}\n")
        self.server._load_job.return_value = {"kind": "linux", "status": "running", "targets": ["web"]}
        result = {"tasks": [{"hosts": {"web": {"state": "armed"}}}]}
        with patch.object(asm, "scratch", return_value=tempfile.mkdtemp(dir=root)), patch.object(
            asm, "run_playbook", return_value=(result, "", 0),
        ) as run:
            self.assertEqual(self.server.t_job({"id": "test-job", "action": "extend"}), "web: armed")
            self.assertEqual(run.call_args.args[0].inventory, str(frozen))

    def test_guarded_ssh_preserves_the_remote_command_and_control_operations(self):
        remote = "/bin/sh -c 'printf %s \"one word\"'"
        wrapped = guarded_ssh.ssh_arguments("/usr/bin/ssh", "current", ["-tt", "web", remote])
        self.assertEqual(wrapped[:3], ["/usr/bin/ssh", "-tt", "web"])
        self.assertEqual(shlex.split(wrapped[3]), [
            "sudo", "-n", "/bin/sh", "/var/lib/ansible-confirmed/guard.sh",
            "run-scoped", "current", remote,
        ])
        control = ["-O", "stop", "web"]
        self.assertEqual(guarded_ssh.ssh_arguments("/usr/bin/ssh", "current", control), ["/usr/bin/ssh", *control])

    def test_job_uses_host_receipt_to_resolve_stopped_ssh_command(self):
        root = Path(self.server.cfg.project)
        jd = root / "test-job"
        (jd / "stdout.log").write_text("ASM_JSON:" + json.dumps({"tasks": [
            {"action": "mureev.confirmed.arm", "hosts": {"web": {"status": "changed", "deadline_iso": "soon"}}},
            {"action": "ansible.builtin.shell", "name": "work", "hosts": {"web": {"status": "unreachable"}}},
        ]}))
        finish = asm.Server._finish.__get__(self.server)
        self.server._save_job = Mock()
        self.server._load_job.return_value = {"targets": ["web"]}
        worker = Mock(returncode=2)
        for receipt_id, expected in (("other", "not-confirmed"), ("test-job", "reverted-by-host")):
            last = f"reverted 2026-01-01T00:00:00Z {receipt_id} (timeout)"
            result = {"tasks": [{"hosts": {"web": {"state": "idle", "last": last}}}]}
            temporary = tempfile.mkdtemp(dir=root)
            with patch.object(asm, "scratch", return_value=temporary), patch.object(
                asm, "run_playbook", return_value=(result, "", 0),
            ):
                finish("test-job", worker)
            saved = self.server._save_job.call_args.args[0]
            self.assertEqual(saved["results"]["web"]["outcome"], expected)

    def test_tag_filters_cannot_exclude_the_rollback_guard(self):
        with patch.object(asm, "playbook_path", return_value=("/test.yml", "playbooks/test.yml")), patch.object(
            asm, "imported_playbooks", return_value=[],
        ), patch.object(asm, "list_targets", return_value=["web"]), patch.object(
                asm.lint, "lint_yaml_file", return_value=[]):
            for tag in ("always", "tagged"):
                with self.subTest(tag=tag), self.assertRaisesRegex(asm.ToolError, "rollback guard"):
                    self.server._prepare({"playbook": "playbooks/test.yml", "skip_tags": [tag]})
            args = self.server._prepare({"playbook": "playbooks/test.yml", "skip_tags": ["optional"]})
            self.assertEqual(args[-1], ["--skip-tags", "optional"])

    def test_linux_rejects_transient_systemd_workers_before_approval(self):
        path = Path(self.server.cfg.project) / "playbooks/job.yml"
        path.parent.mkdir()
        path.write_text("- hosts: web\n  tasks:\n    - ansible.builtin.command: /usr/bin/systemd-run /usr/bin/true\n")
        with patch.object(asm, "list_targets", return_value=["web"]):
            with self.assertRaisesRegex(asm.ToolError, "outside the guarded job"):
                self.server._prepare({"playbook": "playbooks/job.yml"})

    def test_separate_audit_writers_share_the_current_chain_head(self):
        cfg = SimpleNamespace(state=self.server.cfg.project)
        logs = [asm.Audit(cfg), asm.Audit(cfg)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda index: logs[index % 2].write("plan", summary=str(index)), range(20)))
        entries = [json.loads(line) for line in Path(logs[0].path).read_text().splitlines()]
        self.assertEqual(len(entries), 20)
        self.assertEqual(entries[0]["prev"], "0" * 64)
        for previous, current in zip(entries, entries[1:]):
            self.assertEqual(current["prev"], previous["hash"])

    def test_separate_approval_writers_keep_entries_from_both(self):
        cfg = SimpleNamespace(state=self.server.cfg.project)
        stores = [asm.Approvals(cfg), asm.Approvals(cfg)]
        for entry in stores:
            entry._key = b"fixture-key"
        playbook = "playbooks/test.yml"
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda index: stores[index % 2].add(str(index), playbook, ["web"]), range(20)))
        for index in range(20):
            self.assertTrue(stores[0].approved(str(index), playbook, ["web"]))

    def test_done_confirmed_job_cannot_extend_or_revert_other_work(self):
        self.server._load_job.return_value = {
            "id": "aabbccdd", "kind": "linux", "status": "done", "targets": ["web"],
            "results": {"web": {"outcome": "confirmed"}},
        }
        with patch.object(asm, "run_playbook") as run:
            for action in ("extend", "revert"):
                with self.subTest(action=action), self.assertRaisesRegex(asm.ToolError, "no unconfirmed hosts"):
                    self.server.t_job({"id": "aabbccdd", "action": action})
        run.assert_not_called()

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
