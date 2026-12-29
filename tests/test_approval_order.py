"""Apply asks before remote work and arms the guard only after a successful dry run."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
import shlex
import sys
import tempfile
import threading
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
        self.server.cfg = SimpleNamespace(project=project, jobs=project, state=project, playbook_bin="test-ansible",
                                          known_hosts=str(Path(project) / "known hosts"))
        self.server.host_locks = {}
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

    arm = ("state=armed\nid=test-job\ndeadline=1893456000\ndeadline_iso=2030-01-01T00:00:00Z\n"
           "backend=launchd\ntimer_alive=yes\n")
    confirm = "state=confirmed\nid=test-job\nlast=confirmed 2029-12-31T23:59:50Z test-job \n"
    revert = "state=reverted\nid=test-job\nlast=reverted 2029-12-31T23:59:50Z test-job (failed) \n"

    def run_posix(self, replies, kind="macos", commands=1, elapsed=None, checks=()):
        self.inventory["web"].update(asm_kind=kind, asm_change_user="change", asm_look_user="look")
        self.server._save_job = Mock()
        tasks = [("task", "true")] * commands
        with patch.object(asm, "collection_guard_sh", return_value="stub"), \
                patch.object(asm, "routeros_commands", return_value=tasks), \
                patch.object(asm.routeros, "ssh_exec", side_effect=replies) as ssh, \
                patch.object(asm.time, "time", return_value=1893455980), \
                patch.object(asm.time, "monotonic", return_value=0, side_effect=elapsed):
            self.server._run_macos("test-job", "test.yml", None, ["web"], checks, 60, ["/fixture"], [],
                                   asm.GUARD_DIR[kind])
        self.assertEqual(ssh.call_count, len(replies))
        self.calls = ssh.call_args_list
        return self.server._save_job.call_args.args[0]["results"]["web"]

    def test_posix_arm_blocks_writes_without_unambiguous_live_timer(self):
        for rc, text in [(1, self.arm), (0, self.arm + "failed=true\n"), (0, self.arm + "timer_alive=yes\n"),
                         (0, self.arm.replace("yes", "no")), (0, self.arm.replace("test-job", "old")),
                         (0, self.arm.replace("launchd", "detached")), (0, self.arm.replace("2030", "2031")),
                         (0, self.arm.replace("1893456000", "invalid")), (0, "state=armed\n")]:
            with self.subTest(text=text, rc=rc):
                result = self.run_posix([(rc, text)])
                self.assertEqual((result["changed"], result["outcome"]), (0, "not-confirmed"))

    def test_posix_accepts_current_backends_and_caps_ssh_timeout(self):
        for kind, backend in [("macos", "launchd"), ("synology", "systemd"), ("synology", "detached")]:
            with self.subTest(backend=backend):
                result = self.run_posix([(0, self.arm.replace("launchd", backend)), (0, ""), (0, ""),
                                         (0, self.confirm)], kind)
                self.assertEqual((result["backend"], result["outcome"]), (backend, "confirmed"))
                self.assertEqual(self.calls[1].kwargs["timeout"], 20)
                self.assertEqual(self.calls[-1].kwargs["timeout"], 20)

    def test_posix_confirmation_must_match_last_and_exit_status(self):
        for rc, reply in [(1, self.confirm), (0, self.confirm + "failed=true\n"),
                          (0, self.confirm.replace("test-job ", "old ")), (0, self.confirm.split("last=")[0]),
                          (0, self.confirm.replace("confirmed 2029", "reverted 2029"))]:
            with self.subTest(reply=reply, rc=rc):
                result = self.run_posix([(0, self.arm), (0, ""), (0, ""), (rc, reply)])
                self.assertEqual(result["outcome"], "not-confirmed")

    def test_posix_revert_requires_matching_reason_and_success(self):
        for reason, tasks in [("failed", []), ("check-failed", [(0, "")])]:
            receipt = self.revert.replace("(failed)", f"({reason})")
            for rc, reply, expected in [(0, receipt, "reverted-now"), (1, receipt, "not-confirmed"),
                                        (0, receipt.replace(reason, "timeout"), "not-confirmed"),
                                        (0, receipt + "error=x\n", "not-confirmed")]:
                with self.subTest(reason=reason, reply=reply, rc=rc):
                    result = self.run_posix([(0, self.arm), *tasks, (1, "failure"), (rc, reply)])
                    self.assertEqual(result["outcome"], expected)

    def test_posix_window_cannot_restart_per_command_or_at_confirmation(self):
        result = self.run_posix([(0, self.arm), (0, ""), (0, self.revert)], commands=2, elapsed=[0, 55, 61])
        self.assertEqual(result["changed"], 1)
        self.assertEqual(self.calls[1].kwargs["timeout"], 5)
        self.assertIn("revert failed", self.calls[-1].args[3])
        receipt = self.revert.replace("(failed)", "(expired)")
        result = self.run_posix([(0, self.arm), (0, ""), (0, ""), (0, receipt)], elapsed=[0, 5, 10, 61])
        self.assertEqual(result["outcome"], "reverted-now")
        self.assertIn("revert expired", self.calls[-1].args[3])

    def test_posix_no_login_after_expiry(self):
        receipt = self.revert.replace("(failed)", "(expired)")
        result = self.run_posix([(0, self.arm), (0, ""), (0, receipt)], elapsed=[0, 5, 61])
        self.assertEqual(result["checks"], [])
        self.assertIn("revert expired", self.calls[-1].args[3])

    def test_posix_no_second_check_after_expiry(self):
        receipt = self.revert.replace("(failed)", "(expired)")
        result = self.run_posix([(0, self.arm), (0, ""), (0, ""), (0, ""), (0, receipt)],
                                elapsed=[0, 5, 45, 50, 61], checks=["first", "second"])
        self.assertEqual([x["check"] for x in result["checks"]], ["ssh", "first"])
        self.assertEqual(self.calls[2].kwargs["timeout"], 15)
        self.assertEqual(self.calls[3].kwargs["timeout"], 10)
        self.assertIn("revert expired", self.calls[-1].args[3])

    def test_synology_preview_discloses_detached_timer_limit(self):
        with patch.object(asm, "routeros_commands", return_value=[]):
            text = asm.macos_plan_text("test.yml", ["web"], "synology")
            self.assertIn("detached timer lost on reboot", text)
            self.assertNotIn("launchd", text)

    def test_approval_precedes_plan_and_guarded_apply(self):
        self.run_flow()
        self.assertEqual(self.order, ["approve", "plan", "run"], self.server._set.call_args)
        self.server._finish.assert_called_once()
        self.assertFalse(any("pid" in call.kwargs for call in self.server._set.call_args_list))

    def test_an_external_approver_is_asked_before_the_apply_returns(self):
        self.server.cfg.approver = "/bin/true"  # the branch chooses the approver path; _approve is mocked

        def approve(*args):
            self.assertFalse(self.ready.is_set(), "the apply returned before the approver was asked")
            self.order.append("approve")
            return True, True, "approver"

        self.server._approve.side_effect = approve
        self.run_flow()
        self.assertTrue(self.ready.is_set())
        self.assertEqual(self.order, ["approve", "plan", "run"])

    def test_declining_skips_the_remote_dry_run(self):
        self.server._approve.side_effect = None
        self.server._approve.return_value = False, True, "test"
        self.run_flow()
        self.server._plan.assert_not_called()
        self.launch.assert_not_called()
        self.assertEqual(self.server._set.call_args.kwargs["status"], "declined")

    def test_chat_approval_precedes_guard_and_is_never_cached(self):
        self.server._prepare = Mock(return_value=("/test.yml", "playbooks/test.yml", "web", {}, ["web"],
                                                  ["--tags", "web"]))
        self.server._save_job = Mock()
        args = {"playbook": "playbooks/test.yml", "limit": "web", "window": "60s"}
        for outcome in ("declined", "dismissed", "expired", "invalid", "unsupported"):
            self.server.cfg.ask_in_chat = Mock(return_value=outcome)
            with self.assertRaisesRegex(asm.ToolError, outcome):
                self.server._start_apply(args, None)
        self.server._save_job.assert_not_called()
        self.launch.assert_not_called()
        self.server._plan.assert_not_called()
        self.server._approve.assert_not_called()

        def confirm(message):
            self.assertEqual(message, "Run once on web?\ntest.yml\nRollback · 1m")
            self.order.append("chat")
            return "approved"

        self.server.cfg.ask_in_chat = confirm
        _, ready = self.server._start_apply(args, None)
        self.assertTrue(ready.wait(2))
        self.assertEqual(self.order, ["chat", "plan", "run"])
        self.server._approve.assert_not_called()
        self.server.approvals.add.assert_not_called()
        self.assertEqual(self.server._save_job.call_args.args[0]["approval"], "chat")

    def test_chat_approval_requires_same_staged_version(self):
        with patch.object(asm, "version_hash", return_value="changed"):
            self.server._apply_flow("test-job", "/test.yml", "playbooks/test.yml", {}, ["web"], 60,
                                    ["ssh"], [], [], "approved", self.inventory, "", self.ready,
                                    chat_approved=True)
        self.assertIn("working copy for this job changed", self.server._set.call_args.kwargs["error"])
        self.server._plan.assert_not_called()
        self.launch.assert_not_called()

    def test_t2_uses_the_configured_chat_channel(self):
        self.server._prepare = Mock(return_value=("/test.yml", "playbooks/test.yml", "web", {}, ["web"],
                                                  ["--tags", "t2"]))
        self.server._save_job = Mock()
        self.server.cfg.ask_in_chat = Mock(return_value="declined")
        with self.assertRaisesRegex(asm.ToolError, "chat approval declined"):
            self.server._start_apply({"playbook": "playbooks/test.yml", "limit": "web"}, None)
        self.server.cfg.ask_in_chat.assert_called_once()
        self.server._save_job.assert_not_called()
        self.server._approve.assert_not_called()
        self.launch.assert_not_called()

    def test_valid_cached_apply_needs_no_chat_prompt(self):
        self.server.cfg.ask_in_chat = Mock()
        self.server.approvals.approved.return_value = True
        self.run_flow()
        self.assertEqual(self.order, ["plan", "run"])
        self.server.cfg.ask_in_chat.assert_not_called()
        self.server._approve.assert_not_called()

    def test_owner_fresh_approval_rule_still_overrides_a_cached_approval(self):
        project = Path(self.server.cfg.project)
        self.server.cfg.source_project = str(project)
        policy = project / "chat-policy.json"
        self.server.cfg.chat_policy = str(policy)
        review = asm.approval_scope.apply_review_id("approved", {}, 600)
        policy.write_text(json.dumps({"digests": [asm.approval_scope.apply_digest(project, review)]}))
        policy.chmod(0o600)
        self.server.cfg.ask_in_chat = Mock(return_value="declined")
        self.server.approvals.approved.return_value = True
        self.server._prepare = Mock(return_value=("/test.yml", "playbooks/test.yml", "web", {}, ["web"], []))
        self.server._save_job = Mock()
        with self.assertRaisesRegex(asm.ToolError, "chat approval declined"):
            self.server._start_apply({"playbook": "playbooks/test.yml", "limit": "web"}, None)
        self.server.cfg.ask_in_chat.assert_called_once()
        self.server._save_job.assert_not_called()

    def test_host_enrollment_card_retains_the_public_fingerprint(self):
        fingerprint = "SHA256:Ab3Cd5Ef7Gh9Jk2Lm4Np6Qr8St1Uv3Wx5Yz7Ab9Cd2E"
        message = asm.host_approval_message("Add fixture?", "token=synthetic-secret",
                                            f"256 {fingerprint} fixture (ED25519)")
        self.assertIn(fingerprint, message)
        self.assertNotIn("synthetic-secret", message)
        self.assertEqual(asm.host_approval_message("Add fixture?", "", "bad fingerprint"), "")

    def test_chat_check_uses_reviewed_bytes_on_one_host_and_never_caches(self):
        name, code, library = "reviewed", "printf fixture", "# library"
        self.inventory["web"].update(asm_change_user="admin")
        self.server._resolve = Mock(return_value=["web"])
        self.server.cfg.ask_in_chat = Mock(side_effect=["declined", "approved", "approved"])
        with patch.object(asm, "load_check", return_value=(code, library)) as source, \
                patch.object(asm.routeros, "ssh_exec", return_value=(0, "fixture output")) as ssh, \
                patch.object(asm.subprocess, "run") as local:
            self.assertIn("declined", self.server._look_check("group", name, 30))
            ssh.assert_not_called()
            local.assert_not_called()
            prepared = self.server._prepare_checks("group", name)
            self.assertEqual(self.server.cfg.ask_in_chat.call_args.args[0], "Run check on web?\nreviewed · root (sudo)")
            source.return_value = ("changed", library)
            with self.assertRaisesRegex(asm.ToolError, "changed"):
                self.server._run_checks("group", name, 30, prepared)
            ssh.assert_not_called()
            local.assert_not_called()
            source.return_value = (code, library)
            self.assertIn("fixture output", self.server._run_checks("group", name, 30, prepared))
            self.assertEqual(ssh.call_args.kwargs["stdin"], library + "\n" + code)
            self.server.approvals.add.assert_not_called()
            with patch.object(self.server, "_background", return_value="job-id") as start:
                self.assertEqual(self.server.t_look({"hosts": "group", "check": name}), "job-id")
                self.assertFalse(start.call_args.kwargs["wait_for_result"])

    def test_check_version_rejects_nul_delimiters(self):
        for script, library in (("script\0", "library"), ("script", "library\0")):
            with self.assertRaisesRegex(asm.ToolError, "NUL"):
                asm.check_version("linux", "check", script, library)

    def test_a_preapproved_check_needs_no_chat_prompt(self):
        self.inventory["web"]["asm_change_user"] = "admin"
        self.server._resolve = Mock(return_value=["web"])
        self.server.cfg.ask_in_chat = Mock()
        self.server.approvals.approved.return_value = True
        with patch.object(asm, "load_check", return_value=("printf check", "# library")), \
                patch.object(asm.routeros, "ssh_exec", return_value=(0, "fixture output")) as ssh:
            self.assertIn("fixture output", self.server._look_check("web", "new-check", 30))
            ssh.assert_called_once()
            self.server.cfg.ask_in_chat.assert_not_called()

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
        self.server.approvals.add.side_effect = lambda h, rel, hosts, how="": approved.add((h, rel, tuple(hosts)))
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
        self.server._load_job.return_value = {"id": "test-job", "playbook": "playbooks/test.yml", "kind": "linux",
                                              "status": "running", "targets": ["web"]}
        result = {"tasks": [{"hosts": {"web": {"state": "armed"}}}]}
        with patch.object(asm, "scratch", return_value=tempfile.mkdtemp(dir=root)), patch.object(
            asm, "run_playbook", return_value=(result, "", 0),
        ) as run:
            report = self.server.t_job({"id": "test-job", "action": "extend"})
            self.assertEqual(report, "web: armed")
            self.assertEqual(report.structured["action"], "extend")
            self.assertEqual(report.structured["actionOutcomes"], {"web": "armed"})
            self.assertEqual(run.call_args.args[0].inventory, str(frozen))

    def test_saved_decline_status_explains_why_confirmation_was_unavailable(self):
        self.server._load_job.return_value = {
            "id": "aabbccdd", "playbook": "playbooks/test.yml", "version": "approved", "targets": ["web"],
            "status": "declined", "error": "chat approval unsupported",
        }
        result = self.server.t_job({"id": "aabbccdd"})
        self.assertEqual(result.structured["reason"], "chat approval unsupported by this client connection")
        self.assertIn(result.structured["reason"], result)
        self.assertNotIn("the user declined", result)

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
        observations = (
            ({"state": "idle", "last": "reverted 2026-01-01T00:00:00Z other (timeout)"}, "not-confirmed"),
            ({"state": "idle", "last": "reverted 2026-01-01T00:00:00Z test-job (timeout)"}, "reverted-by-host"),
            ({"state": "idle", "last": "confirmed 2026-01-01T00:00:00Z test-job"}, "confirmed"),
            ({"state": "confirmed", "id": "test-job"}, "confirmed"),
        )
        for observation, expected in observations:
            result = {"tasks": [{"hosts": {"web": observation}}]}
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

    def test_linux_guard_requires_async_tasks_to_wait_for_completion(self):
        task = "- hosts: web\n  tasks:\n    - ansible.builtin.command: /usr/bin/true\n      async: 60\n      poll: %s\n"
        for value in ("0", "'0'", "'{{ interval }}'"):
            with self.subTest(poll=value):
                findings = asm.lint.lint_yaml_text(task % value, "playbooks/job.yml", fenced=True)
                self.assertTrue(any("positive poll interval" in item["rule"] for item in findings))
        self.assertEqual(asm.lint.lint_yaml_text(task % "5", "playbooks/job.yml", fenced=True), [])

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


class JobHistoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.server = asm.Server.__new__(asm.Server)
        self.server.cfg = SimpleNamespace(project=tmp.name, jobs=tmp.name, state=tmp.name,
                                          inventory=os.path.join(tmp.name, "inventory.yml"))
        self.server.jobs_lock = threading.Lock()
        self.server.approvals = Mock()
        self.server.approvals.count.return_value = 0
        self.server.audit = Mock()
        self.server.audit.tail.return_value = []
        for i in range(35):
            self.record(f"12312359{i:04x}", 100 + i)
        self.record("01010001ffff", 140)
        self.record("010100010000", 141)

    def record(self, jid, started, status="done"):
        (Path(self.server.cfg.jobs) / jid).mkdir()
        self.server._save_job(dict(id=jid, started=started, status=status, playbook="sample.yml", targets=["sample"]))

    def test_incomplete_or_damaged_records_do_not_hide_valid_jobs(self):
        for i, body in enumerate(["{", "[]", "{}", '{"started": null}']):
            directory = Path(self.server.cfg.jobs) / f"ffff000{i}"
            directory.mkdir()
            (directory / "job.json").write_text(body)
        for i, bad in enumerate([{"started": None}, {"started": 10**400}, {"pid": {}},
                                 {"results": {"sample": {}}}, {"targets": [None]}]):
            jid = f"eeee000{i}"
            self.record(jid, 200, "running")
            path = Path(self.server.cfg.jobs) / jid / "job.json"
            path.write_text(json.dumps({**json.loads(path.read_text()), **bad}))
        jobs = self.server.t_job({}).structured["jobs"]
        self.assertEqual(len(jobs), 15)
        self.assertEqual(jobs[0]["jobId"], "010100010000")
        self.assertIn("running jobs: none", self.server.t_status({}))

    def test_recent_jobs_use_start_times_before_limiting_the_list(self):
        result = self.server.t_job({"action": "list"})
        ids = [row["jobId"] for row in result.structured["jobs"]]
        self.assertEqual(len(ids), 15)
        self.assertEqual(ids[:2], ["010100010000", "01010001ffff"])
        self.assertEqual(ids, [line.split()[0] for line in result.splitlines()])

    def test_status_finds_active_jobs_behind_completed_runs(self):
        self.record("01010000abcd", 99, "running")
        self.assertIn("01010000abcd sample.yml on sample", self.server.t_status({}))


if __name__ == "__main__":
    unittest.main()
