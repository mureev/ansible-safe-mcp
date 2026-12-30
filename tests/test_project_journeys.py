"""Offline server journeys with disposable project files and simulated transport."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import yaml
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm

PLAY = "playbooks/site.yml"
SITE = """- hosts: web
  gather_facts: false
  vars:
    asm_params:
      workers: {type: int, min: 1, max: 8}
      tier: {type: choice, values: [blue, green], default: blue}
      enabled: {type: bool, required: false}
      label: {type: str, pattern: '^.+$'}
  tasks:
    - name: configure
      ansible.builtin.copy:
        dest: /etc/nginx/site.conf
        content: "workers {{ workers }};"
      tags: [config]
"""
PARAMS = dict(workers=4, label="demo")
KINDS = dict(
    web="linux",
    spare="linux",
    edge="routeros",
    laptop="macos",
    desk="windows",
    wifi="openwrt",
)


def task(action, hosts, name="configure"):
    return dict(name=name, action="ansible.builtin." + action, hosts=hosts)


class Project(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        self.project = home / "project"
        env = dict(
            PATH=os.environ["PATH"],
            HOME=str(home),
            ASM_PROJECT=str(self.project),
            ASM_STATE=str(home / "state"),
            ASM_APPROVAL_KEYFILE=str(home / "test.key"),
            GIT_CONFIG_NOSYSTEM="1",
        )
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict(os.environ, env, clear=True))
        subprocess.run(["git", "init", "-q"], cwd=home, check=True, capture_output=True)
        self.server = asm.Server()
        hosts = {
            name: dict(
                asm_kind=kind,
                asm_look_user="observer",
                asm_change_user="operator",
                ansible_host=name + ".invalid",
            )
            for name, kind in KINDS.items()
        }
        asm.save_inventory(
            self.server.cfg,
            {
                "all": {
                    "hosts": hosts,
                    "children": {"pool": {"hosts": {"web": {}, "spare": {}}}},
                }
            },
        )
        self.run_play = self.stack.enter_context(
            patch.object(asm, "run_playbook", autospec=True)
        )
        self.ssh = self.stack.enter_context(
            patch.object(asm.routeros, "ssh_exec", autospec=True)
        )
        self.router = self.stack.enter_context(
            patch.object(asm.routeros, "run_command", autospec=True)
        )
        self.win = self.stack.enter_context(
            patch.object(asm.windows, "win_exec", autospec=True)
        )
        self.ask = self.stack.enter_context(patch.object(asm, "ask", autospec=True))

    def write(self, path, content):
        return self.server.t_playbook(dict(action="write", path=path, content=content))


class EditProject(Project):
    """F4. Edit files in an owner-managed repository."""

    def test_write_lint_repair_and_delete(self):
        edit = self.server.t_playbook
        bad = SITE.replace("gather_facts: false", "connection: local")
        self.assertIn("Lint REFUSES", self.write(PLAY, bad))
        self.assertIn("Lint REFUSES", edit(dict(action="lint", path=PLAY)))
        with self.assertRaisesRegex(asm.ToolError, "Lint refuses"):
            self.server.t_plan(dict(playbook=PLAY, params=PARAMS))
        self.run_play.assert_not_called()
        result = self.write(PLAY, SITE)
        self.assertIn("Syntax: ok", result)
        self.assertIn("workers (int)", result)
        self.assertEqual(edit(dict(action="read", path=PLAY)), SITE)
        self.assertIn(PLAY, edit({}))
        self.assertIn("Deleted", edit(dict(action="delete", path=PLAY)))
        self.assertNotIn(PLAY, edit({}))
        with self.assertRaisesRegex(asm.ToolError, "no such file"):
            edit(dict(action="delete", path=PLAY))

    def test_reject_bad_paths_and_script_before_replacing_file(self):
        for path in (
            "../outside",
            "/etc/hosts",
            "playbooks/ansible.cfg",
            "checks/linux/status.ps1",
        ):
            with self.subTest(path=path), self.assertRaises(asm.ToolError):
                self.write(path, "test")
        path = "checks/routeros/state.rsc"
        good = "## Interfaces\n/interface print"
        self.write(path, good)
        for text in (
            "\0",
            "/interface print",
            "## Missing",
            "## Dump\n/export",
            "## Dump [raw]\n/export\n/interface print",
        ):
            with self.subTest(text=text), self.assertRaises(asm.ToolError):
                self.write(path, text)
            self.assertEqual((self.project / path).read_text(), good)


class PlanAndHands(Project):
    """F1. Review the exact run before any guarded work starts."""

    def setUp(self):
        super().setUp()
        (self.project / PLAY).write_text(SITE)
        self.targets = self.stack.enter_context(
            patch.object(asm, "list_targets", return_value=["web"])
        )

    def plan(self, **args):
        return self.server.t_plan({"playbook": PLAY, "params": PARAMS, **args})

    def test_signed_approval_reuse_and_chat_boundaries(self):
        cfg = self.server.cfg
        cfg.ask_in_chat = Mock()
        cfg.chat_policy = str(self.project.parent / "fresh.json")
        self.ask.return_value = (False, "chat approval declined")
        request = dict(playbook=PLAY, params=PARAMS, wait_s=5)
        changed = dict(request, params=dict(PARAMS, workers=5))
        with patch.object(asm.Server, "_plan", return_value={}):
            first = self.plan().structured
            second = self.plan(params=changed["params"]).structured
            shorter = self.plan(window="5m").structured
        self.assertEqual(shorter["windowSeconds"], 300)
        self.assertEqual(first["version"], shorter["version"])
        self.assertNotEqual(first["planId"], shorter["planId"])
        self.assertEqual(first["version"], second["version"])
        self.assertNotEqual(first["planId"], second["planId"])
        self.server.approvals.add(first["version"], PLAY, ["web"], "dialog")
        self.server.approvals = asm.Approvals(cfg)
        record = Path(self.server.approvals.path).read_bytes()

        with patch.object(
            asm.Server, "_plan", side_effect=asm.ToolError("fixture stop")
        ) as preview:
            for args in (request, changed, dict(request, window="5m")):
                self.assertIn("fixture stop", self.server.t_apply(args))
            self.ask.assert_not_called()
            self.assertEqual(preview.call_count, 3)
            self.assertEqual(
                [call.args[2]["workers"] for call in preview.call_args_list], [4, 5, 4]
            )

            with self.assertRaisesRegex(asm.ToolError, "nothing ran"):
                self.server.t_apply(dict(request, paths=["/etc/nginx"]))
            self.ask.assert_called_once()
            self.ask.reset_mock()
            policy = Path(cfg.chat_policy)
            review = asm.approval_scope.apply_review_id(
                first["version"], dict(PARAMS, tier="blue"), first["windowSeconds"]
            )
            digest = asm.approval_scope.apply_digest(cfg.project, review)
            policy.write_text(json.dumps({"digests": [digest]}))
            policy.chmod(0o600)
            with self.assertRaisesRegex(asm.ToolError, "nothing ran"):
                self.server.t_apply(request)
            self.ask.assert_called_once()
            self.assertEqual(preview.call_count, 3)
        self.assertEqual(Path(self.server.approvals.path).read_bytes(), record)
        self.run_play.assert_not_called()

    def test_background_collision_never_reuses_or_repeats_work(self):
        old = Path(self.server.cfg.jobs, "01010000abcd")
        old.mkdir()
        marker = old / "job.json"
        marker.write_text("original")
        work = Mock(return_value="complete")
        with patch.object(asm, "_job_candidate", return_value=old.name) as candidate:
            with self.assertRaisesRegex(asm.ToolError, "unique job ID"):
                self.server._background("read", "query", work, {}, "waiting")
            self.assertEqual(candidate.call_count, 8)
            work.assert_not_called()
        with patch.object(
            asm, "_job_candidate", side_effect=[old.name, "01010000abce"]
        ):
            self.assertEqual(
                self.server._background("read", "query", work, {}, "waiting"),
                "complete",
            )
        work.assert_called_once_with()
        self.assertEqual(marker.read_text(), "original")

    def test_job_directory_permission_failure_is_not_a_collision(self):
        with (
            patch.object(asm, "_job_candidate") as candidate,
            patch.object(asm.os, "mkdir", side_effect=PermissionError) as mkdir,
            patch.object(asm.os, "makedirs"),
        ):
            candidate.return_value = "01010000abcd"
            with self.assertRaises(PermissionError):
                asm.reserve_job(self.server.cfg.jobs)
            mkdir.assert_called_once()
            candidate.assert_called_once()

    def test_review_and_replay_bind_values_to_plan_id(self):
        def preview(cfg, path, vf, **options):
            self.assertNotEqual(Path(path), self.project / PLAY)
            self.assertEqual(Path(path).read_text(), SITE)
            values = Path(vf).read_text()
            self.assertIn("asm_change_user", values)
            self.assertIn('tier: !unsafe "blue"', values)
            self.assertIn('label: !unsafe "demo"', values)
            self.assertIn("workers: 4", values)
            self.assertTrue(options["check"])
            self.assertEqual(options["extra"], ["--tags", "config"])
            result = dict(
                status="changed",
                args=dict(dest="/etc/nginx/site.conf"),
                diff=dict(
                    before="workers 1;",
                    after="workers 4;",
                    after_header="/tmp/controller",
                ),
            )
            return dict(tasks=[task("copy", dict(web=result))]), "", 0

        self.run_play.side_effect = preview
        review = self.plan(tags="config")
        self.assertIn("+workers 4;", review)
        self.assertIn("snapshot: /etc/nginx/site.conf", review)
        self.assertIn("restarted on revert: nginx", review)
        self.assertNotIn("/tmp/controller", review.split("snapshot:")[-1])
        summary = review.structured
        self.assertEqual(summary["outcomes"], {"web": "changes"})
        self.assertEqual(
            self.plan(tags="config").structured["planId"], summary["planId"]
        )
        job = self.server.t_job(dict(id=summary["jobId"]))
        self.assertEqual(job.structured, summary)
        for delta in (
            dict(params=dict(PARAMS, workers=5)),
            dict(checks=["service:nginx"]),
            dict(paths=["/etc/nginx"]),
            dict(window="5m"),
        ):
            with (
                self.subTest(delta=delta),
                self.assertRaisesRegex(asm.ToolError, "Plan ID"),
            ):
                request = dict(
                    playbook=PLAY,
                    params=PARAMS,
                    tags="config",
                    plan_id=summary["planId"],
                )
                self.server.t_apply({**request, **delta})
        self.ask.assert_not_called()
        self.assertEqual(self.run_play.call_count, 2)
        self.assertFalse(Path(self.run_play.call_args.args[1]).exists())

    def test_invalid_inputs_never_reach_dry_run(self):
        for params in (
            ["demo"],
            {},
            dict(PARAMS, workers=True),
            dict(PARAMS, workers=9),
            dict(PARAMS, tier="red"),
            dict(PARAMS, extra=5),
            dict(PARAMS, enabled=1),
            dict(PARAMS, label="{{ workers }}"),
        ):
            with (
                self.subTest(params=params),
                self.assertRaisesRegex(asm.ToolError, "param"),
            ):
                self.plan(params=params)
        for args in (
            dict(skip_tags=["always"]),
            dict(tags="bad tag"),
            dict(checks="ssh"),
            dict(limit="localhost"),
            dict(paths=["relative"]),
            dict(services=["bad name"]),
        ):
            with self.subTest(args=args), self.assertRaises(asm.ToolError):
                self.plan(**args)
        self.run_play.assert_not_called()

    def test_partial_results_remain_distinct_from_no_changes(self):
        (self.project / PLAY).write_text(SITE.replace("hosts: web", "hosts: pool"))
        self.targets.return_value = ["web", "spare"]
        for status in ("failed", "unreachable"):
            hosts = dict(
                web=dict(status="ok"), spare=dict(status=status, msg="connection lost")
            )
            self.run_play.return_value = dict(tasks=[task("copy", hosts)]), "", 2
            review = self.plan()
            self.assertEqual(
                review.structured["outcomes"], dict(web="no-changes", spare=status)
            )
            self.assertIn("connection lost", review)
            self.assertIn("dry run", review.structured["reason"])
        self.run_play.return_value = None, "timed out", -1
        with self.assertRaisesRegex(asm.ToolError, "timed out"):
            self.plan()
        self.assertEqual(self.run_play.call_count, 3)
        self.assertEqual(list((Path(self.server.cfg.state) / "tmp").iterdir()), [])

    def test_snapshot_and_warning_text(self):
        def change(action, **fields):
            return task(action, dict(web=dict(status="changed", **fields)))

        tasks = [
            change(
                "file",
                args=dict(path="/srv/tree", state="directory"),
                diff=dict(before=dict(state="directory"), after=dict(mode="0750")),
            ),
            change(
                "copy",
                items=[
                    dict(
                        changed=True, args=dict(dest="/etc/systemd/system/site.service")
                    ),
                    dict(changed=False, args=dict(dest="/etc/unused")),
                ],
            ),
            change("cron", args=dict(cron_file="site")),
            change("apt"),
            change("iptables"),
            task("command", dict(web=dict(status="skipped"))),
        ]
        self.run_play.return_value = dict(tasks=tasks), "", 0
        report = self.plan()
        self.assertIn(
            "snapshot: /etc/cron.d/site, /etc/systemd/system/site.service", report
        )
        self.assertNotIn("/srv/tree", report)
        self.assertNotIn("/etc/unused", report)
        for warning in (
            "restarted on revert: site.service",
            "firewall:",
            "package changes:",
            "command/shell",
        ):
            self.assertIn(warning, report)

    def test_raw_previews_show_platform_limits_without_running_commands(self):
        for host, command, note in [
            ("edge", "/interface print", "Safe Mode"),
            ("wifi", "uci show", "reboot"),
            ("laptop", "date", "launchd"),
            ("desk", "Get-Date", "SYSTEM"),
        ]:
            with self.subTest(host=host):
                self.targets.return_value = [host]
                (self.project / PLAY).write_text(
                    f"- hosts: {host}\n  tasks:\n    - raw: {command}\n"
                )
                result = self.plan(params={})
                self.assertIn(command, result)
                self.assertIn(note, result)
                self.assertEqual(result.structured["targets"], [host])
        self.run_play.assert_not_called()
        self.ssh.assert_not_called()
        self.router.assert_not_called()
        self.win.assert_not_called()

    def test_hands_draft_then_declined_apply(self):
        request = dict(
            hosts="web", steps=["false", "touch /tmp/site"], why="Create marker"
        )
        draft = self.server.t_hands(request)
        self.assertIn("did not run", draft)
        (path,) = (self.project / "oneoffs").glob("*.yml")
        body = path.read_text()
        self.assertIn('ansible.builtin.shell: !unsafe " false"', body)
        self.assertIn('ansible.builtin.shell: !unsafe "touch /tmp/site"', body)
        self.ask.assert_not_called()
        self.server.cfg.ask_in_chat = self.ask
        self.ask.return_value = False, "declined"
        with self.assertRaisesRegex(asm.ToolError, "nothing ran"):
            self.server.t_hands(
                dict(request, paths=["/tmp/site"], checks=["service:site"])
            )
        self.ask.assert_called_once()
        self.assertIn("/tmp/site", self.ask.call_args.args[2])
        self.assertIn("service:site", self.ask.call_args.args[2])
        self.run_play.assert_not_called()
        self.assertEqual(self.server.t_job({}).structured["jobs"], [])

    def test_hands_replay_requires_approval_and_successful_preview(self):
        request = dict(
            hosts="web",
            steps=["touch /tmp/site"],
            why="Create marker",
            paths=["/tmp/site"],
            checks=["service:site"],
        )
        self.ask.return_value = True, "approver"
        self.run_play.side_effect = [
            (dict(tasks=[task("shell", dict(web=dict(status="skipped")))]), "", 0),
            (
                dict(
                    tasks=[
                        task(
                            "shell",
                            dict(web=dict(status="failed", msg="no permission")),
                        )
                    ]
                ),
                "",
                2,
            ),
        ]

        def launch(cmd, **kwargs):
            wrapper = Path(cmd[1]).read_text()
            self.assertLess(
                wrapper.index("guard.arm"), wrapper.index("import_playbook")
            )
            self.assertLess(
                wrapper.index("import_playbook"), wrapper.index("guard.confirm")
            )
            self.assertIn("service:site", wrapper)
            self.assertIn("/tmp/site", Path(cmd[3][1:]).read_text())
            events = [
                dict(
                    action="rollbacktimer.guard.arm",
                    hosts=dict(web=dict(status="changed")),
                ),
                task("shell", dict(web=dict(status="changed"))),
                dict(
                    action="rollbacktimer.guard.confirm",
                    hosts=dict(
                        web=dict(
                            status="changed",
                            changed=True,
                            confirmed=True,
                            state="confirmed",
                            id=yaml.load(wrapper, Loader=yaml.BaseLoader)[-1]["tasks"][
                                0
                            ]["rollbacktimer.guard.confirm"]["id"],
                        )
                    ),
                ),
            ]
            kwargs["stdout"].write("ASM_JSON:" + json.dumps(dict(tasks=events)))
            return Mock(returncode=0)

        # Finish each worker before inspecting persisted results or removing the project.
        with (
            patch.object(asm.threading.Thread, "start", asm.threading.Thread.run),
            patch.object(subprocess, "Popen", side_effect=launch) as process,
        ):
            self.server.t_hands(request)
            (first,) = self.server.t_job({}).structured["jobs"]
            self.assertEqual(first.get("outcomes"), {"web": "confirmed"}, first)
            self.server.t_hands(request)
            (second,) = [
                j
                for j in self.server.t_job({}).structured["jobs"]
                if j["jobId"] != first["jobId"]
            ]
            self.assertEqual(second["status"], "failed")
            self.assertIn("no permission", second["reason"])
            process.assert_called_once()
        self.assertEqual(self.ask.call_count, 2)
        self.assertFalse(self.server.host_locks)

    def test_malformed_hands_leaves_no_draft(self):
        for args in (
            dict(why=" "),
            dict(steps=[]),
            dict(steps=["true"] * 41),
            dict(hosts="localhost"),
        ):
            with self.subTest(args=args), self.assertRaises(asm.ToolError):
                self.server.t_hands(
                    {"hosts": "web", "why": "demo", "steps": ["true"], **args}
                )
        self.assertEqual(list((self.project / "oneoffs").iterdir()), [])


class Read(Project):
    """F3. Read through the intended account and mask untrusted output."""

    def test_logs_bound_and_quote_filters_and_show_errors(self):
        def read(cfg, pb, vf, **kwargs):
            self.assertIn("asm_look_user", Path(vf).read_text())
            body = Path(pb).read_text()
            self.assertIn("!unsafe", body)
            self.assertIn("grep -i -- 'notice; echo'", body)
            self.assertIn("tail -n 2000", body)
            self.assertNotIn("become:", body)
            result = dict(
                status="failed",
                stdout="password=demoHidden",
                stderr="timeout",
                rc=2,
                msg="retry",
            )
            return dict(tasks=[task("shell", dict(web=result))]), "", 2

        self.run_play.side_effect = read
        result = self.server.t_look(
            dict(
                hosts="pool:!spare",
                read="logs",
                unit="site",
                lines=9999,
                grep="notice; echo",
            )
        )
        self.assertNotIn("demoHidden", result)
        self.assertIn("[stderr] timeout", result)
        self.assertIn("[exit 2]", result)
        self.assertIn("[failed] retry", result)
        self.run_play.assert_called_once()

    def test_mixed_reads_report_per_host_failure(self):
        self.ssh.return_value = 0, "online"
        self.win.return_value = 2, "missing"
        self.router.return_value = False, "unavailable"
        text = self.server.t_look(dict(hosts="all:!pool", command="status"))
        self.assertIn("== laptop\nonline", text)
        self.assertIn("== wifi\nonline", text)
        self.assertIn("== desk\nmissing\n[exit 2]", text)
        self.assertIn("== edge\nunavailable\n[failed]", text)
        for transport in (self.ssh, self.win, self.router):
            for call in transport.call_args_list:
                self.assertEqual(call.args[1], "observer")
                self.assertEqual(call.args[3], "status")
        self.run_play.assert_not_called()

    def test_script_approval_reuse_stops_when_library_changes(self):
        self.write("checks/linux/state.sh", "report")
        lib = "checks/linux/_lib.sh"
        self.write(lib, "report() { date; }")
        self.ask.side_effect = [(True, "dialog"), (False, "declined")]
        self.ssh.side_effect = [(0, "online"), TimeoutError("no reply: private-marker")]
        request = dict(hosts="web", check="state")
        self.assertIn("online", self.server.t_look(request))
        self.assertEqual(self.ssh.call_args.args[1], "operator")
        self.assertEqual(
            self.ssh.call_args.kwargs["stdin"], "report() { date; }\nreport"
        )
        failure = self.server.t_look(request)
        self.assertIn("check failed: TimeoutError", failure)
        self.assertNotIn("private-marker", failure)
        self.ask.assert_called_once()
        self.write(lib, "report() { uptime; }")
        self.assertIn("not run", self.server.t_look(request))
        self.assertEqual(self.ask.call_count, 2)
        self.assertEqual(self.ssh.call_count, 2)

    def test_router_blocks_keep_tail_and_preserve_timeout(self):
        self.write(
            "checks/routeros/state.rsc",
            "## Routes [tail=1]\n#> list\n/ip route print\n## Config [raw]\n/export",
        )
        self.ask.return_value = True, "approver"
        self.router.side_effect = [(True, "== list\nold\nnew"), (False, "timed out")]
        result = self.server.t_look(dict(hosts="edge", check="state", timeout=200))
        self.assertIn("### Routes\nnew", result)
        self.assertNotIn("old", result)
        self.assertIn("### Config: timed out", result)
        self.assertEqual(self.router.call_args.args[3], "/export")
        self.assertEqual(self.router.call_args.kwargs["timeout"], 120)

    def test_bad_reads_fail_before_transport(self):
        for args in (
            dict(read="unknown"),
            dict(command="date", read="logs"),
            dict(read="logs", unit="site; date"),
            dict(command="x" * 4001),
        ):
            with self.subTest(args=args), self.assertRaises(asm.ToolError):
                self.server.t_look(dict(hosts="web", **args))
        self.run_play.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
