"""Offline collection contract tests. Only the transport and guard command are synthetic."""

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

with patch.dict(os.environ, ANSIBLE_LOCAL_TEMP=tempfile.gettempdir()):
    from ansible.errors import AnsibleConnectionFailure
    from ansible.module_utils import basic
    from ansible.plugins.action import ActionBase

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[5]), *sys.path]):
    from ansible_collections.rollbacktimer.guard.plugins.action.confirm import (
        ActionModule,
    )
    from ansible_collections.rollbacktimer.guard.plugins.modules import (
        arm,
        confirm,
        extend,
        revert,
        status,
    )


class ModuleResult(Exception):
    pass


def finish(module, **data):
    raise ModuleResult(data)


def fail(module, **data):
    raise ModuleResult(dict(data, failed=True))


class CollectionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.sd = self.root / "state"
        self.command = Mock(side_effect=AssertionError("unexpected command"))
        transport = patch.object(basic.AnsibleModule, "run_command", self.command)
        transport.start()
        self.addCleanup(transport.stop)

    def invoke(self, plugin, check=False, **args):
        params = dict(
            state_dir=str(self.sd), _ansible_check_mode=check, _ansible_no_log=True
        )
        params.update(args)
        with (
            patch.object(basic, "_load_params", return_value=params),
            patch.object(basic.AnsibleModule, "exit_json", finish),
            patch.object(basic.AnsibleModule, "fail_json", fail),
            self.assertRaises(ModuleResult) as result,
        ):
            plugin.main()
        return result.exception.args[0]

    def reply(self, output, rc=0, stderr=""):
        self.command.side_effect = None
        self.command.return_value = (rc, output, stderr)

    def assert_command(self, *args):
        self.command.assert_called_once_with(
            ["/bin/sh", str(self.sd / "guard.sh"), *args],
            environ_update={"ANSIBLE_CONFIRMED_DIR": str(self.sd)},
        )


class GuardModuleTests(CollectionTests):
    """F1 guard preparation and F6 job extensions, status and recovery."""

    def test_arm_sends_snapshot_request_and_reports_timer_durability(self):
        def inspect_request(argv, environ_update):
            req = Path(argv[-1])
            self.assertEqual(req.parent, self.sd)
            self.assertEqual(
                {p.name: p.read_text() for p in req.iterdir()},
                {
                    "paths": f"{self.root}/web.conf\n",
                    "services": "web\nworker\n",
                    "firewall": "1\n",
                    "fence": "1\n",
                },
            )
            return (
                0,
                f"state=armed\nid=deploy\nbackend={backend}\ndeadline=2000000000\n",
                "",
            )

        self.command.side_effect = inspect_request
        for backend in ("systemd", "detached"):
            with self.subTest(backend=backend):
                self.command.reset_mock()
                result = self.invoke(
                    arm,
                    id="deploy",
                    window="3m",
                    services=["web", "worker"],
                    paths=[str(self.root / "etc/../web.conf")],
                    firewall=True,
                    fence=True,
                )
                self.assert_command(
                    "arm", "deploy", "180", self.command.call_args.args[0][-1]
                )
                self.assertTrue(result["armed"])
                self.assertEqual(result["window"], 180)
                self.assertEqual(result["deadline"], 2000000000)
                self.assertEqual(result["survives_reboot"], backend == "systemd")
                self.assertFalse(list(self.sd.glob("req.*")))

    def test_create_requires_one_path_and_no_other_rollback(self):
        pin = "f" * 64
        valid = dict(create_sha256=pin, fence=True, paths=["/etc/example.pem"])
        self.assertTrue(self.invoke(arm, **valid)["failed"])
        default = patch.object(arm.guard, "DEFAULT_DIR", str(self.sd))
        default.start()
        self.addCleanup(default.stop)
        for bad in (
            dict(fence=False),
            dict(paths=[]),
            dict(paths=[str(self.sd / "snap/req/paths")]),
            dict(paths=["/etc/a\rb"]),
            dict(paths=["/etc/a", "/etc/b"]),
            dict(create_sha256=pin.upper()),
            dict(firewall=True),
            dict(services=["service"]),
        ):
            self.assertTrue(self.invoke(arm, **{**valid, **bad})["failed"])
        self.assertFalse(self.sd.exists())

        def inspect(argv, environ_update):
            req = Path(argv[-1])
            self.assertFalse((req / "paths").exists())
            self.assertTrue(
                (req / "create").read_text().endswith(f" {pin} /etc/example.pem")
            )
            return 0, "state=armed\nid=current\nbackend=systemd", ""

        self.command.side_effect = inspect
        self.assertTrue(self.invoke(arm, **valid)["armed"])
        (self.sd / "armed").write_text("current 2000000000")
        script = self.sd / "guard.sh"
        script.write_text("original")
        self.assertTrue(self.invoke(arm, **valid)["failed"])
        self.assertEqual(script.read_text(), "original")

    def test_arm_refuses_invalid_requests_before_install(self):
        for args in (
            {"window": "4s"},
            {"services": ["web\nworker"]},
            {"paths": ["web.conf"]},
            {"paths": [str(self.root)]},
            {"paths": [str(self.sd / "guard.sh")]},
        ):
            with self.subTest(args=args):
                self.assertTrue(self.invoke(arm, **args)["failed"])
        self.assertFalse(self.sd.exists())
        self.command.assert_not_called()

    def test_arm_requires_both_success_and_armed_state_and_removes_request(self):
        for rc, state in ((0, "idle"), (2, "armed")):
            with self.subTest(rc=rc):
                self.reply(f"state={state}\nerror=schedule failed", rc)
                result = self.invoke(arm, id="deploy")
                self.assertTrue(result["failed"])
                self.assertIn("schedule failed", result["msg"])
                self.assertFalse(list(self.sd.glob("req.*")))

    def test_extend_targets_original_job_and_reports_refusal(self):
        self.assertTrue(self.invoke(extend, window="later")["failed"])
        self.reply("state=armed\nid=deploy\ndeadline=2000000000")
        result = self.invoke(extend, id="deploy", window="5m")
        self.assert_command("extend", "300", "deploy")
        self.assertTrue(result["changed"])
        self.assertEqual(result["deadline"], 2000000000)
        self.reply("", 1, "wrong id\n")
        result = self.invoke(extend, id="older", window=300)
        self.assertTrue(result["failed"])
        self.assertEqual(result["msg"], "wrong id")

    def test_check_mode_does_not_install_or_mutate_guard(self):
        self.assertFalse(self.invoke(arm, check=True)["armed"])
        self.assertTrue(self.invoke(extend, check=True, window=90)["changed"])
        self.assertTrue(self.invoke(confirm, check=True)["skipped"])
        self.assertFalse(self.invoke(revert, check=True)["changed"])
        self.assertFalse(self.sd.exists())
        self.sd.mkdir()
        (self.sd / "reverting").write_text("deploy 2000000000")
        self.assertTrue(self.invoke(revert, check=True)["changed"])
        self.assertEqual(self.invoke(status)["state"], "reverting")
        self.command.assert_not_called()

    def test_revert_replay_is_unchanged(self):
        self.reply("state=idle\nlast=reverted 2030-01-01T00:00:00Z deploy")
        result = self.invoke(revert, id="deploy", why="\n")
        self.assert_command("revert", "manual", "deploy")
        self.assertFalse(result["changed"])
        self.assertIn("deploy", result["last"])


class ConfirmationTests(CollectionTests):
    """F1 confirmation over a fresh connection and F6 recovery outcomes."""

    def setUp(self):
        super().setUp()
        arm.guard.install(None, str(self.sd))
        (self.sd / "armed").write_text("deploy 2000000000")
        (self.sd / "backend").write_text("systemd")
        self.events = []
        self.probes = []
        self.responses = {"ping": {"ping": "pong"}}
        self.action = object.__new__(ActionModule)
        self.action._connection = Mock()
        self.action._connection.reset.side_effect = lambda: self.events.append("reset")
        self.action._display = Mock()
        self.action._execute_module = self.execute_module

    def execute_module(self, module_name, module_args, task_vars):
        namespace, name = module_name.rsplit(".", 1)
        self.events.append(name)
        if namespace == "rollbacktimer.guard":
            self.assertEqual(module_args["state_dir"], str(self.sd))
            return self.invoke(
                {"status": status, "confirm": confirm, "revert": revert}[name],
                **module_args,
            )
        self.assertEqual(namespace, "ansible.builtin")
        self.probes.append(module_args)
        response = self.responses[name]
        if isinstance(response, Exception):
            raise response
        return response

    def run_action(self, check=False, **args):
        self.action._task = Mock(
            args=dict(state_dir=str(self.sd), **args), check_mode=check
        )
        with patch.object(ActionBase, "run", return_value={}):
            return self.action.run(task_vars={})

    def test_checks_follow_reset_and_only_then_confirm_observed_id(self):
        self.responses.update(
            command={"rc": 0},
            wait_for=dict(state="started", port=54321),
            uri={"status": 204},
        )
        self.reply(
            "state=confirmed\nid=deploy\nlast=confirmed 2030-01-01T00:00:00Z deploy"
        )
        checks = [
            "ssh",
            "service:web",
            "port:54321",
            "url:https://web.invalid/health",
            "test -s ready",
        ]
        result = self.run_action(checks=checks)
        self.assertEqual(
            self.events,
            [
                "status",
                "reset",
                "ping",
                "command",
                "wait_for",
                "uri",
                "command",
                "confirm",
            ],
            "reset before probes",
        )
        service, port, url, command = self.probes[1:]
        self.assertIn("is-active --quiet web", service["_raw_params"])
        self.assertEqual(port["port"], 54321)
        self.assertEqual(url["url"], "https://web.invalid/health")
        self.assertEqual(url["status_code"], list(range(200, 300)))
        self.assertEqual(command["_raw_params"], "test -s ready")
        self.assert_command("confirm", "deploy")
        self.assertTrue(result["confirmed"])
        self.assertEqual(
            [c["check"] for c in result["checks"] if c["ok"]],
            ["probe %d" % n for n in range(1, 6)],
        )

    def test_port_requires_started_receipt_for_requested_port(self):
        self.reply("state=confirmed\nid=deploy")
        for response in (
            {},
            dict(port=1),
            dict(state="started"),
            dict(state="stopped", port=1),
            dict(state="started", port=2),
            dict(state="started", port=True),
            dict(state="started", port="1"),
            dict(state="started", port=1, skipped=True),
        ):
            self.responses["wait_for"] = response
            result = self.run_action(checks="port:1", revert_on_failure=False)
            self.assertTrue(result.get("failed"), "accepted invalid port receipt")
            self.assertFalse(result["confirmed"])
        self.command.assert_not_called()

    def test_transitions_require_changed_and_matching_history(self):
        for state in ("confirmed", "reverted"):
            probe = dict(rc=0 if state == "confirmed" else 1)
            valid = dict(id="deploy", state=state, changed=True)
            note = f"{state} 2030-01-01T00:00:00Z deploy"
            if state == "reverted":
                note += " (check failed: probe 1)"
            for receipt in (
                dict(id="deploy", state=state),
                dict(valid, changed=False),
                dict(valid, changed=1),
                dict(valid, last=None),
                dict(valid, last=note.replace("deploy", "other")),
                dict(valid, last=note.replace(state, "revert-failed")),
                dict(valid, last=note + " PRIVATE"),
                dict(valid, last=f"{state} 2030-01-01T00:00:00Z deploy (timeout)"),
            ):
                self.action._module = Mock(
                    side_effect=[
                        dict(state="armed", id="deploy"),
                        dict(ping="pong"),
                        probe,
                        receipt,
                    ]
                )
                result = self.run_action(checks="test -s ready")
                self.assertEqual(
                    result.get("state"), "unknown", "accepted conflicting transition"
                )
                self.assertFalse(result["confirmed"])
                self.assertFalse(result.get("reverted"))
                self.assertNotIn("PRIVATE", str(result))

    def test_preview_and_wrong_job_never_reset_or_confirm(self):
        self.assertTrue(self.run_action(check=True)["skipped"])
        self.reply("error=wrong job", rc=3)
        self.assertTrue(self.run_action(id="older")["failed"])
        self.assertEqual(self.events, ["status"], "wrong job touched device")
        self.command.assert_not_called()

    def test_replay_needs_matching_confirmed_receipt(self):
        (self.sd / "armed").unlink()
        for outcome, job in (
            ("confirmed", "deploy"),
            ("confirmed", "deploy2"),
            ("reverted", "deploy"),
        ):
            with self.subTest(outcome=outcome, job=job):
                (self.sd / "last").write_text(f"{outcome} 2030-01-01T00:00:00Z {job}")
                result = self.run_action(id="deploy")
                if outcome == "confirmed" and job == "deploy":
                    self.assertFalse(result["changed"])
                    self.assertEqual(result["state"], "confirmed")
                else:
                    self.assertTrue(result["failed"])
        self.assertEqual(self.events, ["status"] * 3)
        self.command.assert_not_called()

    def assert_pending_attempt(self, result):
        self.assertTrue(result["failed"])
        self.assertFalse(result["confirmed"])
        self.assertFalse(result.get("reverted"))
        self.assertEqual(result["deadline_iso"], "2033-05-18T03:33:20Z")
        self.assertIn(
            "Rollback attempt for change deploy was scheduled for 2033-05-18T03:33:20Z.",
            result["msg"],
        )
        self.assertIn("Verify recovery independently.", result["msg"])

    def test_connection_loss_leaves_timer_in_charge(self):
        for failure in ("reset", "timeout", "unreachable"):
            with self.subTest(failure=failure):
                self.events.clear()
                if failure == "reset":
                    self.action._connection.reset.side_effect = OSError("reset failed")
                else:
                    self.action._connection.reset.side_effect = (
                        lambda: self.events.append("reset")
                    )
                    self.responses["ping"] = (
                        AnsibleConnectionFailure("timeout")
                        if failure == "timeout"
                        else {"unreachable": True}
                    )
                result = self.run_action()
                self.assert_pending_attempt(result)
                reason = {
                    "reset": "reset",
                    "timeout": "AnsibleConnectionFailure",
                    "unreachable": "did not answer",
                }
                self.assertIn(reason[failure], result["msg"])
                self.assertEqual(
                    self.events,
                    ["status"] if failure == "reset" else ["status", "reset", "ping"],
                )
        self.command.assert_not_called()

    def test_existing_connection_is_not_described_as_fresh(self):
        self.responses["ping"] = {"unreachable": True}
        result = self.run_action(fresh_connection=False)
        self.assert_pending_attempt(result)
        self.assertNotIn("fresh", result["msg"])
        self.assertEqual(self.events, ["status", "ping"])
        self.command.assert_not_called()

    def test_failed_probe_distinguishes_restored_retry_and_unknown(self):
        self.responses["uri"] = {"status": 503, "failed": True}
        for state, rc, message in (
            ("reverted", 0, "reverted now"),
            ("revert-failed", 7, "retry"),
            ("idle", 0, "could not be verified"),
        ):
            with self.subTest(state=state):
                self.events.clear()
                self.command.reset_mock()
                self.reply(f"state={state}\nid=deploy", rc)
                result = self.run_action(checks="url:https://web.invalid/health")
                self.assert_command("revert", "check failed: probe 1", "deploy")
                self.assertEqual(
                    self.events, ["status", "reset", "ping", "uri", "revert"]
                )
                self.assertTrue(result["failed"])
                self.assertFalse(result["confirmed"])
                self.assertEqual(result["reverted"], state == "reverted")
                self.assertIn(message, result["msg"])

    def test_automatic_revert_rejects_conflicting_receipts(self):
        for receipt in (
            {},
            dict(id="other"),
            dict(id="deploy", failed=True),
            dict(id="deploy", unreachable=True),
            dict(id="deploy", skipped=True),
            dict(id="deploy", rc=1),
            dict(id="deploy", confirmed=True),
            dict(id="deploy", reverted=False),
        ):
            self.action._module = Mock(
                side_effect=[
                    dict(state="armed", id="deploy"),
                    dict(ping="pong"),
                    dict(rc=1, msg="PRIVATE"),
                    dict(state="reverted", changed=True, msg="PRIVATE", **receipt),
                ]
            )
            result = self.run_action(checks="echo PRIVATE")
            self.assertFalse(result["reverted"], "accepted unbound automatic revert")
            self.assertEqual(result["state"], "unknown")
            self.assertNotIn("PRIVATE", str(result))
            self.assertNotIn("PRIVATE", str(self.action._module.call_args))

    def test_probe_results_do_not_echo_inputs_or_history(self):
        self.responses["ping"] = dict(failed=True, msg="PRIVATE")
        self.assertNotIn("PRIVATE", str(self.run_action()))
        self.responses.update(
            ping=dict(ping="pong"), uri=dict(status=204), command=dict(rc=0)
        )
        self.reply(
            "state=confirmed\nid=deploy\nlast=confirmed 2030-01-01T00:00:00Z deploy "
        )
        result = self.run_action(
            checks=[
                "service:PRIVATE",
                "url:https://example.invalid/PRIVATE",
                "echo PRIVATE",
            ]
        )
        self.assertTrue(result["confirmed"])
        self.assertNotIn("PRIVATE", str(result))
        self.responses["uri"] = dict(unreachable=True, msg="PRIVATE")
        self.command.side_effect = AnsibleConnectionFailure("PRIVATE")
        result = self.run_action(checks="url:https://example.invalid/PRIVATE")
        self.assertNotIn("PRIVATE", str(result))
        self.assertEqual(result["state"], "unknown")

    def test_old_history_cannot_override_pending_recovery(self):
        (self.sd / "armed").unlink()
        last = self.sd / "last"
        last.write_text("confirmed 2030-01-01T00:00:00Z other deploy PRIVATE")
        result = self.run_action(id="deploy")
        self.assertTrue(result["failed"])
        self.assertNotIn("PRIVATE", str(result))
        last.write_text("confirmed 2030-01-01T00:00:00Z deploy")
        (self.sd / "reverting").write_text("deploy")
        self.assertTrue(self.run_action(id="deploy")["failed"])
        self.command.assert_not_called()

    def test_probe_timeout_with_deferred_rollback_never_confirms(self):
        self.responses["command"] = AnsibleConnectionFailure("timeout")
        result = self.run_action(checks="test -s ready", revert_on_failure=False)
        self.assert_pending_attempt(result)
        self.assertIn("check probe 1 failed", result["msg"])
        self.assertIn("timeout", result["checks"][0]["detail"])
        self.command.assert_not_called()

    def test_lost_race_after_successful_probe_is_not_confirmation(self):
        for output, rc in (("state=idle", 0), ("error=expired", 1)):
            with self.subTest(output=output):
                self.reply(output, rc)
                result = self.run_action(id="deploy")
                self.assertTrue(result["failed"])
                self.assertFalse(result["confirmed"])
