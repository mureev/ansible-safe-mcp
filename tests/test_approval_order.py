"""Apply asks before remote work and arms the guard only after a successful dry run."""

from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import json
import os
import shlex
import shutil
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
    def test_selected_attempt_reads_one_record_but_observer_checks_all(self):
        with tempfile.TemporaryDirectory() as root:
            attempt = "123456789abc"
            selected = Path(root, attempt)
            selected.mkdir()
            other = Path(root, "000000000001")
            other.mkdir()
            summary = dict(
                playbook="sample",
                targets=["web"],
                version="v",
                planId="p",
                windowSeconds=60,
                outcomes={"web": "changes"},
            )
            record = dict(
                id=attempt,
                type="plan",
                status="done",
                targets=[],
                checked_exit=True,
                plan_summary=summary,
            )
            path = selected / "job.json"
            path.write_text(json.dumps(record))

            def check():
                asm.require_plan_attempt(
                    root, attempt, "p", "sample", ["web"], "linux", "v", 60
                )

            with (
                patch.object(os, "listdir", side_effect=AssertionError("history scan")),
                patch.object(json, "load", wraps=json.load) as read,
            ):
                check()
                read.assert_called_once()
            with self.assertRaisesRegex(asm.ToolError, other.name):
                asm.require_quiescent_history(root, None)

            for text in (
                json.dumps(dict(record, id=other.name)),
                '{"id":"wrong",' + json.dumps(record)[1:],
            ):
                path.write_text(text)
                with self.assertRaisesRegex(asm.ToolError, "missing or incomplete"):
                    check()
            path.write_text(json.dumps(record))
            source = other / "job.json"
            path.rename(source)
            path.symlink_to(source)
            with self.assertRaisesRegex(asm.ToolError, "missing or incomplete"):
                check()
            path.unlink()
            path.mkdir()
            with patch.object(os, "close", wraps=os.close) as close:
                with self.assertRaisesRegex(asm.ToolError, "missing or incomplete"):
                    check()
                self.assertEqual(close.call_count, 2)
            path.rmdir()
            selected.rmdir()
            selected.symlink_to(other)
            with self.assertRaisesRegex(asm.ToolError, "missing or incomplete"):
                check()

    def test_router_writer_stops_group_before_undo(self):
        self.inventory["web"].update(asm_look_user="reader", asm_change_user="writer")
        cfg = self.server.cfg
        cfg.playbook_bin = sys.executable
        script = Path(cfg.project, "writer.py")
        script.write_text(self.writer_fixture)
        session = Mock(state="safe", exited=False)
        events = []
        kill = os.killpg

        def stop(group, sig):
            kill(group, sig)
            events.append("stop")

        # Expire the receipt wait only after the child owns the write lock.
        # The real deadline and the watchdog race have separate tests below.
        poll = asm.routeros.select.select

        def expire_when_ready(readers, writers, errors, remaining):
            deadline = time.monotonic() + 8
            while not Path(cfg.project, "started").exists():
                if time.monotonic() >= deadline:
                    raise TimeoutError("writer child did not start")
                time.sleep(0.01)
            result = poll(readers, writers, errors, 0)
            if 0 < remaining <= 18 and result == ([], [], []):
                events.append("ready")
            return result

        revert = asm.routeros.SafeModeSession.revert
        session.revert.side_effect = lambda: revert(session)
        session._send.side_effect = lambda key: events.append(
            "undo" if key == "\x04" else key
        )
        self.server._save_job = Mock()
        with (
            patch.object(asm.routeros, "SafeModeSession", return_value=session),
            patch.object(asm.routeros, "ssh_base", return_value=[]),
            patch.object(
                asm.routeros,
                "run_command",
                return_value=(True, "/system identity set name=test"),
            ),
            patch.object(asm, "ansible_env", return_value=os.environ.copy()),
            patch.object(asm.subprocess, "Popen", self.real_popen),
            patch.object(
                asm.routeros, "select", SimpleNamespace(select=expire_when_ready)
            ),
            patch.object(os, "killpg", stop),
        ):
            self.server._run_routeros("test-job", str(script), "vars", ["web"], [], 20)
        self.assertTrue(Path(cfg.project, "started").exists())
        self.assertEqual(events, ["ready", "stop", "undo"])
        session.revert.assert_called_once()
        self.assertEqual(session.state, "reverted")
        session.commit.assert_not_called()
        self.assertEqual(
            self.server._save_job.call_args.args[0]["results"]["web"]["outcome"],
            "unverified",
        )
        self.check_writer_stopped("started")

    # A slow parent can still be running when a fixed sleep expires. Only allow the
    # child to attempt its late write after the controller has returned.
    writer_fixture = """import fcntl, os, sys, time
code = sys.argv[1]
label = "child" + code if code in ("0", "1") else "started"
if os.fork() == 0:
    os.close(1)
    os.close(2)
    with open(label + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        open(label, "w").close()
        end = time.monotonic() + 15
        while not os.path.exists(label + ".release") and time.monotonic() < end:
            time.sleep(0.01)
        suffix = ".late" if os.path.exists(label + ".release") else ".expired"
        open(label + suffix, "w").close()
else:
    if label == "started":
        time.sleep(15)
    end = time.monotonic() + 10
    while not os.path.exists(label) and time.monotonic() < end:
        time.sleep(0.01)
    sys.exit(int(code))
"""

    def check_writer_stopped(self, label):
        root = Path(self.server.cfg.project)
        self.assertTrue((root / label).exists())
        (root / (label + ".release")).touch()
        with (root / (label + ".lock")).open() as lock:
            end = time.monotonic() + 3
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    self.assertLess(
                        time.monotonic(), end, "child still holding its lock"
                    )
                    time.sleep(0.01)
        self.assertFalse(
            (root / (label + ".expired")).exists(), "fixture deadline expired"
        )
        self.assertFalse((root / (label + ".late")).exists(), "late write after return")

    def test_router_writer_closed_pipes(self):
        with patch.object(asm.subprocess, "Popen", self.real_popen):
            for code in (0, 1):
                result = asm.routeros.run_writer(
                    [sys.executable, "-c", self.writer_fixture, str(code)],
                    cwd=self.server.cfg.project,
                    env=os.environ.copy(),
                    expires=time.monotonic() + 10,
                )
                self.assertEqual(result.returncode, code)
                self.check_writer_stopped("child" + str(code))

    def test_router_writer_detects_unprotected_child(self):
        with self.real_popen(
            [sys.executable, "-c", self.writer_fixture, "0"],
            cwd=self.server.cfg.project,
        ) as parent:
            self.assertEqual(parent.wait(timeout=12), 0)
        with self.assertRaisesRegex(AssertionError, "late write after return"):
            self.check_writer_stopped("child0")

    def test_router_writer_cleanup_failure(self):
        for denied in (False, True):
            proc = Mock(returncode=None)
            proc.wait.side_effect = asm.subprocess.TimeoutExpired("cleanup", 1)
            with (
                patch.object(asm.subprocess, "Popen", return_value=proc),
                patch.object(
                    os, "killpg", side_effect=PermissionError if denied else None
                ),
                self.assertRaises(asm.subprocess.TimeoutExpired),
            ):
                asm.routeros.run_writer(
                    ["writer"], cwd=".", env={}, expires=time.monotonic() + 1
                )
            proc.wait.assert_called_once_with(timeout=1)
            self.assertEqual(proc.kill.called, denied)

    def test_router_watchdog_during_writer_failure(self):
        self.inventory["web"].update(asm_look_user="reader", asm_change_user="writer")
        self.server._save_job = Mock()
        for stuck in (True, False):
            session = Mock(state="safe", exited=False)
            undone = threading.Event()

            def undo():
                session.state = "reverted"
                undone.set()

            def play(*args, **kwargs):
                if stuck:
                    events.append(undone.wait(3))
                raise RecursionError()

            events = []
            session.revert.side_effect = undo
            with (
                patch.object(asm.routeros, "SafeModeSession", return_value=session),
                patch.object(asm.routeros, "ssh_base", return_value=[]),
                patch.object(
                    asm.routeros,
                    "run_command",
                    return_value=(True, "/system identity set name=test"),
                ),
                patch.object(asm, "run_playbook", side_effect=play),
            ):
                self.server._run_routeros(
                    "test-job", "test.yml", "vars", ["web"], [], 0.1
                )
            self.assertEqual(events, [True] if stuck else [])
            session.revert.assert_called_once()
            session.commit.assert_not_called()
            self.assertEqual(
                self.server._save_job.call_args.args[0]["results"]["web"]["outcome"],
                "unverified",
            )

    def test_router_undo_when_watchdog_setup_fails(self):
        self.inventory["web"].update(asm_look_user="reader", asm_change_user="writer")
        for reason in ("log", "start"):
            session = Mock(state="safe", exited=False)
            with (
                patch.object(asm.routeros, "SafeModeSession", return_value=session),
                patch.object(asm.routeros, "ssh_base", return_value=[]),
                patch.object(
                    asm.routeros,
                    "run_command",
                    return_value=(True, "/system identity set name=test"),
                ),
                patch.object(asm, "run_playbook") as run,
            ):
                failure = patch.object(
                    threading.Timer, "start", side_effect=RuntimeError()
                )
                if reason == "log":
                    failure = patch.object(
                        asm, "open", side_effect=OSError(), create=True
                    )

                def arm():
                    failure.start()
                    self.addCleanup(failure.stop)

                session.open.side_effect = arm
                with self.assertRaises((OSError, RuntimeError)):
                    self.server._run_routeros(
                        "test-job", "test.yml", "vars", ["web"], [], 5
                    )
                session.revert.assert_called_once()
                run.assert_not_called()
                failure.stop()

    def test_stalled_writer_expires_without_a_receipt(self):
        selector = Mock(wraps=asm.routeros.select)
        with (
            patch.object(asm.subprocess, "Popen", self.real_popen),
            patch.object(asm.routeros, "select", selector),
        ):
            cmd = [sys.executable, "-c", "import time; time.sleep(15)"]
            expires = time.monotonic() + 2
            with self.assertRaises(asm.subprocess.TimeoutExpired) as caught:
                asm.routeros.run_writer(
                    cmd,
                    cwd=self.server.cfg.project,
                    env=os.environ.copy(),
                    expires=expires,
                )
            finished = time.monotonic()
        self.assertEqual(caught.exception.cmd, cmd)
        selector.select.assert_called_once()
        self.assertGreater(selector.select.call_args.args[3], 0)
        self.assertGreaterEqual(finished, expires - 0.05)
        self.assertLess(finished, expires + 5)

    def test_router_writer_deadline(self):
        with patch.object(asm.subprocess, "Popen", self.real_popen):

            def run(seconds):
                return asm.routeros.run_writer(
                    [sys.executable, "-c", "print(42)"],
                    cwd=self.server.cfg.project,
                    env=os.environ.copy(),
                    expires=time.monotonic() + seconds,
                )

            self.assertEqual(run(10).stdout, "42\n")
            with self.assertRaises(asm.subprocess.TimeoutExpired):
                run(-1)
            empty = "import os, sys, time; os.close(int(sys.argv[1])); time.sleep(10)"
            with (
                patch.object(asm.routeros, "_WRITER", empty),
                self.assertRaisesRegex(asm.routeros.ConsoleError, "receipt missing"),
            ):
                run(10)

    def test_router_check_contract(self):
        self.inventory["web"]["asm_kind"] = "routeros"
        scope = self.server._approval_scope
        ping = "/ping example count=3"
        for check in ("ssh", "ping", ":put true", ping):
            scope({"checks": [check]}, "test.yml", ["web"])
        for check in (
            ":put true; :delay 1s",
            "/ping example",
            ping + " count=1",
            "/ping example count=0",
            "/ip address print",
        ):
            with (
                self.subTest(check=check),
                self.assertRaisesRegex(asm.ToolError, "RouterOS checks"),
            ):
                scope({"checks": [check]}, "test.yml", ["web"])
        passed = asm.routeros.check_passed
        self.assertTrue(passed(":put true", "true\r\n"))
        for output in ("false", "true\nfalse", "0", ""):
            self.assertFalse(passed(":put false", output))
        short = "sent=1 received=1 packet-loss=0%"
        full = "sent=3 received=3 packet-loss=0% min-rtt=1ms"
        self.assertTrue(passed(ping, short + "\n" + full))
        self.assertTrue(passed(ping, full + "\n  avg-rtt=2ms max-rtt=3ms"))
        self.assertFalse(passed(ping, full + " received=0"))
        self.assertFalse(passed(ping, full + " min-rtt=2ms"))
        for output in (
            short,
            full + "\nsent=3",
            "",
            "sent=2 received=1 packet-loss=50%\n" + full,
        ):
            self.assertFalse(passed(ping, output))

    def context(self, manager):
        value = manager.__enter__()
        self.addCleanup(manager.__exit__, None, None, None)
        return value

    def setUp(self):
        self.real_version_hash = asm.version_hash
        self.real_popen = asm.subprocess.Popen
        self.real_env = asm.ansible_env
        project = self.context(tempfile.TemporaryDirectory())
        self.server = asm.Server.__new__(asm.Server)
        self.server.cfg = SimpleNamespace(
            project=project,
            jobs=project,
            state=project,
            playbook_bin="test-ansible",
            known_hosts=str(Path(project) / "known hosts"),
        )
        self.server.host_locks = {}
        os.makedirs(Path(project) / "test-job")
        self.server.audit = Mock()
        self.server.approvals = Mock()
        self.server.approvals.approved.return_value = False
        self.server._load_job = Mock(
            return_value={"kind": "linux", "tags": ["--tags", "web"]}
        )
        self.server._load_job.return_value["reviewed_plan"] = (
            asm.approval_scope.plan_id("approved", ["web"], {}, 60)
        )

        def default_job(_job_id):
            job = self.server._load_job.return_value
            if getattr(self.server.cfg, "observer_socket", None) is not None:
                job.setdefault("reviewed_plan_job", "abc123456789")
            return job

        self.server._load_job.side_effect = default_job
        self.attempt = Path(project, "abc123456789", "job.json")
        self.attempt.parent.mkdir()
        self.plan_record = dict(
            id=self.attempt.parent.name,
            checked_exit=True,
            type="plan",
            targets=[],
            status="done",
            plan_summary=dict(
                playbook="playbooks/test.yml",
                targets=["web"],
                version="approved",
                planId=self.server._load_job.return_value["reviewed_plan"],
                windowSeconds=60,
                outcomes={"web": "changes"},
            ),
        )
        self.attempt.write_text(json.dumps(self.plan_record))
        self.server._set = Mock()

        def finish(*args, **kwargs):
            cmd = self.launch.call_args.args[0]
            return {cmd[cmd.index("--limit") + 1]: {"outcome": "confirmed"}}

        self.server._finish = Mock(side_effect=finish)
        self.order = []
        self.ready = threading.Event()
        self.server._approve = Mock(side_effect=self.approve)
        self.server._plan = Mock(side_effect=self.plan)
        self.inventory = {"web": {"asm_kind": "linux"}}
        for symbol, value in (
            ("check_inventory", None),
            ("hosts_of", self.inventory),
            ("load_inventory", {}),
            ("version_hash", "approved"),
        ):
            self.context(patch.object(asm, symbol, return_value=value))
        self.launch = self.context(
            patch.object(asm.subprocess, "Popen", side_effect=self.start)
        )
        self.context(patch.object(asm, "ansible_env", return_value={}))

    def test_router_release_requires_fresh_prompt(self):
        for prompt, released in (
            ("", False),
            ("[user@device] <SAFE>", False),
            ("[user@device] >", True),
        ):
            session = asm.routeros.SafeModeSession([])
            session.state = "safe"
            session.buf = "[user@device] >"
            session._send, session._settle, session.kill = Mock(), Mock(), Mock()

            def wait(test, timeout, what):
                if not test(prompt, session.buf):
                    raise asm.routeros.ConsoleError("timeout")

            with (
                self.subTest(prompt=prompt),
                patch.object(session, "_wait", side_effect=wait),
            ):
                self.assertEqual(session.commit(asm.time.monotonic() + 60), released)
                self.assertEqual(
                    [c.args[0] for c in session._send.call_args_list],
                    ["\x18", "/quit\r"] if released else ["\x18"],
                )
                self.assertEqual(session.kill.called, not released)

    def test_router_only_one_console_decision_across_deadline(self):
        self.inventory["web"].update(asm_look_user="reader", asm_change_user="writer")
        for slow in (
            "commit",
            "check",
            "probe",
            "probe-error",
            "empty-login",
            "loss",
            "missing",
        ):
            session = Mock(state="safe", exited=False, concurrent=False)
            undone = threading.Event()

            def probe(timeout):
                if slow == "probe-error":
                    raise TimeoutError()
                if slow == "probe" and undone.wait(0.5):
                    session.concurrent = True
                return True

            session.probe.side_effect = probe

            def undo():
                session.state = "reverted"
                undone.set()

            def commit(expires):
                if slow == "commit":
                    self.assertFalse(undone.wait(0.5))
                return True

            def command(*args, **kwargs):
                if args[3].startswith("/ping"):
                    return True, {
                        "loss": "sent=1 received=0 packet-loss=100%",
                        "missing": "",
                    }.get(slow, "sent=1 received=1 packet-loss=0%")
                if args[3] == "/system identity print" and slow == "empty-login":
                    return True, ""
                if args[3] == "/system identity print" and slow == "check":
                    self.assertTrue(undone.wait(2))
                return True, "name: example" if args[
                    3
                ] == "/system identity print" else "/system identity set name=fixture"

            session.revert.side_effect = undo
            session.commit.side_effect = commit
            self.server._save_job = Mock()
            with (
                self.subTest(slow=slow),
                patch.object(asm.routeros, "SafeModeSession", return_value=session),
                patch.object(asm.routeros, "ssh_base", return_value=[]),
                patch.object(asm.routeros, "run_command", side_effect=command),
                patch.object(
                    asm,
                    "run_playbook",
                    return_value=(
                        {
                            "tasks": [
                                {
                                    "action": "raw",
                                    "hosts": {"web": {"status": "ok", "rc": 0}},
                                }
                            ]
                        },
                        "",
                        0,
                    ),
                ),
            ):
                self.server._run_routeros(
                    "test-job",
                    "test.yml",
                    "vars",
                    ["web"],
                    ["/ping example count=1"],
                    0.3,
                )
                outcome = self.server._save_job.call_args.args[0]["results"]["web"][
                    "outcome"
                ]
                self.assertFalse(session.concurrent)
                self.assertEqual(
                    outcome,
                    "reverted-now"
                    if slow in ("empty-login", "loss", "missing")
                    else "unverified",
                )
                self.assertEqual(session.commit.call_count, int(slow == "commit"))
                self.assertEqual(session.revert.call_count, int(slow != "commit"))

    def test_router_evidence_before_and_after_safe_mode(self):
        self.inventory["web"].update(asm_look_user="reader", asm_change_user="writer")
        baseline = (True, "/system identity set name=fixture")
        drift = (True, "/system identity set name=other")
        unavailable = (False, "timeout")
        partial = (True, baseline[1] + "\n#error exporting /ip (timeout)")
        done = {
            "tasks": [
                {
                    "action": "ansible.builtin.raw",
                    "hosts": {
                        "web": {
                            "status": "changed",
                            "items": [{"skipped": True}, {"rc": 0}],
                        }
                    },
                }
            ]
        }
        ignored = {
            "tasks": done["tasks"]
            + [{"action": "raw", "hosts": {"web": {"status": "ignored"}}}]
        }
        error = {
            "tasks": [
                {
                    "action": "community.routeros.command",
                    "hosts": {
                        "web": {
                            "status": "ok",
                            "stdout": ["ok", "failure: invalid command"],
                        }
                    },
                }
            ]
        }
        hidden = [
            {
                "tasks": [
                    {
                        "action": "raw",
                        "hosts": {"web": dict(status="changed", rc=0, **fields)},
                    }
                ]
            }
            for fields in (
                {"msg": "failure: denied"},
                {"msg": "failure: denied", "items": [{"rc": 0}]},
                {"items": [{"rc": 0, "msg": "failure: denied"}]},
                {"no_log": True},
                {"items": [{"skipped": True}]},
                {"items": [{"no_log": True}]},
                {"items": []},
                {"stdout": "x" * 6000 + "\n[... 24 more characters]"},
            )
        ]
        hidden.extend(
            {
                "tasks": [
                    {"action": action, "hosts": {"web": {"status": "ok", **fields}}}
                ]
            }
            for action, fields in (
                ("raw", {}),
                ("community.routeros.command", {"msg": "failure: denied"}),
                (
                    "community.routeros.command",
                    {"stdout": ["ok"], "msg": "failure: denied"},
                ),
            )
        )
        for before, doc, rc, released, final, outcome in (
            *(
                (baseline, opaque, 0, True, baseline, "reverted-now")
                for opaque in hidden
            ),
            (baseline, ignored, 0, True, baseline, "reverted-now"),
            (baseline, error, 0, True, baseline, "reverted-now"),
            (unavailable, done, 0, True, baseline, "not-armed"),
            (partial, done, 0, True, baseline, "not-armed"),
            (baseline, done, 0, True, partial, "unverified"),
            (baseline, done, 2, True, partial, "unverified"),
            ((True, "# metadata only"), done, 0, True, baseline, "not-armed"),
            (baseline, done, 2, True, baseline, "reverted-now"),
            (baseline, {"tasks": []}, 0, True, drift, "unverified"),
            (baseline, done, 2, True, unavailable, "unverified"),
            (baseline, done, 0, False, drift, "unverified"),
            (baseline, done, 0, True, unavailable, "unverified"),
            (baseline, done, 0, True, drift, "confirmed"),
        ):
            session = Mock(state="safe", exited=False)
            session.probe.return_value = True
            session.commit.return_value = released
            self.server._save_job = Mock()
            with (
                self.subTest(outcome=outcome, rc=rc),
                patch.object(asm.time, "sleep"),
                patch.object(asm.routeros, "SafeModeSession", return_value=session),
                patch.object(asm.routeros, "ssh_base", return_value=[]),
                patch.object(
                    asm.routeros,
                    "run_command",
                    side_effect=[before] + [final] * 8
                    if rc or doc is not done
                    else [before, (True, "name: example"), final],
                ) as ssh,
                patch.object(asm, "run_playbook", return_value=(doc, "", rc)) as play,
            ):
                self.server._run_routeros(
                    "test-job", "test.yml", "vars", ["web"], [], 60
                )
                job = self.server._save_job.call_args.args[0]
                job.update(
                    id="test-job",
                    playbook="test.yml",
                    targets=["web"],
                    window=60,
                    kind="routeros",
                )
                self.assertEqual(asm.job_summary(job)["outcomes"]["web"], outcome)
                report = self.server._job_text(job)
                if outcome == "unverified":
                    self.assertNotIn("CONFIRMED", report)
                    self.assertNotIn("REVERTED", report)
                    self.assertNotIn("undone", report)
                if outcome == "reverted-now":
                    self.assertIn("runtime unverified", report)
                    self.assertNotIn("restored the rollback snapshot", report)
                if outcome == "not-armed":
                    play.assert_not_called()
                    session.open.assert_not_called()
                if rc or doc is not done:
                    self.assertNotIn(
                        "/system identity print",
                        [call.args[3] for call in ssh.call_args_list],
                    )
                    session.commit.assert_not_called()
                    session.revert.assert_called_once()

    def test_windows_job_receipts(self):
        self.inventory["pc"] = dict(
            asm_kind="windows", asm_look_user="reader", asm_change_user="admin"
        )
        self.server._save_job = Mock()
        path = Path(self.server.cfg.project) / "windows.yml"
        path.write_text(
            "- hosts: pc\n  tasks:\n    - raw: change-one\n    - raw: change-two\n"
        )
        live = "state=armed\nid=test-job\ntimer_alive=yes\ndeadline_iso=2099-01-01T00:00:00Z"
        confirmed = (0, "state=confirmed\nid=test-job\nlast=confirmed now test-job")
        reverted = (0, "state=reverted\nid=test-job")
        actions = []

        def run(**overrides):
            actions.clear()
            replies = {
                "install": (0, "guard installed"),
                "arm": (0, live + "\nbackend=scheduled-task"),
                "status": (0, live),
                "confirm": confirmed,
                "revert": reverted,
            }
            replies.update(overrides)

            def execute(host, user, kh, script, key, timeout):
                if "guard installed" in script:
                    action = "install"
                elif "-Action " in script:
                    action = script.split("-Action ")[1].split()[0]
                    if action != "status":
                        self.assertIn("-Id 'test-job'", script)
                else:
                    action = script.splitlines()[-1]
                    if action.startswith("change"):
                        self.assertLessEqual(timeout, 25)
                actions.append(action)
                return replies.get(action, (0, "ok"))

            with patch.object(asm.windows, "win_exec", side_effect=execute):
                self.server._run_windows(
                    "test-job", path, ["pc"], ["verify"], 30, [r"C:\sample"]
                )
            return self.server._save_job.call_args.args[0]["results"]["pc"]["outcome"]

        self.assertEqual(run(), "confirmed")
        self.assertEqual(
            actions[3:],
            [
                "status",
                "change-one",
                "status",
                "change-two",
                "whoami",
                "verify",
                "confirm",
            ],
        )
        for response in (
            (124, live),
            (0, live.replace("yes", "no")),
            (0, live.replace("2099", "2000")),
            (0, live.replace("test-job", "other")),
            (0, live + "\nid=test-job"),
            (0, "state=armed"),
        ):
            self.assertEqual(
                run(arm=(response[0], response[1] + "\nbackend=scheduled-task")),
                "unknown",
            )
            self.assertNotIn("change-one", actions)
        self.assertEqual(run(install=(0, "")), "unknown")
        self.assertNotIn("arm", actions)
        self.assertEqual(run(status=(0, live.replace("yes", "no"))), "reverted-now")
        self.assertNotIn("change-one", actions)
        for response in (
            (0, confirmed[1] + "\ntimer_alive=yes"),
            (0, "state=confirmed\nid=test-job\nlast=reverted now test-job"),
            (0, "state=confirmed\nid=test-job\nlast=confirmed now other"),
            (1, confirmed[1]),
            (0, "state=confirmed\nid=other"),
            (0, confirmed[1] + "\n!! error"),
        ):
            self.assertEqual(run(confirm=response), "not-confirmed")
        self.assertEqual(run(whoami=(0, "")), "reverted-now")
        self.assertEqual(run(verify=(1, "failed")), "reverted-now")
        self.assertEqual(run(verify=(1, ""), revert=(1, reverted[1])), "not-confirmed")
        self.assertEqual(run(**{"change-one": (1, "")}), "reverted-now")
        for code in (124, 255, -1):
            self.assertEqual(run(**{"change-one": (code, "")}), "not-confirmed")
            self.assertEqual(actions[-1], "change-one")
            job = dict(
                self.server._save_job.call_args.args[0],
                id="test-job",
                playbook="windows.yml",
                kind="windows",
                targets=["pc"],
                window=30,
            )
            self.assertIn("-Action revert -Id test-job\n", self.server._job_text(job))
            self.assertIn("retry-required for this ID", self.server._job_text(job))
        with patch.object(asm.time, "monotonic", side_effect=[0, 0, 0, 26]):
            self.assertEqual(run(), "reverted-now")
            self.assertNotIn("change-two", actions)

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
        self.assertTrue(kwargs["pass_fds"])
        self.assertEqual(
            kwargs["pass_fds"], tuple(next(iter(self.server.host_locks.values())).fds)
        )
        self.order.append("run")
        wrapper = Path(cmd[1]).read_text()
        plays = asm.yaml.load(wrapper, Loader=asm.lint.Loader)
        if "ASM_OBSERVATION" in kwargs["env"]:
            self.assertEqual(len(plays), 1)
            self.assertNotIn("--tags", cmd)
            self.assertIn("ControlMaster=no -o ControlPath=none", wrapper)
            self.assertTrue(
                plays[0]["tasks"][0]["rollbacktimer.guard.confirm"]["require_observer"]
            )
        else:
            self.assertLess(
                wrapper.index("rollbacktimer.guard.arm"),
                wrapper.index("import_playbook:"),
            )
            self.assertTrue(plays[0]["tasks"][0]["rollbacktimer.guard.arm"]["fence"])
            self.assertEqual(plays[1]["vars"]["ansible_connection"], "ssh")
            self.assertTrue(Path(plays[1]["vars"]["ansible_ssh_executable"]).is_file())
            if getattr(self.server.cfg, "observer_socket", None):
                self.assertEqual(len(plays), 2)
                self.assertIn("timer_alive", plays[0]["tasks"][0]["failed_when"])
                job = Path(cmd[1]).parent.name
                kwargs["stdout"].write("ASM_JSON:" + json.dumps(self.change_doc(job)))
            else:
                self.assertIn("rollbacktimer.guard.confirm", wrapper)
                self.assertIn("ControlMaster=no -o ControlPath=none", wrapper)
                self.assertNotIn("ansible_ssh_executable", plays[2]["vars"])
        # The real subprocess owns duplicates of these handles.
        kwargs["stdout"].close()
        kwargs["stderr"].close()
        return Mock(pid=123, returncode=0)

    @staticmethod
    def change_doc(job):
        arm = dict(
            status="changed", armed=True, state="armed", timer_alive=True, id=job
        )
        return {
            "tasks": [
                dict(action="rollbacktimer.guard.arm", hosts={"web": arm}),
                dict(action="copy", hosts={"web": {"status": "changed"}}),
            ]
        }

    def test_observed_requires_successful_target_work(self):
        for status in ("ignored", "failed", "unreachable", "skipped"):
            doc = self.change_doc("job")
            doc["tasks"][1]["hosts"]["web"]["status"] = status
            self.assertFalse(asm.observed_change(doc, "job", "web"))
        for key in ("armed", "timer_alive", "state", "id"):
            doc = self.change_doc("job")
            doc["tasks"][0]["hosts"]["web"][key] = False
            self.assertFalse(asm.observed_change(doc, "job", "web"))
        for action in (
            "rollbacktimer.guard.confirm",
            "gather_facts",
            "ansible.builtin.setup",
        ):
            doc = self.change_doc("job")
            doc["tasks"][1]["action"] = action
            self.assertFalse(asm.observed_change(doc, "job", "web"))

    def run_flow(self, task=None):
        self.server._apply_flow(
            "test-job",
            "/test.yml",
            "playbooks/test.yml",
            {},
            ["web"],
            60,
            ["ssh"],
            [],
            [],
            "approved",
            self.inventory,
            "Publish a config",
            self.ready,
            task=task,
        )

    arm = (
        "state=armed\nid=test-job\ndeadline=1893456000\ndeadline_iso=2030-01-01T00:00:00Z\n"
        "backend=launchd\ntimer_alive=yes\n"
    )
    confirm = (
        "state=confirmed\nid=test-job\nlast=confirmed 2029-12-31T23:59:50Z test-job \n"
    )
    revert = "state=reverted\nid=test-job\nlast=reverted 2029-12-31T23:59:50Z test-job (failed) \n"

    def run_posix(self, replies, kind="macos", commands=1, elapsed=None, checks=()):
        self.inventory["web"].update(
            asm_kind=kind, asm_change_user="change", asm_look_user="look"
        )
        self.server._save_job = Mock()
        tasks = [("task", "true")] * commands
        with (
            patch.object(asm, "collection_guard_sh", return_value="stub"),
            patch.object(asm, "routeros_commands", return_value=tasks),
            patch.object(asm.routeros, "ssh_exec", side_effect=replies) as ssh,
            patch.object(asm.time, "time", return_value=1893455980),
            patch.object(asm.time, "monotonic", return_value=0, side_effect=elapsed),
        ):
            self.server._run_macos(
                "test-job",
                "test.yml",
                None,
                ["web"],
                checks,
                60,
                ["/fixture"],
                [],
                asm.GUARD_DIR[kind],
            )
        self.assertEqual(ssh.call_count, len(replies))
        self.calls = ssh.call_args_list
        return self.server._save_job.call_args.args[0]["results"]["web"]

    def test_posix_arm_blocks_writes_without_unambiguous_live_timer(self):
        for rc, text in [
            (1, self.arm),
            (0, self.arm + "failed=true\n"),
            (0, self.arm + "timer_alive=yes\n"),
            (0, self.arm.replace("yes", "no")),
            (0, self.arm.replace("test-job", "old")),
            (0, self.arm.replace("launchd", "detached")),
            (0, self.arm.replace("2030", "2031")),
            (0, self.arm.replace("1893456000", "invalid")),
            (0, "state=armed\n"),
        ]:
            with self.subTest(text=text, rc=rc):
                result = self.run_posix([(rc, text)])
                self.assertEqual(
                    (result["changed"], result["outcome"]), (0, "not-confirmed")
                )

    def test_posix_accepts_current_backends_and_caps_ssh_timeout(self):
        for kind, backend in [
            ("macos", "launchd"),
            ("synology", "systemd"),
            ("synology", "detached"),
        ]:
            with self.subTest(backend=backend):
                result = self.run_posix(
                    [
                        (0, self.arm.replace("launchd", backend)),
                        (0, ""),
                        (0, ""),
                        (0, self.confirm),
                    ],
                    kind,
                )
                self.assertEqual(
                    (result["backend"], result["outcome"]), (backend, "confirmed")
                )
                self.assertEqual(self.calls[1].kwargs["timeout"], 20)
                self.assertEqual(self.calls[-1].kwargs["timeout"], 20)

    def test_posix_confirmation_must_match_last_and_exit_status(self):
        for rc, reply in [
            (1, self.confirm),
            (0, self.confirm + "failed=true\n"),
            (0, self.confirm.replace("test-job ", "old ")),
            (0, self.confirm.split("last=")[0]),
            (0, self.confirm.replace("confirmed 2029", "reverted 2029")),
        ]:
            with self.subTest(reply=reply, rc=rc):
                result = self.run_posix([(0, self.arm), (0, ""), (0, ""), (rc, reply)])
                self.assertEqual(result["outcome"], "not-confirmed")

    def test_posix_revert_requires_matching_reason_and_success(self):
        for reason, tasks in [("failed", []), ("check-failed", [(0, "")])]:
            receipt = self.revert.replace("(failed)", f"({reason})")
            for rc, reply, expected in [
                (0, receipt, "reverted-now"),
                (1, receipt, "not-confirmed"),
                (0, receipt.replace(reason, "timeout"), "not-confirmed"),
                (0, receipt + "error=x\n", "not-confirmed"),
            ]:
                with self.subTest(reason=reason, reply=reply, rc=rc):
                    result = self.run_posix(
                        [(0, self.arm), *tasks, (1, "failure"), (rc, reply)]
                    )
                    self.assertEqual(result["outcome"], expected)

    def test_posix_lost_writer_can_outlive_rollback_receipt(self):
        for rc in (124, 255, -9):
            with self.subTest(rc=rc), tempfile.TemporaryDirectory() as root:
                target = Path(root, "fixture")
                target.write_text("before")
                release = threading.Event()

                def writer():
                    if release.wait(5):
                        target.write_text("late write")

                with ThreadPoolExecutor(1) as pool:
                    task = pool.submit(writer)
                    try:
                        result = self.run_posix(
                            [(0, self.arm), (rc, "lost"), (0, self.revert)]
                        )
                        self.assertIn("revert failed", self.calls[-1].args[3])
                    finally:
                        release.set()
                    task.result(timeout=5)
                self.assertEqual(target.read_text(), "late write")
                self.assertEqual(result["outcome"], "unknown")
                self.assertIn("still be running", result["detail"])

    def test_posix_window_cannot_restart_per_command_or_at_confirmation(self):
        result = self.run_posix(
            [(0, self.arm), (0, ""), (0, self.revert)], commands=2, elapsed=[0, 55, 61]
        )
        self.assertEqual(result["changed"], 1)
        self.assertEqual(self.calls[1].kwargs["timeout"], 5)
        self.assertIn("revert failed", self.calls[-1].args[3])
        receipt = self.revert.replace("(failed)", "(expired)")
        result = self.run_posix(
            [(0, self.arm), (0, ""), (0, ""), (0, receipt)], elapsed=[0, 5, 10, 61]
        )
        self.assertEqual(result["outcome"], "reverted-now")
        self.assertIn("revert expired", self.calls[-1].args[3])

    def test_posix_no_login_after_expiry(self):
        receipt = self.revert.replace("(failed)", "(expired)")
        result = self.run_posix(
            [(0, self.arm), (0, ""), (0, receipt)], elapsed=[0, 5, 61]
        )
        self.assertEqual(result["checks"], [])
        self.assertIn("revert expired", self.calls[-1].args[3])

    def test_posix_no_second_check_after_expiry(self):
        receipt = self.revert.replace("(failed)", "(expired)")
        result = self.run_posix(
            [(0, self.arm), (0, ""), (0, ""), (0, ""), (0, receipt)],
            elapsed=[0, 5, 45, 50, 61],
            checks=["first", "second"],
        )
        self.assertEqual([x["check"] for x in result["checks"]], ["ssh", "first"])
        self.assertEqual(self.calls[2].kwargs["timeout"], 15)
        self.assertEqual(self.calls[3].kwargs["timeout"], 10)
        self.assertIn("revert expired", self.calls[-1].args[3])

    def test_synology_preview_discloses_detached_timer_limit(self):
        with patch.object(asm, "routeros_commands", return_value=[]):
            text = asm.macos_plan_text("test.yml", ["web"], "synology")
            self.assertIn("detached timer lost on reboot", text)
            self.assertNotIn("launchd", text)

    @unittest.skipUnless(shutil.which("ansible-playbook"), "requires Ansible")
    def test_split_interpreters_with_real_callback(self):
        self.split_interpreters(True)

    @unittest.skipUnless(shutil.which("ansible-playbook"), "requires Ansible")
    def test_missing_timer_stops_before_change(self):
        self.split_interpreters(False)

    def split_interpreters(self, alive):
        # Only synthetic controller actions, no remote modules or connections.
        cfg = self.server.cfg
        root = Path(cfg.project)
        cfg.observer_socket = "/example/observer"
        cfg.playbook_bin = shutil.which("ansible-playbook")
        cfg.inventory = str(root / "inventory")
        Path(cfg.inventory).write_text(
            "web ansible_connection=local asm_change_user=fixture\n"
        )
        cfg.ansible_cfg = str(root / "ansible.cfg")
        callbacks = Path(asm.__file__).parent / "plugins/callback"
        Path(cfg.ansible_cfg).write_text(
            f"[defaults]\ncallback_plugins={callbacks}\ncollections_path={root}/collections\n"
        )
        plugins = root / "collections/ansible_collections/rollbacktimer/guard/plugins"
        for folder in ("action", "modules"):
            (plugins / folder).mkdir(parents=True)
        for action, result in (
            (
                "arm",
                f"dict(changed=True, armed=True, state='armed', timer_alive={alive}, id=self._task.args['id'])",
            ),
            (
                "confirm",
                "dict(changed=True, confirmed=True, state='confirmed', id=self._task.args['id'], "
                "observer_plan=json.loads(os.environ['ASM_OBSERVATION'])[1]['plan'])",
            ),
        ):
            (plugins / "modules" / (action + ".py")).touch()
            (plugins / "action" / (action + ".py")).write_text(
                "import os,json\nfrom ansible.plugins.action import ActionBase\n"
                "class ActionModule(ActionBase):\n"
                "    _requires_connection = False\n"
                "    def run(self, tmp=None, task_vars=None):\n"
                "        return " + result + "\n"
            )
        play = root / "work.yml"
        play.write_text("""- hosts: web
  gather_facts: false
  tasks:
    - ansible.builtin.assert:
        that:
          - lookup('env', 'ASM_OBSERVATION') == ''
          - lookup('env', 'ASM_OBSERVER_SOCKET') == ''
          - lookup('env', 'ASM_ROLLBACK_ORDERS') == ''
      tags: [web]
""")
        self.launch.side_effect = self.real_popen
        asm.ansible_env.side_effect = self.real_env
        job = self.server._load_job.return_value
        job.update(targets=["web"])
        self.server._set.side_effect = lambda _, **kw: job.update(kw)
        self.server._save_job = Mock()
        self.server._finish.side_effect = asm.Server._finish.__get__(self.server)
        with (
            patch.object(asm.observer, "request", return_value=True),
            patch.dict(
                os.environ,
                ASM_OBSERVER_SOCKET="outer",
                ASM_OBSERVATION="outer",
                ASM_ROLLBACK_ORDERS="outer",
            ),
            patch.object(asm, "run_playbook", return_value=(None, "", 1)),
        ):
            self.server._apply_flow(
                "test-job",
                str(play),
                "playbooks/test.yml",
                {},
                ["web"],
                60,
                ["ssh"],
                [],
                [],
                "approved",
                self.inventory,
                "Publish a config",
                self.ready,
            )
        pending = list((root / "locks/pending").iterdir())
        self.assertEqual(len(pending), 0 if alive else 1)
        if not alive:
            self.assertEqual(self.launch.call_count, 1, job)
            self.assertEqual(job["results"]["web"]["outcome"], "unknown")
            self.assertNotEqual(job["rc"], 0)
            doc = asm.parse_json_output((root / "test-job/stdout.log").read_text())
            self.assertEqual(
                [task["action"] for task in doc["tasks"]], ["rollbacktimer.guard.arm"]
            )
            return
        self.assertEqual(self.launch.call_count, 2, job)
        self.assertEqual(job["results"]["web"]["outcome"], "confirmed", job)
        self.assertEqual(job["rc"], 0)

    def test_approval_explains_uncertain_recovery(self):
        with patch.object(asm, "ask", return_value=(False, "declined")) as ask:
            type(self.server)._approve(
                self.server, "sample.yml", ["web"], "version", {}, 60, ""
            )
        self.assertIn("verify recovery independently", ask.call_args.args[2])

    def test_observer_limits_inventory_and_look_before_dispatch(self):
        for endpoint in ("", "/example/observer"):
            self.server.cfg.observer_socket = endpoint
            with patch.object(asm, "load_inventory") as load:
                for action in ("add", "remove", "rename", "setup"):
                    with self.assertRaisesRegex(asm.ToolError, "observer mode"):
                        self.server.t_hosts(dict(action=action, name="web"))
                for args in (
                    dict(command="true"),
                    dict(check="example"),
                    dict(read="overview", command="true"),
                ):
                    with self.assertRaisesRegex(asm.ToolError, "observer mode"):
                        self.server.t_look(dict(hosts="all", **args))
                load.assert_not_called()
            self.server.approvals.approved.assert_not_called()
            with patch.object(asm, "load_inventory", return_value={"all": {}}):
                self.assertIn("web", self.server.t_hosts(dict(action="list")))
            with patch.object(self.server, "_test_host", return_value="tested"):
                self.assertEqual(
                    self.server.t_hosts(dict(action="test", name="web")), "tested"
                )
            with (
                patch.object(self.server, "_resolve", return_value=["web"]),
                patch.object(
                    self.server, "_look_ansible", return_value={"web": "healthy"}
                ),
            ):
                self.assertIn(
                    "healthy", self.server.t_look(dict(hosts="web", read="overview"))
                )

    def test_observer_docker_lifecycle(self):
        self.server.cfg.observer_socket = "/example/observer"
        with (
            patch.object(self.server, "_resolve", return_value=["web"]),
            patch.object(
                self.server, "_look_ansible", return_value={"web": "sample"}
            ) as look,
        ):
            self.server.t_look(dict(hosts="web", read="docker_lifecycle"))
            self.assertEqual(look.call_args.args[2], [("linux", asm.DOCKER_LIFECYCLE)])
            self.server.t_look(dict(hosts="web", read="docker_health"))
            self.assertEqual(look.call_args.args[2], [("linux", asm.DOCKER_HEALTH)])
        for field in (".FailingStreak", ".End", ".ExitCode", '"Interval"', '"Timeout"'):
            self.assertIn(field, asm.DOCKER_HEALTH)
            self.assertNotIn(field, asm.DOCKER_LIFECYCLE)
        for field in (".Output", ".Test", ".Env", ".Labels", ".Args"):
            self.assertNotIn(field, asm.DOCKER_HEALTH)
        fixture = """
        sudo() {
            case "$3" in
                ps) echo "$id" ;;
                inspect) echo sample; id=changed; return "$inspect_rc" ;;
                *) return 1 ;;
            esac
        }
        date() { echo boundary; }
        """
        for command in (asm.DOCKER_LIFECYCLE, asm.DOCKER_HEALTH):
            for initial, rc, success in (
                ("changed", 0, True),
                ("old", 0, False),
                ("changed", 1, False),
                ("", 0, False),
            ):
                proc = self.real_popen(
                    ["sh", "-c", fixture + command],
                    env=dict(id=initial, inspect_rc=str(rc)),
                    stdout=-1,
                    text=True,
                )
                out, _ = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode == 0, success)
                self.assertEqual(
                    out.splitlines().count("boundary"), 2 if success else 1
                )

    def test_observer_preserves_reviewed_inputs(self):
        project = Path(self.server.cfg.project)
        play = project / "playbooks" / "test.yml"
        play.parent.mkdir()
        play.write_text("- hosts: all\n  tasks: []\n")
        original = play.read_text()
        for endpoint in ("", "/example/observer"):
            self.server.cfg.observer_socket = endpoint
            original_paths = set(project.rglob("*"))
            with patch.object(asm, "load_inventory") as load:
                for path in (
                    "playbooks/test.yml",
                    "oneoffs/work.yml",
                    "roles/app/tasks/main.yml",
                    "checks/linux/test.sh",
                ):
                    for action in ("write", "delete"):
                        with self.assertRaisesRegex(asm.ToolError, "observer mode"):
                            self.server.t_playbook(
                                dict(action=action, path=path, content="changed")
                            )
                with self.assertRaisesRegex(asm.ToolError, "observer mode"):
                    self.server.t_hands(
                        dict(
                            hosts="web",
                            why="example",
                            steps=["true"],
                            paths=["/tmp/example"],
                        )
                    )
                load.assert_not_called()
                self.assertEqual(set(project.rglob("*")), original_paths)
            self.assertEqual(
                self.server.t_playbook(dict(action="read", path="playbooks/test.yml")),
                original,
            )
            self.assertIn("playbooks/test.yml", self.server.t_playbook({}))
            self.assertIn(
                "Lint:",
                self.server.t_playbook(dict(action="lint", path="playbooks/test.yml")),
            )

    def test_observed_entry_spelling_and_imports(self):
        cfg = self.server.cfg
        cfg.observer_socket = "/example/socket"
        cfg.rollback_orders = {("web", "playbooks/example.yml"): ("first.service",)}
        folder = Path(cfg.project, "playbooks")
        folder.mkdir()
        (folder / "example.yml").write_text("- hosts: all\n  tasks: []\n")
        (folder / "wrapper.yml").write_text("- import_playbook: example.yml\n")
        with patch.object(asm.os.path, "isfile", return_value=True):
            with self.assertRaisesRegex(asm.ToolError, "exact directory entry"):
                self.server._prepare({"playbook": "playbooks/Example.yml"})
        with self.assertRaisesRegex(asm.ToolError, "must run directly"):
            self.server._prepare({"playbook": "playbooks/wrapper.yml"})
        self.launch.assert_not_called()

    def test_fixed_rollback_order_is_external_and_exact(self):
        units = ["second.service", "first.service"]
        play = "playbooks/example.yml"
        entry = ["web", play, units]
        for invalid in (
            [entry, entry],
            [["web", play, ["first"]]],
            [["web", play, ["asm-job-x.service"]]],
            [["web", play, units * 2]],
            {},
            None,
        ):
            with self.assertRaises(asm.ToolError):
                asm.rollback_orders(json.dumps(invalid))
        cfg = SimpleNamespace(
            observer_socket="/example/socket",
            rollback_orders=asm.rollback_orders(json.dumps([entry])),
        )
        check = asm.check_observed_services
        check(cfg, ["web"], play, {"web": {"services": units[:1]}}, units)
        for host, path in (("web", "playbooks/Example.yml"), ("Web", play)):
            other = SimpleNamespace(
                observer_socket="/example/socket",
                rollback_orders={(host, path): tuple(units)},
            )
            with self.assertRaisesRegex(asm.ToolError, "spelling"):
                check(other, ["web"], play, {}, [])
        for host, path, inferred, requested in (
            ("web", play, [], []),
            ("web", play, [], ["@job"]),
            ("web", play, [], units[::-1]),
            ("web", play, units[1:], units),
            ("web", play, ["first"], units),
            ("web", play, ["old.service"], units),
            ("other", play, [], units),
            ("web", "playbooks/another.yml", [], units),
        ):
            with self.assertRaises(asm.ToolError):
                check(cfg, [host], path, {host: {"services": inferred}}, requested)

    def test_unapproved_restart_stops_before_observer_and_arm(self):
        self.server.cfg.observer_socket = "/example/socket"
        self.server._plan.side_effect = None
        with patch.object(asm.observer, "request") as request:
            for inferred, supplied in (
                (["old.service"], []),
                ([], ["old"]),
                ([], ["old.service"]),
            ):
                self.server._plan.return_value = {"web": {"services": inferred}}
                self.server._apply_flow(
                    "test-job",
                    "/test.yml",
                    "playbooks/test.yml",
                    {},
                    ["web"],
                    60,
                    ["ssh"],
                    [],
                    supplied,
                    "approved",
                    self.inventory,
                    "Publish a config",
                    self.ready,
                )
                self.assertIn(
                    "rollback services differ",
                    self.server._set.call_args.kwargs["error"],
                )
                request.assert_not_called()
                self.launch.assert_not_called()

    def test_job_rollback_contract(self):
        path = Path(self.server.cfg.project, "job.yml")
        path.write_text("- hosts: all\n  vars: {asm_job_rollback: true}\n")
        asm.validate_rollback_mode(path, [], ["@job"], True, ["linux"], [])
        for services, observed, kinds, tags in (
            ([], True, ["linux"], []),
            (["old"], True, ["linux"], []),
            (["@job"], False, ["linux"], []),
            (["@job"], True, ["linux"] * 2, []),
            (["@job"], True, ["windows"], []),
            (["@job"], True, ["linux"], ["--tags", "web"]),
        ):
            with self.assertRaises(asm.ToolError):
                asm.validate_rollback_mode(path, [], services, observed, kinds, tags)
        content = path.read_bytes()
        path.write_text("- hosts: all\n")
        for services in (["@job"], ["asm-job-old.service"]):
            with self.assertRaises(asm.ToolError):
                asm.validate_rollback_mode(path, [], services, True, ["linux"], [])
        with self.assertRaises(asm.ToolError):
            asm.validate_rollback_mode(
                path, [("child.yml", content)], [], True, ["linux"], []
            )

    def test_job_rollback_is_fresh_and_exclusive(self):
        self.server.cfg.observer_socket = "/example/observer"
        self.server._load_job.return_value["tags"] = []
        self.server._plan.side_effect = None
        self.server._plan.return_value = {}
        units = set()
        with patch.object(asm.observer, "request", return_value=True) as request:
            for job in ("first", "second", "conflict"):
                folder = Path(self.server.cfg.jobs, job)
                folder.mkdir()
                if job == "conflict":
                    self.server._plan.return_value = {"web": {"services": ["old"]}}
                self.server._apply_flow(
                    job,
                    "/test.yml",
                    "playbooks/test.yml",
                    {},
                    ["web"],
                    60,
                    ["ssh"],
                    [],
                    ["@job"],
                    "approved",
                    self.inventory,
                    "Publish a config",
                    self.ready,
                )
                if job == "conflict":
                    self.assertIn(
                        "isolation", self.server._set.call_args.kwargs["error"]
                    )
                    break
                values = asm.yaml.load(
                    (folder / "vars.yml").read_text(), Loader=asm.lint.Loader
                )
                snap = values["asm_snapshot"]["web"]
                unit = snap["rollback_unit"]
                self.assertRegex(unit, r"^asm-job-[a-f0-9]{32}\.service$")
                self.assertEqual(snap["services"], [unit])
                units.add(unit)
        self.assertEqual(len(units), 2)
        self.assertEqual(request.call_count, 2)
        self.assertEqual(self.launch.call_count, 4)

    def test_observer_requires_plan_before_staging_or_approval(self):
        for endpoint in ("", "/example/observer"):
            self.server.cfg.observer_socket = endpoint
            with patch.object(asm, "scratch") as stage:
                for args in ({}, {"plan_id": ""}, {"plan_id": None}):
                    with self.assertRaisesRegex(asm.ToolError, "requires plan_id"):
                        self.server.t_apply(args)
                with self.assertRaisesRegex(asm.ToolError, "requires plan_job_id"):
                    self.server.t_apply({"plan_id": "a" * 64})
                stage.assert_not_called()
        self.server.approvals.approved.assert_not_called()
        self.launch.assert_not_called()

    def test_failed_attempt_cannot_borrow_success_from_identical_plan(self):
        self.server.cfg.observer_socket = "/example/observer"
        other = self.attempt.parent.with_name("123456789abc")
        other.mkdir()
        (other / "job.json").write_text(
            json.dumps(dict(self.plan_record, id=other.name))
        )
        self.plan_record["plan_summary"]["outcomes"]["web"] = "failed"
        self.attempt.write_text(json.dumps(self.plan_record))
        self.run_flow()
        self.assertIn("successful outcomes", self.server._set.call_args.kwargs["error"])
        self.server._plan.assert_not_called()
        self.launch.assert_not_called()

    def test_ordinary_apply_records_the_exact_plan_attempt(self):
        server = self.server
        for name in ("_load_job", "_set", "_plan", "_finish"):
            delattr(server, name)
        server.jobs_lock = threading.Lock()
        path = str(Path(server.cfg.project) / "fixture.yml")
        rel = "playbooks/test.yml"
        server._prepare = Mock(return_value=(path, rel, "web", {}, ["web"], []))
        server._approve = Mock(return_value=(True, True, "test"))
        server.cfg.chat_approvals = False
        server.cfg.chat_hour = None
        options = dict(playbook=rel, window="60s")

        def legacy_text(tool, arguments):
            messages = {}
            delivered = threading.Event()

            def send(message):
                messages[message["id"]] = message["result"]
                if message["id"] == 2:
                    delivered.set()

            requests = [
                dict(
                    jsonrpc="2.0",
                    id=1,
                    method="initialize",
                    params={"protocolVersion": "2024-11-05"},
                ),
                dict(
                    jsonrpc="2.0",
                    id=2,
                    method="tools/call",
                    params={"name": tool, "arguments": arguments},
                ),
            ]
            chat = asm.ChatApproval(send)
            with patch.object(sys, "stdin", [json.dumps(req) for req in requests]):
                asm.serve(server, {tool: "t_" + tool}, chat, send)
            self.assertTrue(delivered.wait(5))
            self.assertEqual(messages[1]["protocolVersion"], "2024-11-05")
            result = messages[2]
            self.assertFalse(result["isError"], result)
            self.assertNotIn("structuredContent", result)
            return result["content"][0]["text"]

        def confirm(cmd, **kwargs):
            self.assertNotIn("ASM_OBSERVATION", kwargs["env"])
            job_id = Path(cmd[1]).parent.name
            callback = self.change_doc(job_id)
            callback["tasks"].append(
                dict(
                    action="rollbacktimer.guard.confirm",
                    hosts={
                        "web": dict(
                            id=job_id,
                            status="changed",
                            changed=True,
                            state="confirmed",
                            confirmed=True,
                        )
                    },
                )
            )
            kwargs["stdout"].write("ASM_JSON:" + json.dumps(callback))
            return Mock(returncode=0)

        self.launch.side_effect = confirm
        cases = {
            "first": ("ok", 0),
            "second": ("ok", 0),
            "failed": ("failed", 0),
            "nonzero": ("ok", 2),
            "omitted": (None, 0),
        }
        summaries = {}
        with (
            patch.object(asm, "playbook_path", return_value=(path, rel)),
            patch.object(asm, "stage_project", return_value=server.cfg),
            patch.object(asm, "run_playbook") as dry_run,
            patch.object(asm.observer, "request") as observe,
        ):
            for label, (status, rc) in cases.items():
                hosts = {"web": {"status": status}} if status else {}
                report = {"tasks": [dict(name="fixture", action="copy", hosts=hosts)]}
                dry_run.return_value = (report, "", rc)
                if label == "first":
                    text = legacy_text("plan", options)
                    first_line = text.splitlines()[0]
                    self.assertTrue(first_line.startswith("Plan job: "), text)
                    summaries[label] = server.t_job(
                        {"id": first_line.split()[-1]}
                    ).structured
                else:
                    summaries[label] = server.t_plan(options).structured
            first, second = summaries["first"], summaries["second"]
            self.assertEqual(first["planId"], second["planId"])
            self.assertNotEqual(first["jobId"], second["jobId"])

            def apply_options(plan):
                return dict(options, plan_id=plan["planId"], plan_job_id=plan["jobId"])

            wrong_target = server._load_job(second["jobId"])
            wrong_target["plan_summary"]["targets"] = ["other"]
            for args, reason in (
                (apply_options(summaries["failed"]), "successful outcomes"),
                (apply_options(summaries["nonzero"]), "verified process exit"),
                (apply_options(summaries["omitted"]), "successful outcomes"),
                (dict(apply_options(first), plan_job_id="123456789abc"), "missing"),
                (dict(apply_options(first), plan_job_id="invalid"), "reviewed plan"),
            ):
                with self.subTest(reason=reason):
                    with self.assertRaisesRegex(asm.ToolError, reason):
                        server._start_apply(args, None)
            with self.assertRaisesRegex(asm.ToolError, "requires plan_id"):
                server.t_apply(dict(options, plan_job_id=first["jobId"]))
            original = server._load_job(second["jobId"])
            server._save_job(wrong_target)
            with self.assertRaisesRegex(asm.ToolError, "does not match"):
                server._start_apply(apply_options(second), None)
            server._save_job(original)
            server._approve.assert_not_called()
            self.launch.assert_not_called()

            doc = {
                "tasks": [
                    dict(name="fixture", action="copy", hosts={"web": {"status": "ok"}})
                ]
            }
            dry_run.return_value = (doc, "", 0)
            for args, plan in (
                (apply_options(first), first),
                (apply_options(second), second),
                (dict(options, plan_id=first["planId"]), None),
            ):
                job_id, ready = server._start_apply(args, None)
                self.assertTrue(ready.wait(5))
                status = server.t_job(dict(id=job_id, wait_s=5)).structured
                self.assertEqual(status["status"], "done")
                self.assertEqual(status["outcomes"], {"web": "confirmed"})
                self.assertEqual(status["planId"], first["planId"])
                if plan:
                    self.assertEqual(status["planJobId"], plan["jobId"])
                    text = legacy_text("job", {"id": job_id})
                    self.assertEqual(
                        text.splitlines()[0], f"Reviewed plan job: {plan['jobId']}"
                    )
                else:
                    self.assertNotIn("planJobId", status)

            acquire = asm.HostLocks.acquire

            def invalidate_plan(locks, targets):
                acquire(locks, targets)
                Path(server.cfg.jobs, first["jobId"], "job.json").unlink()

            dry_run.reset_mock()
            self.launch.reset_mock()
            with patch.object(asm.HostLocks, "acquire", invalidate_plan):
                job_id, ready = server._start_apply(apply_options(first), None)
                self.assertTrue(ready.wait(5))
                status = server.t_job(dict(id=job_id, wait_s=5)).structured
            self.assertEqual(status["status"], "failed")
            self.assertEqual(status["planJobId"], first["jobId"])
            self.assertIn("Stopped before guarded execution", status["reason"])
            dry_run.assert_not_called()
            self.launch.assert_not_called()
            observe.assert_not_called()

    def test_ordinary_plan_attempt_requires_one_linux_target(self):
        args = {
            "window": "60s",
            "plan_job_id": self.attempt.parent.name,
            "paths": ["/fixture"],
        }
        for kind, targets in (("macos", ["web"]), ("linux", ["web", "other"])):
            self.inventory.update({host: {"asm_kind": kind} for host in targets})
            prepared = (
                "/test.yml",
                "playbooks/test.yml",
                ":".join(targets),
                {},
                targets,
                [],
            )
            args["plan_id"] = asm.approval_scope.plan_id("approved", targets, {}, 60)
            with self.subTest(kind=kind, targets=targets):
                with patch.object(self.server, "_prepare", return_value=prepared):
                    with self.assertRaisesRegex(
                        asm.ToolError, "requires one Linux target"
                    ):
                        self.server._start_apply(args, None)
        self.server._approve.assert_not_called()
        self.launch.assert_not_called()

    def test_observer_rejects_non_linux_before_approval_or_dispatch(self):
        self.server.cfg.observer_socket = "/example/observer"
        prepared = ("/test.yml", "playbooks/test.yml", "", {}, ["web"], [])
        with patch.object(self.server, "_prepare", return_value=prepared):
            for kind in ("windows", "routeros", "openwrt", "macos", "synology"):
                self.inventory["web"]["asm_kind"] = kind
                with self.subTest(kind=kind):
                    with self.assertRaisesRegex(asm.ToolError, "Linux targets only"):
                        self.server._plan_text({})
                    with self.assertRaisesRegex(asm.ToolError, "Linux targets only"):
                        self.server._start_apply({}, self.server.cfg.project)
        self.server.approvals.approved.assert_not_called()
        self.server._approve.assert_not_called()
        self.launch.assert_not_called()

    def test_observer_rechecks_matched_plan_before_prepare(self):
        self.server.cfg.observer_socket = "/example/observer"
        self.server._load_job.return_value["reviewed_plan"] = (
            asm.approval_scope.plan_id("approved", ["web"], {}, 61)
        )
        with patch.object(asm.observer, "request") as request:
            self.run_flow()
        self.assertIn("matched Plan ID", self.server._set.call_args.kwargs["error"])
        request.assert_not_called()
        self.launch.assert_not_called()

    def test_observer_unavailable_before_arm(self):
        self.server.cfg.observer_socket = ""
        self.run_flow()
        self.launch.assert_not_called()
        self.assertIn(
            "independent observation", self.server._set.call_args.kwargs["error"]
        )

    def session_args(self):
        cfg = self.server.cfg
        cfg.observer_socket = "/observer"
        cfg.task_seconds = 3600
        cfg.session = asm.task_window.Session(3600)
        cfg.thread = "first"
        cfg.source_project = cfg.project
        cfg.chat_request = SimpleNamespace(approved_at=(time.time(), time.monotonic()))
        cfg.ask_in_chat = Mock(return_value="approved")
        self.server.approvals.approved.return_value = True
        prepared = (
            "/test.yml",
            "playbooks/test.yml",
            "web",
            {},
            ["web"],
            ["--tags", "web"],
        )
        self.server._prepare = Mock(return_value=prepared)
        self.server._save_job = Mock()
        return dict(
            window="60s",
            plan_id=self.plan_record["plan_summary"]["planId"],
            plan_job_id=self.attempt.parent.name,
            paths=["/etc/example"],
        )

    def test_two_plans_one_session_card(self):
        cfg = self.server.cfg
        args = self.session_args()
        with patch.object(asm.observer, "request", return_value=True):
            job, ready = self.server._start_apply(args, None)
            self.assertTrue(ready.wait(15))
        self.assertIn("multiple plans", cfg.ask_in_chat.call_args.args[0])
        self.assertEqual(cfg.ask_in_chat.call_args.kwargs, {"observed_seconds": 3600})
        self.assertIn("survives_reboot", (Path(cfg.jobs) / job / "run.yml").read_text())
        self.assertEqual(
            len(json.loads(self.launch.call_args.kwargs["env"]["ASM_OBSERVATION"])), 3
        )
        first = cfg.session.window
        results = {"web": {"outcome": "confirmed"}}
        done = dict(id=job, status="done", targets=["web"], results=results)
        Path(cfg.jobs, job, "job.json").write_text(json.dumps(done))
        with self.assertRaisesRegex(asm.ToolError, "attempt"):
            self.server._start_apply(args, None)
        second = "abc123456780"
        record = dict(self.plan_record, id=second)
        record["plan_summary"]["windowSeconds"] = 90
        new_id = asm.approval_scope.plan_id("approved", ["web"], {}, 90)
        record["plan_summary"]["planId"] = new_id
        Path(cfg.jobs, second).mkdir()
        Path(cfg.jobs, second, "job.json").write_text(json.dumps(record))
        args.update(plan_job_id=second, plan_id=new_id, window="90s")
        self.server._load_job.return_value.update(
            reviewed_plan=new_id, reviewed_plan_job=second
        )
        cfg.thread = "other"
        with self.assertRaisesRegex(asm.ToolError, "different conversation"):
            self.server._start_apply(args, None)
        cfg.thread = "first"
        with patch.object(asm.observer, "request", return_value=True):
            job, ready = self.server._start_apply(args, None)
            self.assertTrue(ready.wait(15))
        self.assertEqual(self.launch.call_count, 4)
        events = [
            c.kwargs["event"]
            for c in self.server.audit.write.call_args_list
            if c.args == ("apply-approval",)
        ]
        self.assertEqual(events, ["chat", "session"])
        self.assertIs(cfg.session.window, first)
        self.assertTrue(self.server.t_job({"action": "revoke"}).structured["revoked"])
        self.assertFalse(first.live())
        cfg.ask_in_chat.assert_called_once()
        self.server.approvals.add.assert_not_called()

    def test_failed_handoff_closes_session(self):
        args = self.session_args()
        session = self.server.cfg.session
        with (
            patch.object(asm, "reserve_job", side_effect=OSError),
            self.assertRaises(OSError),
        ):
            self.server._start_apply(args, None)
        self.assertFalse(session.busy)
        self.assertTrue(session.closed.is_set())

    def test_task_stops_before_plan_or_dispatch(self):
        cfg = self.server.cfg
        cfg.observer_socket = "/observer"
        for remaining in (0, 40):
            cfg.session = asm.task_window.Session(120)
            task = asm.task_window.Window(
                remaining, (time.time(), time.monotonic()), cfg.session.closed
            )
            with patch.object(asm.observer, "request", return_value=True):
                self.run_flow(task)
            failure = self.server._set.call_args.kwargs
            self.assertFalse(failure["dispatched"])
            self.assertIn("insufficient" if remaining else "expired", failure["error"])
            if not remaining:
                self.server._plan.assert_not_called()
            self.launch.assert_not_called()

    def test_disconnect_after_dispatch_holds_session(self):
        cfg = self.server.cfg
        cfg.observer_socket = "/observer"
        cfg.session = asm.task_window.Session(120)
        task = asm.task_window.Window(
            120, (time.time(), time.monotonic()), cfg.session.closed
        )

        def disconnect(*args, **kwargs):
            result = self.start(*args, **kwargs)
            cfg.session.closed.set()
            return result

        self.launch.side_effect = disconnect
        with patch.object(asm.observer, "request", return_value=True):
            self.run_flow(task)
        self.assertEqual(self.server._set.call_args.kwargs["status"], "interrupted")
        self.launch.assert_called_once()

    def test_task_writer(self):
        cfg = self.server.cfg
        cfg.session = asm.task_window.Session(120)
        cfg.thread = "other"
        root = Path(cfg.jobs, "test-job")
        stamp = (time.time(), time.monotonic())
        task = cfg.session.begin("first", cfg.project, "web", {}, root, lambda: stamp)
        cfg.session.current = "test-job"
        self.server._load_job.return_value.update(
            task_expires=task.expires, status="planning"
        )
        revoke = dict(action="revoke")
        with self.assertRaises(asm.ToolError):
            self.server.t_job(revoke)
        cfg.thread = "first"
        with task.gate(root, None, writer_window=60) as endpoint:

            def write():
                cmd = [sys.executable, guarded_ssh.__file__, "--task", endpoint]
                cmd.extend(["/usr/bin/true", "job", "web", "test"])
                return self.real_popen(cmd, stderr=asm.subprocess.DEVNULL).wait(
                    timeout=4
                )

            self.assertEqual(write(), 0)
            self.server.t_job(revoke)
            self.assertNotEqual(write(), 0)

    def test_observed_job_passes_scope_to_confirmation(self):
        self.server.cfg.observer_socket = "/example/observer"
        with patch.object(asm.observer, "request", return_value=True) as request:
            self.run_flow()
        endpoint, scope, phase = request.call_args.args
        self.assertEqual(phase, "prepare")
        self.assertEqual(scope["host"], "web")
        self.assertEqual(scope["planJobId"], "abc123456789")
        self.assertEqual(self.launch.call_count, 2, self.server._set.call_args)
        self.assertNotIn("ASM_OBSERVATION", self.launch.call_args_list[0].kwargs["env"])
        self.assertEqual(
            json.loads(self.launch.call_args.kwargs["env"]["ASM_OBSERVATION"]),
            [endpoint, scope],
        )
        self.assertIn(
            "require_observer: true", Path(self.launch.call_args.args[0][1]).read_text()
        )

    def test_approval_precedes_plan_and_guarded_apply(self):
        self.run_flow()
        self.assertEqual(
            self.order, ["approve", "plan", "run"], self.server._set.call_args
        )
        self.server._finish.assert_called_once()
        self.assertFalse(
            any("pid" in call.kwargs for call in self.server._set.call_args_list)
        )

    def test_an_external_approver_is_asked_before_the_apply_returns(self):
        self.server.cfg.approver = (
            "/bin/true"  # the branch chooses the approver path; _approve is mocked
        )

        def approve(*args):
            self.assertFalse(
                self.ready.is_set(), "the apply returned before the approver was asked"
            )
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
        self.server._prepare = Mock(
            return_value=(
                "/test.yml",
                "playbooks/test.yml",
                "web",
                {},
                ["web"],
                ["--tags", "web"],
            )
        )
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
        occupied = Path(self.server.cfg.jobs, "01010000abcd")
        occupied.mkdir()
        with patch.object(
            asm, "_job_candidate", side_effect=[occupied.name, "01010000abce"]
        ):
            job_id, ready = self.server._start_apply(args, None)
        self.assertEqual(job_id, "01010000abce")
        self.assertEqual(list(occupied.iterdir()), [])
        self.assertTrue(ready.wait(2))
        self.assertEqual(self.order, ["chat", "plan", "run"])
        self.server._approve.assert_not_called()
        self.server.approvals.add.assert_not_called()
        self.assertEqual(self.server._save_job.call_args.args[0]["approval"], "chat")

    def test_chat_approval_requires_same_staged_version(self):
        with patch.object(asm, "version_hash", return_value="changed"):
            self.server._apply_flow(
                "test-job",
                "/test.yml",
                "playbooks/test.yml",
                {},
                ["web"],
                60,
                ["ssh"],
                [],
                [],
                "approved",
                self.inventory,
                "",
                self.ready,
                chat_approved=True,
            )
        self.assertIn(
            "working copy for this job changed",
            self.server._set.call_args.kwargs["error"],
        )
        self.server._plan.assert_not_called()
        self.launch.assert_not_called()

    def test_t2_uses_the_configured_chat_channel(self):
        self.server._prepare = Mock(
            return_value=(
                "/test.yml",
                "playbooks/test.yml",
                "web",
                {},
                ["web"],
                ["--tags", "t2"],
            )
        )
        self.server._save_job = Mock()
        self.server.cfg.ask_in_chat = Mock(return_value="declined")
        with self.assertRaisesRegex(asm.ToolError, "chat approval declined"):
            self.server._start_apply(
                {"playbook": "playbooks/test.yml", "limit": "web"}, None
            )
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
        policy.write_text(
            json.dumps({"digests": [asm.approval_scope.apply_digest(project, review)]})
        )
        policy.chmod(0o600)
        self.server.cfg.ask_in_chat = Mock(return_value="declined")
        self.server.approvals.approved.return_value = True
        self.server._prepare = Mock(
            return_value=("/test.yml", "playbooks/test.yml", "web", {}, ["web"], [])
        )
        self.server._save_job = Mock()
        with self.assertRaisesRegex(asm.ToolError, "chat approval declined"):
            self.server._start_apply(
                {"playbook": "playbooks/test.yml", "limit": "web"}, None
            )
        self.server.cfg.ask_in_chat.assert_called_once()
        self.server._save_job.assert_not_called()

    def test_host_enrollment_card_retains_the_public_fingerprint(self):
        fingerprint = "SHA256:Ab3Cd5Ef7Gh9Jk2Lm4Np6Qr8St1Uv3Wx5Yz7Ab9Cd2E"
        message = asm.host_approval_message(
            "Add fixture?",
            "token=synthetic-secret",
            f"256 {fingerprint} fixture (ED25519)",
        )
        self.assertIn(fingerprint, message)
        self.assertNotIn("synthetic-secret", message)
        self.assertEqual(
            asm.host_approval_message("Add fixture?", "", "bad fingerprint"), ""
        )

    def test_local_check_approval_tracks_exact_inventory_and_inputs(self):
        self.inventory["web"].update(asm_change_user="admin")
        self.inventory["other"] = self.inventory["web"].copy()
        self.server._resolve = Mock(return_value=["web"])
        saved = {}
        cache = self.server.approvals
        cache.add.side_effect = lambda key, rel, targets, how: saved.update(
            {key: (rel, targets)}
        )
        cache.approved.side_effect = lambda key, rel, targets: saved.get(key) == (
            rel,
            targets,
        )
        with (
            patch.object(asm, "load_check", return_value=("true", "# lib")) as source,
            patch.object(asm, "ask", return_value=(True, "local")) as ask,
        ):

            def prepare():
                return self.server._prepare_checks("group", "sample")

            prepare()
            self.assertEqual(
                list(saved.values()), [("checks/linux/sample.sh", ["web"])]
            )
            self.assertIn("web", ask.call_args.args[2])
            prepare()
            self.assertEqual(ask.call_count, 1)
            self.server._resolve.return_value = ["other"]
            prepare()
            self.server._resolve.return_value = ["other", "web"]
            prepare()
            self.server._resolve.return_value.reverse()
            prepare()
            self.assertEqual(ask.call_count, 3)
            self.inventory["web"]["asm_change_user"] = "different"
            prepare()
            source.return_value = ("true", "# edited")
            prepare()
            self.assertEqual(ask.call_count, 5)
            with patch.object(asm, "check_runner", return_value="different runner"):
                prepare()
                self.assertEqual(ask.call_count, 6)
            prepared = prepare()
            with patch.object(asm, "hosts_of", return_value={}):
                with self.assertRaisesRegex(asm.ToolError, "host scope changed"):
                    self.server._run_checks("group", "sample", 30, prepared)
            source.return_value = ("false", "# edited")
            with self.assertRaisesRegex(asm.ToolError, "script changed"):
                self.server._run_checks("group", "sample", 30, prepared)
            self.server.cfg.observer_socket = "/example/observer"
            with self.assertRaisesRegex(asm.ToolError, "observer"):
                self.server._run_checks("group", "sample", 30, prepared)

    def test_chat_check_uses_reviewed_bytes_on_one_host_and_never_caches(self):
        name, code, library = "reviewed", "printf fixture", "# library"
        self.inventory["web"].update(asm_change_user="admin")
        self.server._resolve = Mock(return_value=["web"])
        self.server.cfg.ask_in_chat = Mock(
            side_effect=["declined", "approved", "approved"]
        )
        with (
            patch.object(asm, "load_check", return_value=(code, library)) as source,
            patch.object(
                asm.routeros, "ssh_exec", return_value=(0, "fixture output")
            ) as ssh,
            patch.object(asm.subprocess, "run") as local,
        ):
            self.assertIn("declined", self.server._look_check("group", name, 30))
            ssh.assert_not_called()
            local.assert_not_called()
            prepared = self.server._prepare_checks("group", name)
            self.assertEqual(
                self.server.cfg.ask_in_chat.call_args.args[0],
                "Run check on web?\nreviewed · root (sudo)",
            )
            source.return_value = ("changed", library)
            with self.assertRaisesRegex(asm.ToolError, "changed"):
                self.server._run_checks("group", name, 30, prepared)
            ssh.assert_not_called()
            local.assert_not_called()
            source.return_value = (code, library)
            self.assertIn(
                "fixture output", self.server._run_checks("group", name, 30, prepared)
            )
            self.assertEqual(ssh.call_args.kwargs["stdin"], library + "\n" + code)
            self.server.approvals.add.assert_not_called()
            with patch.object(
                self.server, "_background", return_value="job-id"
            ) as start:
                self.assertEqual(
                    self.server.t_look({"hosts": "group", "check": name}), "job-id"
                )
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
        with (
            patch.object(asm, "load_check", return_value=("printf check", "# library")),
            patch.object(
                asm.routeros, "ssh_exec", return_value=(0, "fixture output")
            ) as ssh,
        ):
            self.assertIn(
                "fixture output", self.server._look_check("web", "new-check", 30)
            )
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
        self.server.approvals.approved.side_effect = (
            lambda h, rel, hosts: (h, rel, tuple(hosts)) in approved
        )
        self.server.approvals.add.side_effect = (
            lambda h, rel, hosts, how="": approved.add((h, rel, tuple(hosts)))
        )
        self.server._approve = asm.Server._approve.__get__(self.server)
        self.server._plan.side_effect = (
            lambda _path, limit, *args, **kw: self.order.append(limit) or {}
        )
        options = {"approval_options": {"checks": ["ssh"], "paths": [], "services": []}}
        with patch.object(asm, "ask", return_value=(True, "test")) as ask:
            for index, host in enumerate(["web", "worker", "web"]):
                job_id = f"scoped-job-{index}"
                (Path(self.server.cfg.jobs) / job_id).mkdir()
                self.server._apply_flow(
                    job_id,
                    "/test.yml",
                    "playbooks/test.yml",
                    {},
                    [host],
                    60,
                    ["ssh"],
                    [],
                    [],
                    "approved",
                    {host: self.inventory[host]},
                    "",
                    self.ready,
                    scope,
                    options,
                )
        self.assertEqual(ask.call_count, 1)
        self.assertIn("This run changes only web", ask.call_args.args[-1])
        self.assertEqual(self.order, ["web", "run", "worker", "run", "web", "run"])
        self.assertEqual(
            [call.args[0][-3] for call in self.launch.call_args_list],
            ["web", "worker", "web"],
        )

    def test_scope_requires_one_linux_target_in_the_approved_set(self):
        self.inventory["worker"] = {"asm_kind": "linux"}
        self.inventory["pc"] = {"asm_kind": "windows"}
        with patch.object(asm, "list_targets", return_value=["web", "worker"]):
            scope, options = self.server._approval_scope(
                {"approval_limit": "web:worker"}, "/test.yml", ["web"]
            )
            self.assertEqual(scope, ["web", "worker"])
            self.assertEqual(options["approval_options"]["checks"], ["ssh"])
            with self.assertRaisesRegex(asm.ToolError, "single host"):
                self.server._approval_scope(
                    {"approval_limit": "web:worker"}, "/test.yml", scope
                )
            with self.assertRaisesRegex(asm.ToolError, "must cover"):
                self.server._approval_scope(
                    {"approval_limit": "web:worker"}, "/test.yml", ["pc"]
                )
        with patch.object(asm, "list_targets", return_value=["web", "pc"]):
            with self.assertRaisesRegex(asm.ToolError, "only Linux"):
                self.server._approval_scope(
                    {"approval_limit": "web:pc"}, "/test.yml", ["web"]
                )

    def test_scope_approval_binds_the_guard_options(self):
        project = Path(self.server.cfg.project)
        (project / "playbooks").mkdir()
        (project / "playbooks/test.yml").write_text("- hosts: web:worker\n")
        with patch.object(asm, "version_hash", self.real_version_hash):

            def digest(checks, targets=("web", "worker")):
                return asm.version_hash(
                    self.server.cfg,
                    "playbooks/test.yml",
                    targets,
                    approval_options={"checks": checks},
                )

            self.assertNotEqual(digest(["ssh"]), digest(["ssh", "service:app"]))
            self.assertNotEqual(digest(["ssh"]), digest(["ssh"], ("web",)))

    def test_ordinary_apply_approval_also_binds_guard_options_and_target(self):
        self.inventory["web"]["ansible_port"] = 22
        project = Path(self.server.cfg.project)
        (project / "playbooks").mkdir()
        (project / "playbooks/test.yml").write_text("- hosts: web\n")
        with patch.object(asm, "version_hash", self.real_version_hash):

            def digest(options):
                targets, hash_options = self.server._approval_scope(
                    options, "/test.yml", ["web"]
                )
                return asm.version_hash(
                    self.server.cfg, "playbooks/test.yml", targets, **hash_options
                )

            baseline = digest({})
            self.assertEqual(
                baseline, digest({"checks": ["ssh"], "paths": [], "services": []})
            )
            self.assertNotEqual(baseline, digest({"checks": ["service:app"]}))
            self.assertNotEqual(baseline, digest({"paths": ["/etc/example"]}))
            self.assertNotEqual(baseline, digest({"services": ["app"]}))
            self.inventory["web"]["ansible_port"] = 2022
            self.assertNotEqual(baseline, digest({}))

    def test_approval_covers_transitive_imports_and_files_available_to_plays(self):
        directory = Path(self.server.cfg.project) / "playbooks"
        directory.mkdir()
        (directory / "test.yml").write_text("- import_playbook: child.yml\n")
        (directory / "child.yml").write_text(
            "- ansible.builtin.import_playbook: leaf.yml\n"
        )
        leaf = directory / "leaf.yml"
        leaf.write_text("- hosts: web\n  name: First version\n")

        def digest():
            return self.real_version_hash(
                self.server.cfg, "playbooks/test.yml", ["web"]
            )

        baseline = digest()
        (directory / "other.yml").write_text("- hosts: web\n")
        self.assertNotEqual(baseline, digest())
        baseline = digest()
        leaf.write_text("- hosts: web\n  name: Second version\n")
        self.assertNotEqual(baseline, digest())
        (directory / "child.yml").write_text(
            '- import_playbook: "{{ selected }}.yml"\n'
        )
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

        def digest(stage):
            return self.real_version_hash(stage, "playbooks/test.yml", ["web"])

        original = digest(staged)
        same_version = asm.stage_project(
            cfg, "playbooks/test.yml", str(root / "other-job")
        )
        self.assertEqual(original, digest(same_version))
        body.write_text("- hosts: different\n")
        asset.write_text("edited\n")
        inventory.write_text("all: {hosts: {different: {}}}\n")
        self.assertEqual(original, digest(staged))
        self.assertEqual(
            (staged_project / "playbooks" / "update.yml").read_text(), "- hosts: web\n"
        )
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
        self.server._load_job.return_value = {
            "id": "test-job",
            "playbook": "playbooks/test.yml",
            "kind": "linux",
            "status": "running",
            "targets": ["web"],
        }
        result = {"tasks": [{"hosts": {"web": {"state": "armed"}}}]}
        with (
            patch.object(asm, "scratch", return_value=tempfile.mkdtemp(dir=root)),
            patch.object(
                asm,
                "run_playbook",
                return_value=(result, "", 0),
            ) as run,
        ):
            report = self.server.t_job({"id": "test-job", "action": "extend"})
            self.assertEqual(report, "web: armed")
            self.assertEqual(report.structured["action"], "extend")
            self.assertEqual(report.structured["actionOutcomes"], {"web": "armed"})
            self.assertEqual(run.call_args.args[0].inventory, str(frozen))

    def test_saved_decline_status_explains_why_confirmation_was_unavailable(self):
        self.server._load_job.return_value = {
            "id": "aabbccdd",
            "playbook": "playbooks/test.yml",
            "version": "approved",
            "targets": ["web"],
            "status": "declined",
            "error": "chat approval unsupported",
        }
        result = self.server.t_job({"id": "aabbccdd"})
        self.assertEqual(
            result.structured["reason"],
            "chat approval unsupported by this client connection",
        )
        self.assertIn(result.structured["reason"], result)
        self.assertNotIn("the user declined", result)

    def test_guarded_ssh_preserves_the_remote_command_and_control_operations(self):
        remote = "/bin/sh -c 'printf %s \"one word\"'"
        wrapped = guarded_ssh.ssh_arguments(
            "/usr/bin/ssh", "current", ["-tt", "web", remote]
        )
        self.assertEqual(wrapped[:3], ["/usr/bin/ssh", "-tt", "web"])
        self.assertEqual(
            shlex.split(wrapped[3]),
            [
                "sudo",
                "-n",
                "/bin/sh",
                "/var/lib/ansible-confirmed/guard.sh",
                "run-scoped",
                "current",
                remote,
            ],
        )
        control = ["-O", "stop", "web"]
        self.assertEqual(
            guarded_ssh.ssh_arguments("/usr/bin/ssh", "current", control),
            ["/usr/bin/ssh", *control],
        )

    def test_job_uses_host_receipt_to_resolve_stopped_ssh_command(self):
        root = Path(self.server.cfg.project)
        jd = root / "test-job"
        (jd / "stdout.log").write_text(
            "ASM_JSON:"
            + json.dumps(
                {
                    "tasks": [
                        {
                            "action": "rollbacktimer.guard.arm",
                            "hosts": {
                                "web": {"status": "changed", "deadline_iso": "soon"}
                            },
                        },
                        {
                            "action": "ansible.builtin.shell",
                            "name": "work",
                            "hosts": {"web": {"status": "unreachable"}},
                        },
                    ]
                }
            )
        )
        finish = asm.Server._finish.__get__(self.server)
        self.server._save_job = Mock()
        self.server._load_job.return_value = {"id": "test-job", "targets": ["web"]}
        worker = Mock(returncode=2)

        def report(entry):
            return {
                "tasks": [
                    dict(
                        action="rollbacktimer.guard.status",
                        hosts={"web": {"status": "ok", "changed": False, **entry}},
                    )
                ]
            }

        observations = (
            (
                dict(
                    state="reverting",
                    id="test-job",
                    last="revert-failed 2026-01-01T00:00:00Z test-job (timeout): snapshot retained",
                ),
                "revert-failed",
            ),
            (dict(state="idle", last="confirmed arbitrary test-job"), "not-confirmed"),
            (
                dict(state="armed", last="confirmed 2026-01-01T00:00:00Z test-job"),
                "not-confirmed",
            ),
            (dict(state="confirmed", id="test-job", status="failed"), "not-confirmed"),
            (
                {
                    "state": "idle",
                    "last": "reverted 2026-01-01T00:00:00Z other (timeout)",
                },
                "not-confirmed",
            ),
            (
                {
                    "state": "idle",
                    "last": "reverted 2026-01-01T00:00:00Z test-job (timeout)",
                },
                "reverted-by-host",
            ),
            (
                {"state": "idle", "last": "confirmed 2026-01-01T00:00:00Z test-job"},
                "confirmed",
            ),
            ({"state": "confirmed", "id": "test-job"}, "confirmed"),
        )
        for observation, expected in observations:
            result = report(observation)
            temporary = tempfile.mkdtemp(dir=root)
            with (
                patch.object(asm, "scratch", return_value=temporary),
                patch.object(
                    asm,
                    "run_playbook",
                    return_value=(result, "", 0),
                ),
            ):
                finish("test-job", worker)
            saved = self.server._save_job.call_args.args[0]
            self.assertEqual(saved["results"]["web"]["outcome"], expected)

        self.server._load_job.return_value["observer_plan"] = "bound"
        for observation, _ in observations[-2:]:
            observation = dict(observation, status="ok")
            result = report(observation)
            with (
                patch.object(asm, "scratch", return_value=tempfile.mkdtemp(dir=root)),
                patch.object(asm, "run_playbook", return_value=(result, "", 0)),
            ):
                finish("test-job", worker)
            saved = self.server._save_job.call_args.args[0]
            self.assertEqual(saved["results"]["web"]["outcome"], "unverified")

    def test_enrollment_freezes_window_but_allows_emergency_revert(self):
        job = dict(
            id="test-job",
            status="running",
            kind="linux",
            targets=["web"],
            playbook="test.yml",
        )
        self.server._load_job.return_value = job
        entry = dict(status="changed", changed=True, state="reverted", id="other")
        doc = {
            "tasks": [{"action": "rollbacktimer.guard.revert", "hosts": {"web": entry}}]
        }
        with patch.object(asm, "run_playbook", return_value=(doc, "", 0)) as run:
            self.server.cfg.observer_socket = "/example/observer"
            for mode in ("configured", "second-client", "record"):
                if mode == "second-client":
                    self.server.cfg.observer_socket = None
                    Path(self.server.cfg.state, "locks", "pending").mkdir(parents=True)
                if mode == "record":
                    Path(self.server.cfg.state, "locks", "pending").rmdir()
                    job["observer_plan"] = "bound"
                with self.assertRaisesRegex(asm.ToolError, "Cannot extend"):
                    self.server.t_job(dict(id="test-job", action="extend"))
            run.assert_not_called()
            for receipt, expected in (
                ("other", "unverified"),
                ("test-job", "reverted"),
            ):
                entry["id"] = receipt
                report = self.server.t_job(dict(id="test-job", action="revert"))
                self.assertEqual(report.structured["actionOutcomes"]["web"], expected)

    def test_linux_confirmation_and_check_failure_receipts(self):
        self.server._save_job = Mock()
        jd = Path(self.server.cfg.jobs, "test-job")
        kept = dict(
            status="changed",
            changed=True,
            state="confirmed",
            confirmed=True,
            id="test-job",
        )
        undone = dict(
            status="failed",
            state="reverted",
            confirmed=False,
            reverted=True,
            id="test-job",
        )
        for plan in (None, "bound"):
            self.server._load_job.return_value = dict(
                targets=["web"], observer_plan=plan
            )
            observation = (
                ("/fixture", dict(job="test-job", host="web", plan=plan))
                if plan
                else None
            )
            for entry, rc, expected in (
                (kept, 0, "confirmed"),
                (kept, 1, "unverified"),
                (dict(kept, id="other"), 0, "unverified"),
                (dict(kept, status="failed"), 0, "unverified"),
                (dict(kept, status="ok"), 0, "unverified"),
                (dict(kept, changed=False), 0, "unverified"),
                (dict(kept, confirmed=None), 0, "unverified"),
                (dict(kept, state="idle"), 0, "unverified"),
                (dict(kept, reverted=True), 0, "unverified"),
                (dict(status="ok"), 0, "unverified"),
                (undone, 2, "reverted-now"),
                (dict(undone, id="other"), 2, "not-confirmed"),
                (dict(undone, state="unknown"), 2, "not-confirmed"),
                (dict(undone, reverted=False), 2, "not-confirmed"),
                (dict(undone, confirmed=True), 2, "unverified"),
                (
                    dict(undone, state="revert-failed", reverted=False),
                    2,
                    "revert-failed",
                ),
                (dict(status="failed", msg="already reverted"), 2, "not-confirmed"),
            ):
                change = self.change_doc("test-job")["tasks"]
                receipt = dict(entry, observer_plan=plan)
                task = dict(
                    action="rollbacktimer.guard.confirm", hosts={"web": receipt}
                )
                log = jd / ("confirm.log" if plan else "stdout.log")
                log.write_text(
                    "ASM_JSON:"
                    + json.dumps(dict(tasks=[task] if plan else change + [task]))
                )
                with (
                    self.subTest(plan=plan, entry=entry, rc=rc),
                    patch.object(asm, "run_playbook", return_value=(None, "", 1)),
                    patch.object(asm.observer, "request", return_value=True),
                ):
                    result = asm.Server._finish(
                        self.server,
                        "test-job",
                        Mock(returncode=rc),
                        observed_tasks=change if plan else None,
                        verifying=bool(plan),
                        observation=observation,
                    )
                    self.assertEqual(result["web"]["outcome"], expected)

    def test_linux_confirmation_requires_canonical_action(self):
        self.server._save_job = Mock()
        self.server._load_job.return_value = dict(targets=["web"])
        log = Path(self.server.cfg.jobs, "test-job", "stdout.log")
        receipt = dict(
            status="changed",
            changed=True,
            state="confirmed",
            confirmed=True,
            id="test-job",
        )
        for action in ("mureev.confirmed.confirm", "other.guard.confirm", "confirm"):
            with (
                self.subTest(action=action),
                patch.object(asm, "run_playbook", return_value=(None, "", 1)),
            ):
                change = self.change_doc("test-job")["tasks"]
                change.append(dict(action=action, hosts={"web": receipt}))
                log.write_text("ASM_JSON:" + json.dumps(dict(tasks=change)))

                result = asm.Server._finish(self.server, "test-job", Mock(returncode=0))

                self.assertNotEqual(result["web"]["outcome"], "confirmed")

                change.insert(
                    -1,
                    dict(action="rollbacktimer.guard.confirm", hosts={"web": receipt}),
                )
                log.write_text("ASM_JSON:" + json.dumps(dict(tasks=change)))

                result = asm.Server._finish(self.server, "test-job", Mock(returncode=0))

                self.assertEqual(result["web"]["outcome"], "confirmed")

    def test_linux_mid_apply_revert_and_scratch_cleanup(self):
        self.server._save_job = Mock()
        root = Path(self.server.cfg.jobs)
        change = self.change_doc("test-job")
        change["tasks"][1].update(name="copy", hosts={"web": {"status": "failed"}})
        (root / "test-job" / "stdout.log").write_text("ASM_JSON:" + json.dumps(change))
        last = "reverted 2030-01-01T00:00:00Z test-job (apply failed) "
        valid = dict(
            id="test-job", status="changed", changed=True, state="reverted", last=last
        )
        for plan in (None, "bound"):
            self.server._load_job.return_value = dict(
                targets=["web"], observer_plan=plan
            )
            for entry, rc, expected in (
                (valid, 0, "reverted-now"),
                (valid, 2, "not-confirmed"),
                (dict(valid, id="other"), 0, "not-confirmed"),
                (
                    dict(valid, last=last.replace("apply failed", "timeout")),
                    0,
                    "not-confirmed",
                ),
                (
                    dict(valid, state="revert-failed", status="failed"),
                    2,
                    "revert-failed",
                ),
            ):
                doc = dict(
                    tasks=[
                        dict(action="rollbacktimer.guard.revert", hosts={"web": entry})
                    ]
                )
                with patch.object(
                    asm, "run_playbook", side_effect=[(doc, "", rc), (None, "", 1)]
                ) as run:
                    result = asm.Server._finish(
                        self.server, "test-job", Mock(returncode=2)
                    )
                    self.assertEqual(result["web"]["outcome"], expected)
                    self.assertFalse(
                        Path(run.call_args_list[0].args[1]).parent.exists()
                    )
        with patch.object(asm, "run_playbook", side_effect=OSError()) as run:
            with self.assertRaises(OSError):
                asm.Server._finish(self.server, "test-job", Mock(returncode=2))
            self.assertFalse(Path(run.call_args.args[1]).parent.exists())

    def test_observed_revert_does_not_trust_error_text(self):
        self.server._save_job = Mock()
        self.server._load_job.return_value = {
            "targets": ["web"],
            "observer_plan": "bound",
        }
        entry = dict(
            status="failed", state="reverted", id="other", msg="already reverted"
        )
        task = dict(action="rollbacktimer.guard.confirm", hosts={"web": entry})
        log = Path(self.server.cfg.jobs) / "test-job" / "confirm.log"
        for flag in (True, False):
            entry["reverted"] = flag
            log.write_text("ASM_JSON:" + json.dumps(dict(tasks=[task])))
            with patch.object(asm, "run_playbook", return_value=(None, "", 1)) as check:
                asm.Server._finish(
                    self.server,
                    "test-job",
                    Mock(returncode=2),
                    observed_tasks=self.change_doc("test-job")["tasks"],
                    verifying=True,
                )
                check.assert_called_once()
            saved = self.server._save_job.call_args.args[0]
            self.assertEqual(saved["results"]["web"]["outcome"], "not-confirmed")

    def test_missing_phase_report_keeps_diagnostic(self):
        self.server._save_job = Mock()
        jd = Path(self.server.cfg.jobs, "test-job")
        (jd / "stderr.log").write_text("private-marker")
        for verifying in (False, True):
            self.server._load_job.return_value = {
                "targets": ["web"],
                "observer_plan": "bound",
            }
            (jd / ("confirm.log" if verifying else "stdout.log")).write_text("")
            asm.Server._finish(
                self.server,
                "test-job",
                Mock(returncode=1),
                observed_tasks=[],
                verifying=verifying,
            )
            self.assertEqual(
                self.server._save_job.call_args.args[0]["error"],
                "ansible-playbook returned no valid ASM_JSON report (exit 1)",
            )
            self.assertNotIn("private-marker", str(self.server._save_job.call_args))

    def test_confirmation_requires_matching_observer_plan(self):
        self.server._save_job = Mock()
        self.server._load_job.return_value = {
            "targets": ["web"],
            "observer_plan": "bound",
        }
        for receipt, rc, state, expected in (
            (None, 0, "confirmed", "unverified"),
            ("other", 0, "confirmed", "unverified"),
            ("bound", 1, "confirmed", "unverified"),
            ("bound", 0, "reverted", "unverified"),
            ("bound", 0, "confirmed", "confirmed"),
        ):
            entry = dict(
                status="changed",
                changed=True,
                confirmed=True,
                id="test-job",
                state=state,
                observer_plan=receipt,
            )
            task = dict(action="rollbacktimer.guard.confirm", hosts={"web": entry})
            log = Path(self.server.cfg.jobs) / "test-job" / "confirm.log"
            log.write_text("ASM_JSON:" + json.dumps(dict(tasks=[task])))
            scope = dict(job="test-job", host="web", plan="bound")
            with patch.object(asm.observer, "request", return_value=True) as request:
                asm.Server._finish(
                    self.server,
                    "test-job",
                    Mock(returncode=rc),
                    observed_tasks=self.change_doc("test-job")["tasks"],
                    verifying=True,
                    observation=("/fixture", scope),
                )
                if expected == "confirmed":
                    request.assert_called_once_with("/fixture", scope, "settle")
                else:
                    request.assert_not_called()
            saved = self.server._save_job.call_args.args[0]
            self.assertEqual(saved["results"]["web"]["outcome"], expected)

    def test_missing_post_check_keeps_confirmation_unverified(self):
        scope = dict(job="test-job", host="web", plan="bound")
        for candidate in (
            None,
            scope,
            dict(scope, job="other"),
            dict(scope, host="other"),
            dict(scope, plan="other"),
        ):
            results = {"web": {"outcome": "confirmed"}}
            with patch.object(asm.observer, "request", return_value=False) as request:
                asm.check_settlement(
                    "test-job",
                    ["web"],
                    results,
                    candidate and ("/fixture", candidate),
                    "bound",
                )
                self.assertEqual(request.call_count, int(candidate == scope))
            self.assertEqual(results["web"]["outcome"], "unverified")
            self.assertFalse(asm.confirmed_targets(["web"], results))
            audit = asm.Audit(self.server.cfg)
            audit.finish("01011234abcd", results)
            self.assertIn("job unverified 01011234abcd", audit.tail(1)[0])

    def test_tag_filters_cannot_exclude_the_rollback_guard(self):
        path = Path(self.server.cfg.project, "test.yml")
        path.write_text("- hosts: all\n")
        with (
            patch.object(
                asm, "playbook_path", return_value=(str(path), "playbooks/test.yml")
            ),
            patch.object(
                asm,
                "imported_playbooks",
                return_value=[],
            ),
            patch.object(asm, "list_targets", return_value=["web"]),
            patch.object(asm.lint, "lint_yaml_file", return_value=[]),
        ):
            for tag in ("always", "tagged"):
                with (
                    self.subTest(tag=tag),
                    self.assertRaisesRegex(asm.ToolError, "rollback guard"),
                ):
                    self.server._prepare(
                        {"playbook": "playbooks/test.yml", "skip_tags": [tag]}
                    )
            args = self.server._prepare(
                {"playbook": "playbooks/test.yml", "skip_tags": ["optional"]}
            )
            self.assertEqual(args[-1], ["--skip-tags", "optional"])

    def test_linux_rejects_transient_systemd_workers_before_approval(self):
        path = Path(self.server.cfg.project) / "playbooks/job.yml"
        path.parent.mkdir()
        path.write_text(
            "- hosts: web\n  tasks:\n    - ansible.builtin.command: /usr/bin/systemd-run /usr/bin/true\n"
        )
        with patch.object(asm, "list_targets", return_value=["web"]):
            with self.assertRaisesRegex(asm.ToolError, "outside the guarded job"):
                self.server._prepare({"playbook": "playbooks/job.yml"})

    def test_project_playbooks_cannot_call_either_guard_namespace(self):
        for name in ("rollbacktimer.guard", "mureev.confirmed"):
            with self.subTest(name=name):
                findings = asm.lint.lint_yaml_text(
                    "- hosts: web\n  tasks:\n    - %s.arm: {}\n" % name,
                    "playbooks/job.yml",
                    fenced=True,
                )
                self.assertTrue(any("safety net" in item["rule"] for item in findings))

    def test_linux_guard_requires_async_tasks_to_wait_for_completion(self):
        task = "- hosts: web\n  tasks:\n    - ansible.builtin.command: /usr/bin/true\n      async: 60\n      poll: %s\n"
        for value in ("0", "'0'", "'{{ interval }}'"):
            with self.subTest(poll=value):
                findings = asm.lint.lint_yaml_text(
                    task % value, "playbooks/job.yml", fenced=True
                )
                self.assertTrue(
                    any("positive poll interval" in item["rule"] for item in findings)
                )
        self.assertEqual(
            asm.lint.lint_yaml_text(task % "5", "playbooks/job.yml", fenced=True), []
        )

    def test_guard_read_survives_corrupt_audit_or_late_write_failure(self):
        server = self.server
        server.audit = asm.Audit(server.cfg)
        server._look_ansible = Mock(return_value={"web": "fixture guard armed"})
        server._resolve = Mock(return_value=["web"])
        path = Path(server.audit.path)
        path.write_text("invalid")
        for failure in (False, True):
            with self.subTest(io=failure):
                if failure:
                    path.unlink()
                    server.audit.write = Mock(side_effect=OSError("private-fixture"))
                reply = server.t_look({"hosts": "web", "read": "guard"})
                self.assertIn(server.audit_warning, reply)
                self.assertIn("fixture guard armed", reply)
                self.assertNotIn("private-fixture", reply)
                if not failure:
                    self.assertEqual(path.read_text(), "invalid")

    def test_audit_projects_only_bounded_fields_on_disk_and_in_status(self):
        log = asm.Audit(self.server.cfg)
        marker = "private-fixture" * 10000
        job = "01011234abcd"
        log.write(
            "apply",
            event="started",
            summary=marker,
            params={"value": marker},
            how=marker,
            job=job,
            version="ab" * 6,
        )
        log.finish(job, {marker: {"outcome": "revert-failed", "detail": marker}})
        log.finish(
            job, {"one": {"outcome": "confirmed"}, marker: {"outcome": "not-confirmed"}}
        )
        log.write(marker, event=marker, job=marker, version=marker)
        data = Path(log.path).read_text()
        self.assertNotIn("private-fixture", data)
        self.assertTrue(all(len(line) < 400 for line in data.splitlines()))
        tail = log.tail()
        self.assertIn(f"apply started {job} abababababab", tail[0])
        self.assertIn(f"job revert-failed {job}", tail[1])
        self.assertIn(f"job mixed {job}", tail[2])
        self.assertTrue(tail[3].endswith(" unknown"))
        self.assertNotIn("private-fixture", str(tail))

    def test_long_legacy_audit_record_stays_private_and_linked(self):
        log = asm.Audit(self.server.cfg)
        path = Path(log.path)
        entry = {
            "ts": "2025-01-01T00:00:00Z",
            "tool": "look",
            "prev": "0" * 64,
            "summary": "private-fixture" * 10000,
            "params": {"private": "fixture"},
        }
        entry["hash"] = hashlib.sha256(
            json.dumps(entry, sort_keys=True).encode()
        ).hexdigest()
        legacy = json.dumps(entry) + "\n"
        path.write_text(legacy)
        self.assertEqual(log.tail(), ["2025-01-01T00:00:00Z look"])
        log.write("backup", event="failed")
        self.assertTrue(path.read_text().startswith(legacy))
        second = json.loads(path.read_text()[len(legacy) :])
        self.assertEqual(second["prev"], entry["hash"])
        for _ in range(12):
            log.write("look", event="command")
        self.assertEqual(len(log.tail(100)), 10)
        self.assertTrue(all(line.endswith(" look command") for line in log.tail()))

    def test_audit_reports_corruption_and_never_resets_the_chain(self):
        log = asm.Audit(self.server.cfg)
        path = Path(log.path)
        log.write("look")
        log.write("plan")
        valid = path.read_bytes()
        for data in (
            valid[:-1],
            valid.replace(b"plan", b"look"),
            valid + b'{"hash":"fixture"}\n',
            valid + b"\xff\n",
            valid + b"[]\n",
            valid + b"\n",
            valid + valid,
        ):
            path.write_bytes(data)
            self.assertEqual(log.tail(), [asm.Audit.corrupt])
            with self.assertRaisesRegex(asm.ToolError, "invalid audit tail"):
                log.write("plan")
            self.assertEqual(path.read_bytes(), data)

    def test_corrupt_audit_stops_playbook_mutation_and_late_error_warns(self):
        server = self.server
        server.audit = asm.Audit(server.cfg)
        path = Path(server.cfg.project) / "checks/linux/example.sh"
        path.parent.mkdir(parents=True)
        path.write_text("before")
        audit = Path(server.audit.path)
        audit.write_text("broken\n")
        args = {"path": "checks/linux/example.sh", "content": "after"}
        for action in ("write", "delete"):
            with self.assertRaisesRegex(asm.ToolError, "invalid audit tail"):
                server.t_playbook(dict(args, action=action))
            self.assertEqual(path.read_text(), "before")
        audit.unlink()
        with patch.object(
            server.audit, "write", side_effect=OSError("private-fixture")
        ):
            reply = server.t_playbook(dict(args, action="write"))
            self.assertIn(server.audit_warning, reply)
            self.assertIn("Wrote", reply)
            self.assertNotIn("private-fixture", reply)
            self.assertEqual(path.read_text(), "after")

    def test_finish_audit_failure_preserves_confirmed_result(self):
        server = self.server
        server.jobs_lock = threading.Lock()
        job = dict(
            id="01011234abcd",
            playbook="example.yml",
            targets=["web"],
            window=600,
            status="done",
            results={"web": {"outcome": "confirmed"}},
        )
        Path(server.cfg.jobs, job["id"]).mkdir()
        server.audit.finish.side_effect = asm.ToolError("private-fixture")
        server._complete_job(job["id"], job)
        saved = asm.Server._load_job(server, job["id"])
        self.assertEqual(saved["status"], "done")
        reply = server._job_text(saved)
        self.assertIn("CONFIRMED:", reply)
        self.assertIn(server.audit_warning, reply)
        self.assertNotIn("private-fixture", reply)

        server._load_job.return_value = saved
        server._job_history = Mock(return_value=[saved])
        self.assertTrue(server.t_job({"id": job["id"]}).structured["auditFailed"])
        listing = server.t_job({"action": "list"})
        self.assertIn("audit failed", listing)
        self.assertTrue(listing.structured["jobs"][0]["auditFailed"])
        self.assertIn("auditFailed", asm.JOB_SUMMARY_SCHEMA["properties"])

    def test_separate_audit_writers_share_the_current_chain_head(self):
        cfg = SimpleNamespace(state=self.server.cfg.project)
        logs = [asm.Audit(cfg), asm.Audit(cfg)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(
                pool.map(
                    lambda index: logs[index % 2].write("plan", summary=str(index)),
                    range(20),
                )
            )
        entries = [
            json.loads(line) for line in Path(logs[0].path).read_text().splitlines()
        ]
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
            list(
                pool.map(
                    lambda index: stores[index % 2].add(str(index), playbook, ["web"]),
                    range(20),
                )
            )
        for index in range(20):
            self.assertTrue(stores[0].approved(str(index), playbook, ["web"]))

    def test_done_confirmed_job_cannot_extend_or_revert_other_work(self):
        self.server._load_job.return_value = {
            "id": "aabbccdd",
            "kind": "linux",
            "status": "done",
            "targets": ["web"],
            "results": {"web": {"outcome": "confirmed"}},
        }
        with patch.object(asm, "run_playbook") as run:
            for action in ("extend", "revert"):
                with (
                    self.subTest(action=action),
                    self.assertRaisesRegex(asm.ToolError, "no unconfirmed hosts"),
                ):
                    self.server.t_job({"id": "aabbccdd", "action": action})
        run.assert_not_called()

    def test_snapshot_uses_copy_destinations_instead_of_controller_headers(self):
        for action in ("ansible.builtin.copy", "ansible.builtin.template"):
            with self.subTest(action=action):
                report = {
                    "tasks": [
                        {
                            "name": "Install a unit",
                            "action": action,
                            "hosts": {
                                "web": {
                                    "status": "changed",
                                    "args": {
                                        "dest": "/etc/systemd/system/example.timer"
                                    },
                                    "diff": {
                                        "after_header": "/tmp/controller/example.timer.j2"
                                    },
                                }
                            },
                        }
                    ]
                }
                plan = asm.summarize_plan(report)["web"]
                self.assertEqual(plan["paths"], {"/etc/systemd/system/example.timer"})
                self.assertEqual(plan["services"], ["example.timer"])

    def test_saved_apply_failure_after_dispatch_and_legacy_record(self):
        jid = "abcd1234"
        (Path(self.server.cfg.jobs) / jid).mkdir()
        self.server.jobs_lock = threading.Lock()
        del self.server._load_job, self.server._set
        self.server._save_job(
            dict(
                id=jid,
                kind="linux",
                tags=["--tags", "web"],
                targets=["web"],
                reviewed_plan_job=self.attempt.parent.name,
                reviewed_plan=asm.approval_scope.plan_id("approved", ["web"], {}, 60),
                status="preparing",
                playbook="test.yml",
            )
        )
        self.server.cfg.observer_socket = "/fixture"
        self.context(patch.object(asm.observer, "request", return_value=True))
        self.server._finish.side_effect = OSError("lost report: private-marker")
        self.server._apply_flow(
            jid,
            "/test.yml",
            "playbooks/test.yml",
            {},
            ["web"],
            60,
            ["ssh"],
            [],
            [],
            "approved",
            self.inventory,
            "Publish a config",
            self.ready,
        )
        self.assertIn("run", self.order)
        with self.assertRaisesRegex(asm.ToolError, "unresolved change " + jid):
            asm.HostLocks(self.server.cfg).acquire(["web"])
        reader = asm.Server.__new__(asm.Server)
        reader.cfg = self.server.cfg
        for status in ("interrupted", "failed"):
            if status == "failed":
                self.server._save_job(
                    dict(
                        id=jid,
                        status=status,
                        playbook="test.yml",
                        targets=["web"],
                        error="lost report",
                    )
                )
            report = reader.t_job({"id": jid})
            self.assertEqual(report.structured["status"], status)
            for message in (str(report), report.structured["reason"]):
                self.assertIn("before retrying", message)
                self.assertIn(
                    "OSError" if status == "interrupted" else "lost report", message
                )
                self.assertNotIn("private-marker", message)
                self.assertNotIn("did not run", message)
            self.assertNotIn("outcomes", report.structured)

    def test_pending_parent_sync_failure_stops_dispatch_and_holds_retries(self):
        self.server.cfg.observer_socket = "/example/observer"
        real_sync = os.fsync
        parent = Path(self.server.cfg.state, "locks")

        def sync(fd):
            if os.path.samestat(os.fstat(fd), parent.stat()):
                raise OSError("parent sync failed: private-marker")
            real_sync(fd)

        with (
            patch.object(asm.observer, "request", return_value=True) as request,
            patch.object(os, "fsync", side_effect=sync),
        ):
            self.run_flow()
        request.assert_not_called()
        self.server._plan.assert_not_called()
        self.launch.assert_not_called()
        failure = self.server._set.call_args.kwargs
        self.assertEqual(failure["error"], "OSError")
        self.assertNotIn("private-marker", str(failure))
        self.server.cfg.observer_socket = None
        self.run_flow()
        self.launch.assert_not_called()
        self.assertIn(
            "observer mode required", self.server._set.call_args.kwargs["error"]
        )

    def test_observed_dispatch_needs_resolved_prior_writers(self):
        self.server.cfg.observer_socket = "/example/observer"
        jobs = Path(self.server.cfg.jobs)
        prior = jobs / "11110000"
        prior.mkdir()
        record = prior / "job.json"
        for index in range(16):
            directory = jobs / f"2222000{index:x}"
            directory.mkdir()
            (directory / "job.json").write_text(
                json.dumps(
                    dict(
                        id=directory.name,
                        type="plan",
                        targets=[],
                        status="done",
                        started=index + 2,
                    )
                )
            )
        with patch.object(asm.observer, "request", return_value=False) as request:
            for status in (
                "running",
                "interrupted",
                "preparing",
                "planning",
                "awaiting-approval",
                "unknown",
            ):
                body = json.dumps(
                    dict(id=prior.name, status=status, started=1, targets=["other"])
                )
                record.write_text(body)
                self.run_flow()
                self.server._plan.assert_not_called()
                request.assert_not_called()
                self.launch.assert_not_called()
                self.assertIn("prior job", self.server._set.call_args.kwargs["error"])
                self.assertEqual(record.read_text(), body)
                self.assertFalse(self.server.host_locks)
            for damaged in (
                "{",
                '{"id":"11110000","status":"running","status":"done"}',
                '{"id":"11110001","status":"done"}',
            ):
                record.write_text(damaged)
                self.run_flow()
                self.server._plan.assert_not_called()
            record.unlink()
            self.run_flow()
            self.server._plan.assert_not_called()
            completed = prior / "saved.json"
            confirmed = {"outcome": "confirmed"}
            completed.write_text(
                json.dumps(
                    dict(
                        id=prior.name,
                        status="done",
                        targets=["web"],
                        results={"web": confirmed},
                    )
                )
            )
            record.symlink_to(completed)
            self.run_flow()
            self.server._plan.assert_not_called()
            record.unlink()
            for fields in (
                dict(status="declined"),
                dict(status="failed", dispatched=False, results={}),
            ):
                record.write_text(json.dumps(dict(id=prior.name, **fields)))
                asm.require_quiescent_history(jobs, "test-job")
            record.write_text(completed.read_text())
            self.run_flow()
            self.server._plan.assert_called_once()
            request.assert_called_once()
            self.launch.assert_not_called()

    def test_done_is_not_a_complete_target_outcome(self):
        self.server.cfg.observer_socket = "/example/observer"
        prior = Path(self.server.cfg.jobs) / "11110000"
        prior.mkdir()
        record = prior / "job.json"
        confirmed = {"outcome": "confirmed"}
        both = {"first": confirmed, "second": confirmed}
        complete = dict(
            id=prior.name, status="done", targets=["first", "second"], results=both
        )
        with patch.object(asm.observer, "request", return_value=False) as request:
            for outcome in (
                "unknown",
                "armed",
                "unverified",
                "not-confirmed",
                "revert-failed",
                "reverted-now",
            ):
                record.write_text(
                    json.dumps(
                        dict(complete, results=dict(both, second={"outcome": outcome}))
                    )
                )
                self.run_flow()
                self.server._plan.assert_not_called()
            for edit in (
                dict(results={}),
                dict(results={"first": confirmed}),
                dict(results=dict(both, extra=confirmed)),
                dict(targets=["first", "second", "second"]),
                dict(status="failed", results={}),
                dict(status="failed", results={}, dispatched=0),
                dict(type="other"),
                dict(type="plan"),
                dict(type="check"),
                dict(dispatched=False),
                dict(status="declined"),
            ):
                record.write_text(json.dumps(dict(complete, **edit)))
                self.run_flow()
                self.server._plan.assert_not_called()
            request.assert_not_called()
            record.write_text(json.dumps(complete))
            self.run_flow()
            self.server._plan.assert_called_once()
            request.assert_called_once()
            self.launch.assert_not_called()

    def test_pending_record_sync_failure_keeps_hold(self):
        self.server.cfg.observer_socket = "/example/observer"
        with (
            patch.object(asm.observer, "request", return_value=True),
            patch.object(
                asm.HostLocks,
                "_sync_dirs",
                side_effect=[None, OSError("record sync failed: private-marker")],
            ),
        ):
            self.run_flow()
        self.launch.assert_not_called()
        failure = self.server._set.call_args.kwargs
        self.assertEqual(failure["error"], "OSError")
        self.assertNotIn("private-marker", str(failure))
        self.assertEqual(asm.pending_jobs(self.server.cfg), ["unknown"])

    def test_failed_launch_precedes_dispatch(self):
        self.launch.side_effect = FileNotFoundError("missing runner: private-marker")
        self.run_flow()
        self.server._finish.assert_not_called()
        failure = self.server._set.call_args.kwargs
        self.assertEqual(failure["status"], "failed")
        self.assertIn("before guarded execution", failure["detail"])
        self.assertEqual(failure["error"], "FileNotFoundError")
        self.assertNotIn("private-marker", str(failure))

    def test_failed_dry_run_skips_the_guarded_apply(self):
        self.server._plan.side_effect = asm.ToolError("dry run failed")
        self.run_flow()
        self.launch.assert_not_called()
        failure = self.server._set.call_args.kwargs
        self.assertEqual(failure["status"], "failed")
        self.assertIn("before guarded execution", failure["detail"])
        self.assertIn("dry run failed", failure["error"])
        self.assertTrue(asm.resolved_record(failure))

    def test_changed_playbook_stops_before_dry_run(self):
        with patch.object(asm, "version_hash", return_value="different"):
            self.run_flow()
        self.server._plan.assert_not_called()
        self.launch.assert_not_called()
        self.assertIn("approved playbook", self.server._set.call_args.kwargs["error"])

    def test_changed_target_inventory_stops_after_dry_run(self):
        with patch.object(
            asm,
            "hosts_of",
            side_effect=[self.inventory, {"web": {"asm_kind": "windows"}}],
        ):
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

    def test_observed_plan_requires_process_success_and_complete_results(self):
        self.server.cfg.observer_socket = "/example/observer"
        for rc, hosts in [(2, {"web": {"status": "ok"}}), (0, {})]:
            report = {"tasks": [{"hosts": hosts}]}
            with patch.object(asm, "run_playbook", return_value=(report, "", rc)):
                with self.assertRaisesRegex(asm.ToolError, "nothing was changed"):
                    asm.Server._plan(
                        self.server, "/test.yml", "web", {}, require_success=rc == 0
                    )

    def test_empty_message_preserves_unreachable_status(self):
        report = {"tasks": [{"hosts": {"web": {"status": "unreachable", "msg": ""}}}]}
        self.assertEqual(
            asm.plan_outcome(asm.summarize_plan(report)["web"]), "unreachable"
        )

    def test_apply_stops_for_unreachable_host_even_with_zero_exit(self):
        server = asm.Server.__new__(asm.Server)
        server.cfg = SimpleNamespace(state=self.server.cfg.project)
        report = {
            "tasks": [
                {"hosts": {"web": {"status": "unreachable", "msg": "no connection"}}}
            ]
        }
        with patch.object(asm, "run_playbook", return_value=(report, "", 0)):
            with self.assertRaisesRegex(asm.ToolError, "UNREACHABLE"):
                server._plan("/test.yml", "web", {}, require_success=True)


class JobHistoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.server = asm.Server.__new__(asm.Server)
        self.server.cfg = SimpleNamespace(
            project=tmp.name,
            jobs=tmp.name,
            state=tmp.name,
            inventory=os.path.join(tmp.name, "inventory.yml"),
        )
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
        self.server._save_job(
            dict(
                id=jid,
                started=started,
                status=status,
                playbook="sample.yml",
                targets=["sample"],
            )
        )

    def test_incomplete_or_damaged_records_do_not_hide_valid_jobs(self):
        for i, body in enumerate(["{", "[]", "{}", '{"started": null}']):
            directory = Path(self.server.cfg.jobs) / f"ffff000{i}"
            directory.mkdir()
            (directory / "job.json").write_text(body)
        for i, bad in enumerate(
            [
                {"started": None},
                {"started": 10**400},
                {"pid": {}},
                {"results": {"sample": {}}},
                {"targets": [None]},
            ]
        ):
            jid = f"eeee000{i}"
            self.record(jid, 200, "running")
            path = Path(self.server.cfg.jobs) / jid / "job.json"
            path.write_text(json.dumps({**json.loads(path.read_text()), **bad}))
        jobs = self.server.t_job({}).structured["jobs"]
        self.assertEqual(len(jobs), 15)
        self.assertEqual(jobs[0]["jobId"], "010100010000")
        status = self.server.t_status({})
        self.assertIn("running jobs: none", status)
        self.assertIn("ffff0000", status.structured["historyBlockers"])
        self.assertIn("eeee0004", status.structured["historyBlockers"])

    def test_recent_jobs_use_start_times_before_limiting_the_list(self):
        result = self.server.t_job({"action": "list"})
        ids = [row["jobId"] for row in result.structured["jobs"]]
        self.assertEqual(len(ids), 15)
        self.assertEqual(ids[:2], ["010100010000", "01010001ffff"])
        self.assertEqual(ids, [line.split()[0] for line in result.splitlines()])

    def test_enrollment_survives_missing_config_and_reports_orphans(self):
        status = self.server.t_status({})
        self.assertFalse(status.structured["enrolled"])
        retained = sorted(os.listdir(self.server.cfg.jobs))
        pending = Path(self.server.cfg.state, "locks", "pending")
        pending.mkdir(parents=True)
        for handler, args in (
            (self.server.t_apply, {}),
            (self.server.t_plan, {}),
            (self.server.t_hands, {}),
            (self.server.t_playbook, {"action": "write"}),
            (self.server.t_hosts, {"action": "add"}),
            (self.server.t_look, {"command": "true"}),
            (self.server.t_look, {"check": "custom"}),
        ):
            with self.assertRaisesRegex(asm.ToolError, "observer mode"):
                handler(args)
        (pending / "observed").write_text("abcd1234\n")
        (pending / ("a" * 64)).write_bytes(b"bad data\xff")
        status = self.server.t_status({})
        self.assertEqual(
            status.structured,
            dict(
                enrolled=True,
                observerConfigured=False,
                pendingJobs=["abcd1234", "unknown"],
                historyBlockers=retained,
            ),
        )
        self.assertIn("required (controller not configured)", status)
        self.assertIn("pending changes: abcd1234, unknown", status)
        self.assertNotIn("bad data", status)
        self.assertIn("running jobs: none", status)
        self.assertTrue(self.server.t_job({}).structured["jobs"])

    def test_status_preserves_stale_records_and_reports_admission_blockers(self):
        jobs = Path(self.server.cfg.jobs)
        for directory in jobs.iterdir():
            path = directory / "job.json"
            row = json.loads(path.read_text())
            row["results"] = {"sample": {"outcome": "confirmed"}}
            path.write_text(json.dumps(row))
        self.assertEqual(self.server.t_status({}).structured["historyBlockers"], [])
        self.record("01010000abcd", 1, "running")
        path = jobs / "01010000abcd" / "job.json"
        path.write_text(json.dumps(dict(json.loads(path.read_text()), pid=12345)))
        saved = path.read_bytes()
        self.record("01010000abce", 2, "interrupted")
        self.record("01010000abcf", 3)
        (jobs / "01010000abcf" / "job.json").write_text(
            '{"id":"01010000abcf","status":"running","status":"declined"}'
        )
        status = self.server.t_status({})
        self.assertEqual(path.read_bytes(), saved)
        self.assertEqual(
            status.structured["historyBlockers"],
            ["01010000abcd", "01010000abce", "01010000abcf"],
        )
        self.assertIn("observer history blockers: 01010000abcd", status)
        with self.assertRaisesRegex(asm.ToolError, "unresolved prior job 01010000abcd"):
            asm.require_quiescent_history(jobs, None)

    def test_status_finds_active_jobs_behind_completed_runs(self):
        self.record("01010000abcd", 99, "running")
        self.assertIn("01010000abcd sample.yml on sample", self.server.t_status({}))


if __name__ == "__main__":
    unittest.main()
