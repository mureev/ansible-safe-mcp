"""Offline recovery journeys with disposable files and simulated remote execution."""

import hashlib
import io
import os
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm


class RecoveryJourneys(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.server = asm.Server.__new__(asm.Server)
        self.server.cfg = SimpleNamespace(
            state=tmp.name, jobs=tmp.name, known_hosts=None
        )
        self.server.audit = Mock()

    def test_F5_restore_requested_files_and_discard_failed_transfer(self):
        files = {"site/index.html": b"Welcome", "site/logo.bin": b"\x00\xff"}
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            for name, contents in files.items():
                member = tarfile.TarInfo(name)
                member.size = len(contents)
                archive.addfile(member, io.BytesIO(contents))
        payload = stream.getvalue()
        host = dict(asm_kind="linux", asm_look_user="reader", asm_change_user="writer")
        inventory = {"all": {"hosts": {"web": host}}}
        self.server._resolve = Mock(return_value=["web"])
        request = dict(hosts="web", paths=["/" + name for name in files])
        with (
            patch.object(asm, "check_inventory"),
            patch.object(asm, "load_inventory", return_value=inventory),
            patch.object(asm.routeros, "ssh_exec_bytes") as transfer,
        ):
            transfer.return_value = (1, payload[:32], "short read")
            failed = self.server.t_backup(request)
            self.assertIn("FAILED: tar: exit 1", failed)
            self.assertNotIn("saved ", failed)
            self.assertFalse(list(self.root.rglob("*.tar.gz")))
            transfer.return_value = (0, payload, "")
            report = self.server.t_backup(request)
            self.assertEqual(
                transfer.call_args.args[3].split("-- ")[1].split(), request["paths"]
            )

        (saved,) = (self.root / "backups" / "web").glob("*/files.tar.gz")
        self.assertIn(f"saved {saved}", report)
        self.assertIn(hashlib.sha256(payload).hexdigest()[:16], report)
        self.assertNotIn("Welcome", report)
        target = self.root / "restored"
        with tarfile.open(saved, "r:gz") as archive:
            self.assertCountEqual(archive.getnames(), files)
            for name, contents in files.items():
                path = target / name
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(name) as source:
                    path.write_bytes(source.read())
                self.assertEqual(path.read_bytes(), contents)

    def test_F6_observed_recovery(self):
        self.check_recovery(observer_plan="bound")

    def test_F6_ordinary_recovery(self):
        self.check_recovery()

    def check_recovery(self, **mode):
        job_id = "abc12345"
        (self.root / job_id).mkdir()
        self.server.jobs_lock = threading.Lock()
        self.server._save_job(
            dict(
                id=job_id,
                status="done",
                kind="linux",
                **mode,
                targets=["web", "peer"],
                playbook="site.yml",
                window=600,
                results={
                    "web": {"outcome": "revert-failed"},
                    "peer": {"outcome": "confirmed"},
                },
            )
        )
        page = self.root / "index.html"
        page.write_text("Unavailable")
        snapshot = self.root / "snapshot"
        snapshot.write_text("Welcome")

        def recover(cfg, playbook, variables, timeout):
            (play,) = yaml.safe_load(Path(playbook).read_text())
            self.assertEqual(play["hosts"], "web")
            (task,) = play["tasks"]
            self.assertEqual(task["rollbacktimer.guard.revert"]["id"], job_id)
            if restored:
                snapshot.replace(page)
            return doc, "", rc

        last = f"reverted 2026-01-01T00:00:00Z {job_id} (reverted on request) "
        with patch.dict(os.environ, ANSIBLE_HOME=str(self.root)):
            from plugins.callback.asm_json import CallbackModule

            callback = CallbackModule()
        callback.progress = None
        action = "rollbacktimer.guard.revert"
        callback.v2_playbook_on_task_start(Mock(action=action), False)
        result = Mock()
        result._host.get_name.return_value = "web"
        result._task.no_log = False
        result._task.args = {}
        result._result = dict(state="reverted", id=job_id, changed=True, last=last)
        callback.v2_runner_on_ok(result)
        callback._display = Mock()
        stats = Mock(processed={"web": 1})
        stats.summarize.return_value = {"ok": 1}
        callback.v2_playbook_on_stats(stats)
        success = asm.parse_json_output(callback._display.display.call_args.args[0])
        task = success["tasks"][0]
        valid = task["hosts"]["web"]
        callback.v2_runner_on_ok(result)
        self.assertTrue(callback.tasks[0]["duplicate_host"])

        request = dict(id=job_id, action="revert")
        restored = False
        invalid = [
            (None, -1),
            ([], 0),
            ({"tasks": []}, 0),
            ({"tasks": [None]}, 0),
            ({"tasks": [task, task]}, 0),
            ({"tasks": callback.tasks}, 0),
            ({"tasks": [dict(task, action="other")]}, 0),
            ({"tasks": [{"hosts": task["hosts"]}]}, 0),
            ({"tasks": [task]}, 1),
        ]
        for hosts in (
            {},
            [],
            {"peer": valid},
            {"web": valid, "peer": valid},
            {"web": valid, "extra": valid},
            {"web": None},
            {"web": dict(valid, id="abc12346")},
            {"web": dict(valid, id=None)},
            {"web": dict(valid, status="failed")},
            {"web": dict(valid, state="confirmed")},
            {"web": dict(valid, last=[])},
            {"web": dict(valid, last=last.replace(job_id, "abc12346"))},
            {"web": dict(valid, last=last.replace("reverted on request", "timeout"))},
            {"web": dict(valid, last="confirmed")},
            {"web": dict(valid, changed=False)},
            {"web": dict(valid, changed=1)},
            {"web": dict(valid, status="ok")},
            {"web": {k: v for k, v in valid.items() if k != "changed"}},
            {"web": dict(state="reverted", status="ok")},
        ):
            invalid.append(({"tasks": [dict(task, hosts=hosts)]}, 0))
        with patch.object(asm, "run_playbook", side_effect=recover) as run:
            for doc, rc in invalid:
                with self.subTest(doc=doc, rc=rc):
                    uncertain = self.server.t_job(request).structured
                    self.assertEqual(uncertain["actionOutcomes"], {"web": "unverified"})
                    status = self.server.t_job(dict(id=job_id)).structured
                    self.assertEqual(
                        status["outcomes"],
                        {"web": "revert-failed", "peer": "confirmed"},
                    )
                    self.assertEqual(page.read_text(), "Unavailable")
            restored = True
            doc, rc = success, 0
            recovered = self.server.t_job(request).structured
            self.assertEqual(recovered["actionOutcomes"], {"web": "reverted"})
            status = self.server.t_job(dict(id=job_id)).structured
            self.assertEqual(status["jobId"], job_id)
            self.assertEqual(
                status["outcomes"], {"web": "reverted-now", "peer": "confirmed"}
            )
            saved = self.server._load_job(job_id)
            self.assertEqual(saved["results"]["web"]["detail"], "")
            self.assertEqual(page.read_text(), "Welcome")
            with self.assertRaisesRegex(asm.ToolError, "no unconfirmed hosts"):
                self.server.t_job(request)
            self.assertEqual(run.call_count, len(invalid) + 1)

    def test_F6_multiple_targets_and_legacy_results(self):
        hosts = ["web", "worker"]
        receipt = dict(state="reverted", status="changed", changed=True, id="abc12345")

        def outcomes(entries, rc=0):
            doc = {
                "tasks": [{"action": "rollbacktimer.guard.revert", "hosts": entries}]
            }
            results = asm.revert_receipts(doc, hosts, "abc12345", rc)
            return {h: e["state"] for h, e in results.items()}

        self.assertEqual(
            outcomes(dict(web=receipt)), dict.fromkeys(hosts, "unverified")
        )
        self.assertEqual(
            outcomes(dict(worker=receipt, web=receipt)),
            dict.fromkeys(hosts, "reverted"),
        )
        idle = dict(state="idle", status="ok")
        self.assertEqual(
            outcomes(dict(worker=idle, web=receipt)),
            dict(worker="idle", web="reverted"),
        )
        failed = dict(receipt, state="revert-failed", status="failed")
        self.assertEqual(
            outcomes(dict(worker=failed, web=receipt), 1),
            dict(worker="revert-failed", web="unverified"),
        )


if __name__ == "__main__":
    unittest.main()
