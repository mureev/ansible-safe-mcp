"""OpenWrt guard snapshots and config backups under concurrent use."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm

HERE = Path(__file__).resolve().parent
GUARD = HERE.parent / "server" / "openwrt_guard.sh"


class OpenWrtGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "root"
        (self.root / "etc" / "config").mkdir(parents=True)
        (self.root / "etc" / "config" / "network").write_text(
            "config interface 'lan'\n"
        )
        (self.root / "etc" / "config" / "firewall").write_text("config defaults\n")
        (self.root / "sbin").mkdir()
        reload = self.root / "sbin" / "reload_config"
        reload.write_text("#!/bin/sh\nexit 0\n")
        reload.chmod(0o755)
        self.guard_dir = self.root / "tmp" / "asm-guard"
        self.guard_dir.mkdir(parents=True)
        (self.guard_dir / "guard.sh").write_text(GUARD.read_text())
        self.env = dict(os.environ, R=str(self.root))

    def arm(self):
        return subprocess.Popen(
            ["sh", str(self.guard_dir / "guard.sh"), "arm", "60"],
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

    def stop_timer(self):
        pid_file = self.guard_dir / "timer.pid"
        if pid_file.exists():
            try:
                os.kill(int(pid_file.read_text().strip()), 15)
            except (OSError, ValueError):
                pass

    def guard(self, *args):
        return subprocess.run(
            ["sh", str(self.guard_dir / "guard.sh"), *args],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_restore_keeps_evidence_on_missing_list(self):
        self.assertEqual(self.guard("arm", "30").returncode, 0)
        self.addCleanup(self.stop_timer)
        network = self.root / "etc/config/network"
        original = network.read_bytes()
        network.write_text("changed")
        (self.guard_dir / "config.list").unlink()
        self.assertEqual(self.guard("revert", "manual").returncode, 6)
        self.assertEqual(network.read_bytes(), original)
        self.assertTrue((self.guard_dir / "snapshot.tgz").exists())
        self.assertTrue((self.guard_dir / "reverting").exists())

    def test_nonempty_new_directory_prevents_restore_receipt(self):
        self.assertEqual(self.guard("arm", "30").returncode, 0)
        self.addCleanup(self.stop_timer)
        (self.root / "sbin/reload_config").write_text(
            '#!/bin/sh\ntouch "$R/reloaded"\n'
        )
        network = self.root / "etc/config/network"
        original = network.read_bytes()
        network.write_text("changed")
        staged = self.root / "tmp/.uci"
        staged.mkdir()
        (staged / "network").touch()
        added = self.root / "etc/config/new"
        added.mkdir()
        (added / "keep").touch()
        self.assertEqual(self.guard("revert", "manual").returncode, 6)
        self.assertEqual(network.read_bytes(), original)
        self.assertFalse(staged.exists())
        self.assertTrue((self.root / "reloaded").exists())
        self.assertTrue((added / "keep").exists())
        self.assertTrue((self.guard_dir / "snapshot.tgz").exists())

    def test_restore_compares_config_names_literally(self):
        self.assertEqual(self.guard("arm", "30").returncode, 0)
        self.addCleanup(self.stop_timer)
        added = self.root / "etc/config/net.work"
        added.touch()
        pattern = self.root / "etc/config/net.*"
        pattern.touch()
        self.assertEqual(self.guard("revert", "manual").returncode, 0)
        self.assertFalse(added.exists())
        self.assertFalse(pattern.exists())

    def test_timeout_keeps_recovery_data_if_reload_fails(self):
        (self.root / "sbin/reload_config").write_text("#!/bin/sh\nexit 1\n")
        self.assertEqual(self.guard("arm", "2").returncode, 0)
        locked = self.root / "etc/config/locked"
        locked.touch()
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if (
                "reload incomplete (timeout)"
                in (self.guard_dir / "guard.log").read_text()
            ):
                break
            time.sleep(0.05)
        else:
            self.fail("timer did not report the failed reload")
        self.assertFalse(locked.exists())
        self.assertTrue((self.guard_dir / "snapshot.tgz").is_file())
        self.assertTrue((self.guard_dir / "reverting").is_file())

    def test_missing_reload_preserves_snapshot_across_conflicting_requests(self):
        (self.root / "sbin/reload_config").unlink()
        (self.guard_dir / "last").write_text("reverted earlier (manual)")
        self.assertEqual(self.guard("arm", "10").returncode, 0)
        self.addCleanup(self.stop_timer)
        files = [
            self.guard_dir / name for name in ("config.list", "snapshot.tgz", "last")
        ]
        before = [f.read_bytes() for f in files]
        self.assertEqual(self.guard("revert", "manual").returncode, 6)
        for args in (("cancel",), ("revert", "manual"), ("arm", "10")):
            reply = self.guard(*args)
            self.assertNotEqual(reply.returncode, 0)
            self.assertNotIn("reverted", reply.stdout)
            self.assertEqual([f.read_bytes() for f in files], before)
        self.assertTrue((self.guard_dir / "reverting").exists())
        self.assertIn("incomplete", self.guard("status").stdout)

    def run_change(self, failure, override=None):
        """Use the real controller and guard on a temporary filesystem with synthetic transport."""
        sys.path.insert(0, str(GUARD.parent))
        self.addCleanup(sys.path.pop, 0)
        import ansible_safe_mcp as asm

        server = asm.Server.__new__(asm.Server)
        server.cfg = SimpleNamespace(jobs=str(self.root), known_hosts="fixture")
        (self.root / "job").mkdir(exist_ok=True)
        server.audit = Mock()
        server._load_job = Mock(return_value={})
        server._save_job = Mock()
        inventory = {"fixture": dict(asm_look_user="reader", asm_change_user="writer")}
        self.addCleanup(self.stop_timer)

        def ssh(host, user, kh, command, **kwargs):
            if command.startswith("uci show"):
                return 0, "fixture"
            if command == "true":
                return int(failure == "check"), ""
            self.assertIn('"$R"/tmp/asm-guard/guard.sh', command)
            reply = subprocess.run(
                ["sh", "-c", command],
                env=self.env,
                input=kwargs.get("stdin", ""),
                capture_output=True,
                text=True,
                timeout=10,
            )
            if override and "stdin" not in kwargs:
                return override
            return reply.returncode, reply.stdout + reply.stderr

        def apply(*args, **kwargs):
            (self.root / "etc/config/network").write_text("new settings")
            if failure == "apply":
                return None, "failed", 1
            return (
                {
                    "tasks": [
                        dict(action="raw", hosts={"fixture": dict(status="changed")})
                    ]
                },
                "",
                0,
            )

        with (
            patch.object(asm, "load_inventory"),
            patch.object(asm, "hosts_of", return_value=inventory),
            patch.object(asm.routeros, "ssh_exec", side_effect=ssh),
            patch.object(asm, "run_playbook", side_effect=apply),
            patch.object(asm.time, "sleep"),
        ):
            server._run_openwrt("job", "fixture", "vars", ["fixture"], [], 10)
        return server._save_job.call_args.args[0]["results"]["fixture"]

    def test_failed_reload_does_not_report_recovery(self):
        (self.root / "sbin/reload_config").write_text("#!/bin/sh\nexit 1\n")
        result = self.run_change("check")
        self.assertEqual(result["outcome"], "unknown")
        self.assertIn("manual recovery", result["detail"])
        self.assertTrue((self.guard_dir / "snapshot.tgz").is_file())
        self.assertTrue((self.guard_dir / "reverting").is_file())
        self.assertFalse((self.guard_dir / "last").exists())

    def test_successful_reload_restores_contents_and_cleans_up(self):
        network = self.root / "etc/config/network"
        before = network.read_bytes()
        self.assertEqual(self.run_change("apply")["outcome"], "reverted-now")
        self.assertEqual(network.read_bytes(), before)
        self.assertFalse((self.guard_dir / "snapshot.tgz").exists())
        self.assertEqual(self.run_change(None)["outcome"], "confirmed")
        self.assertEqual(network.read_text(), "new settings")

    def test_controller_rejects_stale_or_failed_responses(self):
        for failure, reply in (
            ("apply", (0, "nothing to revert\nreverted earlier")),
            ("check", (6, "asm-guard: reverted (check-failed)")),
            (None, (1, "asm-guard: cancelled: the change stays")),
        ):
            self.assertEqual(self.run_change(failure, reply)["outcome"], "unknown")

    def test_two_arms_do_not_build_snapshots_over_each_other(self):
        self.addCleanup(self.stop_timer)
        first, second = self.arm(), self.arm()
        out = first.communicate(timeout=30)[0] + second.communicate(timeout=30)[0]
        self.assertEqual(out.count("armed:"), 1, out)
        self.assertTrue(
            "already armed" in out or "another arm is already in progress" in out, out
        )
        with tarfile.open(self.guard_dir / "snapshot.tgz", "r:gz") as snapshot:
            names = snapshot.getnames()
        self.assertIn("etc/config/network", names)
        self.assertIn("etc/config/firewall", names)
        self.assertFalse((self.guard_dir / "snapshot.tgz.new").exists())
        self.assertFalse((self.guard_dir / "arm.lock").exists())

    def test_a_dead_arm_lock_is_broken(self):
        self.addCleanup(self.stop_timer)
        pid = subprocess.Popen(["true"])
        pid.wait()
        (self.guard_dir / "arm.lock").mkdir()
        (self.guard_dir / "arm.lock" / "pid").write_text(str(pid.pid))
        result = subprocess.run(
            ["sh", str(self.guard_dir / "guard.sh"), "arm", "60"],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("armed:", result.stdout)
        self.assertFalse((self.guard_dir / "arm.lock").exists())

    def test_a_lock_without_an_owner_is_not_broken(self):
        (self.guard_dir / "arm.lock").mkdir()
        result = subprocess.run(
            ["sh", str(self.guard_dir / "guard.sh"), "arm", "60"],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("another arm is already in progress", result.stdout)
        self.assertFalse((self.guard_dir / "armed").exists())

    def test_a_failed_snapshot_leaves_no_armed_file(self):
        config = self.root / "etc" / "config"
        config.chmod(0o000)  # the archive cannot read the guarded directory
        self.addCleanup(lambda: config.chmod(0o700))
        if os.geteuid() == 0:
            self.skipTest("root ignores the read-only directory")
        result = subprocess.run(
            ["sh", str(self.guard_dir / "guard.sh"), "arm", "60"],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("snapshot failed", result.stdout)
        self.assertFalse((self.guard_dir / "armed").exists())
        self.assertFalse((self.guard_dir / "snapshot.tgz").exists())
        self.assertFalse((self.guard_dir / "arm.lock").exists())


class OpenWrtBackupTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.host = self.root / "backups" / "router"
        self.server = asm.Server.__new__(asm.Server)
        self.server.cfg = SimpleNamespace(state=tmp.name, known_hosts=None)
        self.server.audit = Mock()
        self.server._resolve = Mock(return_value=["router"])
        inventory = {
            "all": {
                "hosts": {
                    "router": {
                        "asm_kind": "openwrt",
                        "asm_look_user": "look",
                        "asm_change_user": "change",
                    }
                }
            }
        }
        for target, value in (("check_inventory", None), ("load_inventory", inventory)):
            stub = patch.object(asm, target, return_value=value)
            stub.start()
            self.addCleanup(stub.stop)
        self.remote = self.root / "tmp"
        self.remote.mkdir()
        fake = self.root / "sysupgrade"
        fake.write_text("""#!/bin/sh
[ "$1" = -b ] || exit 1
printf '%s' "$PAYLOAD" > "$2" || exit 1
[ "$PAYLOAD" != failure ] || exit 7
touch "$PAYLOAD.ready"
for n in 1 2 3 4 5 6 7 8 9 10; do
    [ -f first.ready ] && [ -f second.ready ] && exit 0
    sleep 0.2
done
exit 8
""")
        fake.chmod(0o700)

    def backup(self):
        return asm.Server.t_backup(self.server, {"hosts": "router", "label": "daily"})

    def test_concurrent_backups_keep_their_own_contents(self):
        # Both remote writes finish before either archive is read.
        current = threading.local()

        def run(payload):
            current.payload = payload
            return self.backup()

        def execute(host, user, known_hosts, command, key):
            if command == "uci export":
                return 0, current.payload.encode(), ""
            result = subprocess.run(
                ["sh", "-c", command.replace("/tmp/", "./tmp/")],
                cwd=self.root,
                env=dict(
                    os.environ,
                    PATH=str(self.root) + ":/usr/bin:/bin",
                    PAYLOAD=current.payload,
                ),
                capture_output=True,
                timeout=5,
            )
            return result.returncode, result.stdout, result.stderr.decode()

        with (
            patch.object(asm.routeros, "ssh_exec_bytes", side_effect=execute),
            patch.object(asm.time, "strftime", return_value="stamp"),
            ThreadPoolExecutor(2) as pool,
        ):
            first, second = pool.map(run, ("first", "second"))
            failure = run("failure")
        self.assertIn("FAILED: sysupgrade -b: exit 7", failure)
        self.assertNotIn("sysupgrade.tar.gz", failure)
        self.assertEqual(list(self.remote.iterdir()), [])
        self.assertEqual(len(list(self.host.iterdir())), 3)
        for payload, report in (
            ("first", first),
            ("second", second),
            ("failure", failure),
        ):
            (directory,) = [d for d in self.host.iterdir() if f"saved {d}/" in report]
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            expected = ["uci-export.txt"]
            if payload != "failure":
                expected.append("sysupgrade.tar.gz")
            self.assertCountEqual([p.name for p in directory.iterdir()], expected)
            for name in expected:
                path = directory / name
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(path.read_bytes(), payload.encode())
                self.assertIn(hashlib.sha256(payload.encode()).hexdigest()[:16], report)

    def test_timeout_records_no_archive_and_does_not_retry(self):
        results = [(124, b"partial", "timed out"), (124, b"", "timed out")]
        with patch.object(asm.routeros, "ssh_exec_bytes", side_effect=results) as ssh:
            report = self.backup()
        self.assertEqual(ssh.call_count, 2)
        self.assertIn("FAILED: sysupgrade -b: exit 124", report)
        self.assertIn("FAILED: uci export: exit 124", report)
        self.assertNotIn("partial", report)
        self.assertFalse(self.host.exists())

    def test_existing_links_cannot_redirect_a_backup(self):
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir(mode=0o755)
        self.host.parent.mkdir()
        self.host.symlink_to(elsewhere)
        with self.assertRaises(OSError):
            asm.save_backup(
                self.host.parent, "router", "stamp", [("file", b"value", False)]
            )
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.host.unlink()
        self.host.mkdir()
        (self.host / "stamp").symlink_to(elsewhere)
        saved = asm.save_backup(
            self.host.parent, "router", "stamp", [("file", b"value", False)]
        )
        self.assertEqual(Path(saved, "file").read_bytes(), b"value")
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_local_failure_removes_only_the_new_set(self):
        files = [("one", b"first", False), ("two", b"second", False)]
        saved = asm.save_backup(self.host.parent, "router", "stamp", files)
        original = os.open

        def fail_second(name, *args, **kwargs):
            if name == "two":
                raise OSError("disk full")
            return original(name, *args, **kwargs)

        with (
            patch.object(os, "open", side_effect=fail_second),
            self.assertRaisesRegex(OSError, "disk full"),
        ):
            asm.save_backup(self.host.parent, "router", "stamp", files)
        self.assertEqual(list(self.host.iterdir()), [Path(saved)])
        self.assertEqual(Path(saved, "one").read_bytes(), b"first")
        self.assertEqual(Path(saved, "two").read_bytes(), b"second")


if __name__ == "__main__":
    unittest.main(verbosity=2)
