"""The OpenWrt guard prepares its snapshot atomically and admits one arm at a time."""

import os
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
GUARD = HERE.parent / "server" / "openwrt_guard.sh"


class OpenWrtGuardTest(unittest.TestCase):
    def test_installer_refuses_link_or_foreign_directory(self):
        sys.path.insert(0, str(GUARD.parent))
        self.addCleanup(sys.path.pop, 0)
        import ansible_safe_mcp as asm
        command = asm.OPENWRT_INSTALL % (60, "fixture")
        def verify(prefix):
            result = subprocess.run(["sh", "-c", prefix + command], env=self.env, input="exit 0",
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 5)
        verify("id() { echo foreign; }; ")
        self.guard_dir.chmod(0o777)
        verify("")
        target = self.guard_dir.rename(self.guard_dir.with_name("other"))
        self.guard_dir.symlink_to(target)
        verify("")

    def test_inaccessible_openwrt_status_is_unknown(self):
        sys.path.insert(0, str(GUARD.parent))
        import ansible_safe_mcp as asm
        self.addCleanup(sys.path.pop, 0)
        script = self.guard_dir / "guard.sh"
        script.chmod(0)
        if os.geteuid() == 0:
            script.unlink()
        result = subprocess.run(["sh", "-c", asm.READS["openwrt"]["guard"]], env=self.env,
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("UNKNOWN", result.stdout)
        self.assertNotIn("not armed", result.stdout)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "root"
        (self.root / "etc" / "config").mkdir(parents=True)
        (self.root / "etc" / "config" / "network").write_text("config interface 'lan'\n")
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
            ["sh", str(self.guard_dir / "guard.sh"), "arm", "60", "fixture"],
            env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def stop_timer(self):
        pid_file = self.guard_dir / "timer.pid"
        if pid_file.exists():
            try:
                os.kill(int(pid_file.read_text().strip()), 15)
            except (OSError, ValueError):
                pass

    def test_path_comparison_must_work_before_arm(self):
        tool = self.root / "sort"
        tool.write_text("#!/bin/sh\nexit 1\n")
        tool.chmod(0o755)
        self.env["PATH"] = str(self.root) + os.pathsep + os.environ["PATH"]
        self.addCleanup(self.stop_timer)
        with self.arm() as process:
            output, _ = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 5, output)
        self.assertFalse((self.guard_dir / "armed").exists())
        self.assertFalse((self.guard_dir / "snapshot.tgz").exists())

    def test_reload_cannot_discard_a_restored_path(self):
        self.addCleanup(self.stop_timer)
        reload = self.root / "sbin/reload_config"
        reload.write_text('#!/bin/sh\nrm -f "$R/etc/config/network"\n')

        def call(*args):
            return subprocess.run(["sh", str(self.guard_dir / "guard.sh"), *args],
                                  env=self.env, capture_output=True, text=True, timeout=10)

        self.assertEqual(call("arm", "60", "demo").returncode, 0)
        failed = call("revert", "manual", "demo")
        self.assertEqual(failed.returncode, 6)
        self.assertNotIn("state=reverted", failed.stdout)
        self.assertFalse((self.root / "etc/config/network").exists())
        self.assertTrue((self.guard_dir / "snapshot.tgz").exists())
        self.assertTrue((self.guard_dir / "reverting").exists())
        reload.write_text("#!/bin/sh\nexit 0\n")
        self.assertIn("state=reverted", call("revert", "manual", "demo").stdout)
        self.assertTrue((self.root / "etc/config/network").is_file())

    def test_extra_guarded_files_prevent_a_false_restore_receipt(self):
        self.addCleanup(self.stop_timer)

        def call(*args):
            return subprocess.run(["sh", str(self.guard_dir / "guard.sh"), *args],
                                  env=self.env, capture_output=True, text=True, timeout=10)

        (self.root / "sbin/reload_config").write_text('#!/bin/sh\ntouch "$R/reloaded"\n')
        for folder in ("crontabs", "nftables.d"):
            job = folder.replace(".", "-")
            directory = self.root / "etc" / folder
            directory.mkdir()
            existing = directory / "original"
            existing.write_text("before")
            self.assertEqual(call("arm", "60", job).returncode, 0)
            existing.write_text("changed")
            extra = directory / "new entry"
            extra.write_text("unowned")
            result = call("revert", "manual", job)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("state=reverted", result.stdout)
            self.assertEqual(existing.read_text(), "before")
            self.assertEqual(extra.read_text(), "unowned")
            self.assertTrue((self.guard_dir / "snapshot.tgz").exists())
            self.assertTrue((self.guard_dir / "reverting").exists())
            self.assertFalse((self.root / "reloaded").exists())
            extra.unlink()
            self.assertIn("state=reverted", call("revert", "manual", job).stdout)
            (self.root / "reloaded").unlink()

    def test_only_the_current_job_can_cancel_or_restore_and_failed_reload_is_retryable(self):
        self.addCleanup(self.stop_timer)
        def call(*args):
            return subprocess.run(["sh", str(self.guard_dir / "guard.sh"), *args], env=self.env,
                                  capture_output=True, text=True, timeout=10)
        self.assertIn("id=old", call("arm", "60", "old").stdout)
        self.assertIn("state=confirmed", call("cancel", "old").stdout)
        self.assertIn("id=new", call("arm", "60", "new").stdout)
        config = self.root / "etc/config/network"
        original = config.read_text()
        config.write_text("changed")
        self.assertNotEqual(call("cancel", "old").returncode, 0)
        self.assertNotEqual(call("revert", "timeout", "old").returncode, 0)
        self.assertEqual(config.read_text(), "changed")
        archive = self.guard_dir / "snapshot.tgz"
        previous = archive.read_bytes()
        subprocess.run(["tar", "-C", str(self.root), "-czf", str(archive), "etc/config"], check=True)
        config.write_text("later")
        self.assertNotEqual(call("revert", "manual", "new").returncode, 0)
        self.assertEqual(config.read_text(), "later")
        archive.write_bytes(previous)
        config.write_text("changed")
        for file in ("config.list", "snapshot.tgz"):
            saved = self.guard_dir / file
            data = saved.read_bytes()
            saved.write_bytes(b"")
            self.assertNotEqual(call("revert", "manual", "new").returncode, 0)
            self.assertEqual(config.read_text(), "changed")
            self.assertFalse((self.guard_dir / "timer.pid").exists())
            saved.write_bytes(data)
        reload = self.root / "sbin/reload_config"
        reload.write_text("#!/bin/sh\nexit 1\n")
        self.assertNotEqual(call("revert", "manual", "new").returncode, 0)
        self.assertTrue((self.guard_dir / "snapshot.tgz").exists())
        self.assertTrue((self.guard_dir / "reverting").exists())
        reload.write_text("#!/bin/sh\nexit 0\n")
        self.assertIn("state=reverted\nid=new", call("revert", "manual", "new").stdout)
        self.assertEqual(config.read_text(), original)
        self.assertNotIn("state=reverted", call("revert", "manual", "new").stdout)

    def test_timeout_executes_the_installed_guard(self):
        self.addCleanup(self.stop_timer)
        installed = self.guard_dir / "guard.sh"
        installed.unlink()
        installer = self.guard_dir / "installer"
        installer.write_text(GUARD.read_text())
        result = subprocess.run(["sh", str(installer), "arm", "2", "fixture"], env=self.env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(installed.read_text(), GUARD.read_text())
        config = self.root / "etc/config/network"
        original = config.read_text()
        config.write_text("changed")
        for _ in range(100):
            if (self.guard_dir / "last").exists():
                break
            time.sleep(0.1)
        self.assertEqual(config.read_text(), original)
        self.assertIn("reverted", (self.guard_dir / "last").read_text())

    def test_existing_snapshot_cannot_be_replaced_even_without_a_marker(self):
        snapshot = self.guard_dir / "snapshot.tgz"
        snapshot.write_bytes(b"previous-job")
        listing = self.guard_dir / "config.list"
        listing.write_bytes(b"previous-list")
        script = """
        set -e
        cd "$R/tmp/asm-guard"
        ln snapshot.tgz snapshot.tgz.new.$$
        ln config.list config.list.new.$$
        exec sh ./guard.sh arm 60 fixture
        """
        contender = subprocess.run(["sh", "-c", script], env=self.env, capture_output=True, timeout=10)
        self.assertEqual(contender.returncode, 3, contender.stderr)
        self.assertEqual(snapshot.read_bytes(), b"previous-job")
        self.assertEqual(listing.read_bytes(), b"previous-list")
        self.assertFalse(list(self.guard_dir.glob("stage.*")))
        self.assertFalse((self.guard_dir / "armed").exists())
        self.assertFalse((self.guard_dir / "timer.pid").exists())

    def test_orphan_listing_prevents_publishing_a_new_snapshot(self):
        listing = self.guard_dir / "config.list"
        listing.write_bytes(b"previous-list")
        self.addCleanup(self.stop_timer)
        contender = self.arm()
        out = contender.communicate(timeout=10)[0]
        self.assertEqual(contender.returncode, 3, out)
        self.assertEqual(listing.read_bytes(), b"previous-list")
        self.assertFalse((self.guard_dir / "snapshot.tgz").exists())
        self.assertFalse((self.guard_dir / "armed").exists())

    def test_two_arms_do_not_build_snapshots_over_each_other(self):
        self.addCleanup(self.stop_timer)
        first, second = self.arm(), self.arm()
        out = first.communicate(timeout=30)[0] + second.communicate(timeout=30)[0]
        self.assertEqual(out.count("state=armed"), 1, out)
        self.assertEqual(sorted([first.returncode, second.returncode]), [0, 3], out)
        self.assertTrue("already armed" in out or "another arm is already in progress" in out, out)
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
            ["sh", str(self.guard_dir / "guard.sh"), "arm", "60", "fixture"],
            env=self.env, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("state=armed", result.stdout)
        self.assertFalse((self.guard_dir / "arm.lock").exists())

    def test_a_lock_without_an_owner_is_not_broken(self):
        (self.guard_dir / "arm.lock").mkdir()
        result = subprocess.run(
            ["sh", str(self.guard_dir / "guard.sh"), "arm", "60", "fixture"],
            env=self.env, capture_output=True, text=True, timeout=30)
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
            ["sh", str(self.guard_dir / "guard.sh"), "arm", "60", "fixture"],
            env=self.env, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("snapshot failed", result.stdout)
        self.assertFalse((self.guard_dir / "armed").exists())
        self.assertFalse((self.guard_dir / "snapshot.tgz").exists())
        self.assertFalse((self.guard_dir / "arm.lock").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
