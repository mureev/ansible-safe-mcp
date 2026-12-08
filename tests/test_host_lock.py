"""One guarded run per host across clients."""

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm


class HostLockTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = SimpleNamespace(state=self.tmp.name)

    def test_one_host_cannot_be_changed_twice(self):
        first = asm.HostLocks(self.cfg)
        first.acquire(["web"])
        self.addCleanup(first.release)
        second = asm.HostLocks(self.cfg)
        with self.assertRaisesRegex(asm.ToolError, "already running on web"):
            second.acquire(["web"])

    def test_release_lets_the_next_client_in(self):
        first = asm.HostLocks(self.cfg)
        first.acquire(["web"])
        first.release()
        second = asm.HostLocks(self.cfg)
        second.acquire(["web"])
        second.release()

    def test_different_hosts_run_in_parallel(self):
        first = asm.HostLocks(self.cfg)
        first.acquire(["web"])
        second = asm.HostLocks(self.cfg)
        second.acquire(["worker"])
        first.release()
        second.release()

    def test_a_multi_host_run_takes_all_of_them(self):
        first = asm.HostLocks(self.cfg)
        first.acquire(["web", "worker"])
        second = asm.HostLocks(self.cfg)
        with self.assertRaisesRegex(asm.ToolError, "already running on worker"):
            second.acquire(["worker"])
        first.release()

    def test_lock_files_are_private(self):
        locks = asm.HostLocks(self.cfg)
        locks.acquire(["web"])
        self.addCleanup(locks.release)
        mode = stat.S_IMODE(os.stat(Path(self.tmp.name) / "locks" / "web.lock").st_mode)
        self.assertEqual(mode, 0o600)


if __name__ == "__main__":
    unittest.main(verbosity=2)
