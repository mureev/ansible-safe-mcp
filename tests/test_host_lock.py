"""One guarded run per physical host across clients."""

import base64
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

    def alias_cfg(self):
        """Two routes to one device under different names, both pinned to the same SSH host key."""
        state = Path(self.tmp.name)
        inventory = state / "hosts.yml"
        inventory.write_text(
            "all:\n  hosts:\n"
            "    direct:\n      ansible_host: 192.0.2.10\n      ansible_port: 22\n"
            "    tunnel:\n      ansible_host: 127.0.0.1\n      ansible_port: 2202\n"
            "    other:\n      ansible_host: 192.0.2.20\n      ansible_port: 22\n")
        key = base64.b64encode(b"a synthetic SSH host key blob").decode()
        known_hosts = state / "known_hosts"
        known_hosts.write_text(
            "192.0.2.10 ssh-ed25519 %s\n"
            "[127.0.0.1]:2202 ssh-ed25519 %s\n"
            "192.0.2.20 ssh-ed25519 %s\n" % (key, key, key + "x"))
        return SimpleNamespace(state=self.tmp.name, inventory=str(inventory), known_hosts=str(known_hosts))

    def test_aliases_of_one_device_share_a_lock(self):
        cfg = self.alias_cfg()
        first = asm.HostLocks(cfg)
        first.acquire(["direct"])
        self.addCleanup(first.release)
        second = asm.HostLocks(cfg)
        with self.assertRaisesRegex(asm.ToolError, r"already running on direct \(the same host as tunnel\)"):
            second.acquire(["tunnel"])

    def test_a_different_device_still_runs_in_parallel(self):
        cfg = self.alias_cfg()
        first = asm.HostLocks(cfg)
        first.acquire(["direct"])
        second = asm.HostLocks(cfg)
        second.acquire(["other"])
        first.release()
        second.release()

    def test_two_aliases_in_one_run_take_the_shared_key_once(self):
        cfg = self.alias_cfg()
        locks = asm.HostLocks(cfg)
        locks.acquire(["direct", "tunnel"])
        locks.release()


if __name__ == "__main__":
    unittest.main(verbosity=2)
