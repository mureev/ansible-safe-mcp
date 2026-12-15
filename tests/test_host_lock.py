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

    def test_observed_crash_blocks_even_ordinary_clients_until_reconciliation(self):
        import subprocess
        probe = """
import os, sys
from types import SimpleNamespace
import ansible_safe_mcp as asm
locks = asm.HostLocks(SimpleNamespace(state=sys.argv[1], observer_socket="/fixture"))
locks.acquire(["web"])
locks.reserve("abcde123")
os._exit(42)
"""
        result = subprocess.run([sys.executable, "-B", "-c", probe, self.tmp.name],
                                cwd=Path(asm.__file__).parent, timeout=15)
        self.assertEqual(result.returncode, 42)
        for endpoint in (None, "/fixture"):
            contender = asm.HostLocks(SimpleNamespace(state=self.tmp.name, observer_socket=endpoint))
            with self.assertRaisesRegex(asm.ToolError, "unresolved change abcde123"):
                contender.acquire(["database"])
            self.assertFalse(contender.fds)

    def test_unsettled_alias_blocks_observation_and_same_device(self):
        cfg = self.alias_cfg()
        enrolled = asm.HostLocks(SimpleNamespace(state=self.tmp.name, observer_socket="/fixture"))
        held = enrolled
        held.acquire(["direct", "other"])
        try:
            held.reserve("abcde123")
            for outcomes in ({}, {"direct": "confirmed"}, {"direct": "confirmed", "other": "reverted-now"}):
                held.settle("abcde123", ["direct", "other"],
                            {host: {"outcome": value} for host, value in outcomes.items()})
                self.assertTrue(all(Path(path).exists() for path in held.pending))
        finally:
            held.release()
        for client, host in ((cfg, "tunnel"), (cfg, "other"),
                             (SimpleNamespace(state=self.tmp.name, observer_socket="/fixture"), "database")):
            with self.assertRaisesRegex(asm.ToolError, "unresolved change abcde123"):
                asm.HostLocks(client).acquire([host])
        with self.assertRaisesRegex(asm.ToolError, "unresolved change"):
            asm.HostLocks(cfg).acquire(["database"])

    def test_confirmed_job_does_not_restore_unobserved_admission(self):
        observed = SimpleNamespace(state=self.tmp.name, observer_socket="/fixture")
        ordinary = asm.HostLocks(self.cfg)
        held = asm.HostLocks(observed)
        held.acquire(["web"])
        try:
            held.reserve("abcde123")
            held.settle("abcde123", ["web"], {"web": {"outcome": "confirmed"}})
        finally:
            held.release()
        self.assertEqual(asm.pending_jobs(self.cfg), [])
        with self.assertRaisesRegex(asm.ToolError, "observer mode required"):
            ordinary.acquire(["database"])
        held.acquire(["web"])
        held.release()

    def test_release_lets_the_next_client_in(self):
        first = asm.HostLocks(self.cfg)
        first.acquire(["web"])
        first.release()
        second = asm.HostLocks(self.cfg)
        second.acquire(["web"])
        second.release()

    def test_worker_outlives_controller_lock_handles(self):
        import subprocess
        observed = SimpleNamespace(state=self.tmp.name, observer_socket="/fixture")
        for cfg, target in ((self.cfg, "web"), (observed, "database")):
            held = asm.HostLocks(cfg)
            held.acquire(["web"])
            self.addCleanup(held.release)
            with subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read(1)"],
                                  stdin=subprocess.PIPE, start_new_session=True,
                                  pass_fds=tuple(held.fds)) as worker:
                try:
                    held.release()
                    contender = asm.HostLocks(self.cfg)
                    self.addCleanup(contender.release)
                    with self.assertRaises(asm.ToolError):
                        contender.acquire([target])
                finally:
                    worker.communicate(b"x", timeout=10)
            self.assertEqual(worker.returncode, 0)
            if cfg is observed:
                with self.assertRaisesRegex(asm.ToolError, "observer mode required"):
                    contender.acquire([target])
            else:
                contender.acquire([target])
                contender.release()

    def test_observation_excludes_other_targets_across_processes(self):
        import subprocess
        observed = SimpleNamespace(state=self.tmp.name, observer_socket="/fixture")
        for first, second in ((self.cfg, observed), (observed, observed), (observed, self.cfg)):
            held = asm.HostLocks(first)
            held.acquire(["web"])
            try:
                probe = """
import sys
from types import SimpleNamespace
import ansible_safe_mcp as asm
locks = asm.HostLocks(SimpleNamespace(state=sys.argv[1], observer_socket=sys.argv[2] or None))
try:
    locks.acquire(["database"])
except asm.ToolError as error:
    if "independent observation" in str(error) and not locks.fds:
        sys.exit(0)
sys.exit(1)
"""
                subprocess.run([sys.executable, "-B", "-c", probe, self.tmp.name,
                                getattr(second, "observer_socket", "")],
                               cwd=Path(asm.__file__).parent, check=True, timeout=15)
            finally:
                held.release()
            next_run = asm.HostLocks(observed)
            next_run.acquire(["database"])
            next_run.release()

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
