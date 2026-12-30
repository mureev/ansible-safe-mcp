"""One guarded run per physical host across clients."""

import base64
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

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
        result = subprocess.run(
            [sys.executable, "-B", "-c", probe, self.tmp.name],
            cwd=Path(asm.__file__).parent,
            timeout=15,
        )
        self.assertEqual(result.returncode, 42)
        for endpoint in (None, "/fixture"):
            contender = asm.HostLocks(
                SimpleNamespace(state=self.tmp.name, observer_socket=endpoint)
            )
            with self.assertRaisesRegex(asm.ToolError, "unresolved change abcde123"):
                contender.acquire(["database"])
            self.assertFalse(contender.fds)

    def test_unsettled_alias_blocks_observation_and_same_device(self):
        cfg = self.alias_cfg()
        enrolled = asm.HostLocks(
            SimpleNamespace(state=self.tmp.name, observer_socket="/fixture")
        )
        held = enrolled
        held.acquire(["direct", "other"])
        try:
            held.reserve("abcde123")
            for outcomes in (
                {},
                {"direct": "confirmed"},
                {"direct": "confirmed", "other": "reverted-now"},
            ):
                held.settle(
                    "abcde123",
                    ["direct", "other"],
                    {host: {"outcome": value} for host, value in outcomes.items()},
                )
                self.assertTrue(all(Path(path).exists() for path in held.pending))
        finally:
            held.release()
        for client, host in (
            (cfg, "tunnel"),
            (cfg, "other"),
            (
                SimpleNamespace(state=self.tmp.name, observer_socket="/fixture"),
                "database",
            ),
        ):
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
            with subprocess.Popen(
                [sys.executable, "-c", "import sys; sys.stdin.read(1)"],
                stdin=subprocess.PIPE,
                start_new_session=True,
                pass_fds=tuple(held.fds),
            ) as worker:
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
        for first, second in (
            (self.cfg, observed),
            (observed, observed),
            (observed, self.cfg),
        ):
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
                subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        probe,
                        self.tmp.name,
                        getattr(second, "observer_socket", ""),
                    ],
                    cwd=Path(asm.__file__).parent,
                    check=True,
                    timeout=15,
                )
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
            "    other:\n      ansible_host: 192.0.2.20\n      ansible_port: 22\n"
        )
        key = base64.b64encode(b"a synthetic SSH host key blob").decode()
        known_hosts = state / "known_hosts"
        known_hosts.write_text(
            "192.0.2.10 ssh-ed25519 %s\n"
            "[127.0.0.1]:2202 ssh-ed25519 %s\n"
            "192.0.2.20 ssh-ed25519 %s\n" % (key, key, key + "x")
        )
        return SimpleNamespace(
            state=self.tmp.name, inventory=str(inventory), known_hosts=str(known_hosts)
        )

    def test_aliases_of_one_device_share_a_lock(self):
        cfg = self.alias_cfg()
        first = asm.HostLocks(cfg)
        first.acquire(["direct"])
        self.addCleanup(first.release)
        second = asm.HostLocks(cfg)
        with self.assertRaisesRegex(
            asm.ToolError, r"already running on direct \(the same host as tunnel\)"
        ):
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


class InventoryUpdateTest(unittest.TestCase):
    """F2: enrollment updates must leave other hosts reachable and targeting accurate."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.pins = root / "known_hosts"
        self.pins.touch()
        self.inventory = root / "inventory" / "hosts.yml"
        self.cfg = SimpleNamespace(
            state=tmp.name, inventory=str(self.inventory), known_hosts=str(self.pins)
        )
        asm.save_inventory(self.cfg, {"all": {"hosts": {}, "children": {}}})
        self.server = asm.Server.__new__(asm.Server)
        self.server.cfg = self.cfg
        self.server.audit = Mock()
        self.hosts = self.server.t_hosts
        self.pin = "fixture"
        for target, attribute, mock in [
            (asm.subprocess, "run", Mock(side_effect=self.contact)),
            (asm.routeros, "ssh_exec", Mock(return_value=(0, "reader"))),
            (asm, "ask", Mock(return_value=(True, "approved"))),
        ]:
            replacement = patch.object(target, attribute, mock)
            replacement.start()
            self.addCleanup(replacement.stop)

    def contact(self, cmd, **kwargs):
        if cmd[0] == "ssh-keygen":
            return subprocess.CompletedProcess(cmd, 0, "256 SHA256:fixture", "")
        self.assertEqual(cmd[0], "ssh")
        kh = Path(
            next(
                arg.split("=", 1)[1]
                for arg in cmd
                if arg.startswith("UserKnownHostsFile=")
            )
        )
        self.assertEqual(kh.parent.parent, self.pins.parent / "tmp")
        address = cmd[-2].split("@")[1]
        port = cmd[cmd.index("-p") + 1]
        if port != "22":
            address = f"[{address}]:{port}"
        kh.write_text(f"{address} ssh-ed25519 {self.pin}\n")
        return subprocess.CompletedProcess(cmd, 0, "reader", "")

    def add(self, name, kind="openwrt", **options):
        request = dict(
            action="add",
            name=name,
            kind=kind,
            address=name + ".example.test",
            look_user="reader",
            change_user="operator",
        )
        self.hosts({**request, **options})
        asm.check_inventory(self.cfg)

    def test_explicit_groups_replace_omission_preserves_and_kind_tracks_host(self):
        self.add("one", groups=["fleet", "east"])
        self.add("two", groups=["fleet"])
        for _ in range(2):
            self.add("one", groups=["west"])
            self.assertEqual(self.server._resolve("fleet"), ["two"])
            self.assertEqual(self.server._resolve("east"), [])
            self.assertEqual(self.server._resolve("west"), ["one"])
        self.assertIn("Replace extra groups with: west", asm.ask.call_args.args[2])
        self.add("one", kind="synology")
        self.assertEqual(self.server._resolve("openwrt"), ["two"])
        self.assertEqual(self.server._resolve("synology,&west"), ["one"])
        self.add("one", kind="synology", groups=[])
        self.assertEqual(self.server._resolve("west"), [])
        self.assertEqual(
            asm.groups_of(asm.load_inventory(self.cfg), "one"), ["synology"]
        )

    def test_malformed_group_list_cannot_clear_existing_membership(self):
        self.add("one", groups=["fleet"])
        for value in (None, "other", {}, [False]):
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(asm.ToolError, "groups:"),
            ):
                self.add("one", groups=value)
        self.assertEqual(self.server._resolve("fleet"), ["one"])

    def test_jump_cannot_be_removed_or_replaced_until_last_dependent_moves(self):
        self.add("gate", kind="jump")
        self.add("one", jump="gate")
        self.add("two", jump="gate")
        self.add("gate", kind="jump", groups=["bastions"])
        self.hosts(dict(action="rename", name="gate", new_name="gateway"))
        asm.check_inventory(self.cfg)
        before = self.inventory.read_bytes(), self.pins.read_bytes()
        self.pin = "replacement"
        remove = dict(action="remove", name="gateway")
        with self.assertRaisesRegex(asm.ToolError, "used by one, two"):
            self.hosts(remove)
        for replacement in [
            dict(kind="openwrt"),
            dict(kind="jump", port=2222),
            dict(kind="jump", look_user="alt"),
            dict(kind="jump", address="new.example.test"),
        ]:
            with (
                self.subTest(replacement=replacement),
                self.assertRaisesRegex(asm.ToolError, "used by one, two"),
            ):
                self.add("gateway", **{"address": "gate.example.test", **replacement})
        self.assertEqual(before, (self.inventory.read_bytes(), self.pins.read_bytes()))
        self.add("one")
        with self.assertRaisesRegex(asm.ToolError, "used by two"):
            self.hosts(remove)
        self.hosts(dict(action="remove", name="two"))
        self.hosts(remove)
        asm.check_inventory(self.cfg)
        self.assertEqual(self.server._resolve("all"), ["one"])

    def test_restore_missing_jump_only_if_it_matches_existing_routes(self):
        self.add("gate", kind="jump")
        self.add("one", jump="gate")
        inv = asm.load_inventory(self.cfg)
        inv["all"]["hosts"].pop("gate")
        inv["all"]["children"]["jump"]["hosts"].pop("gate")
        asm.save_inventory(self.cfg, inv)
        with self.assertRaisesRegex(asm.ToolError, "jump settings"):
            asm.check_inventory(self.cfg)
        with self.assertRaisesRegex(asm.ToolError, "used by one"):
            self.add("gate", kind="jump", port=2222)
        self.add("gate", kind="jump")
        self.assertEqual(self.server._resolve("jump"), ["gate"])
        with self.assertRaisesRegex(asm.ToolError, "itself"):
            self.add("gate", jump="gate")

    def test_jump_removed_while_waiting_for_approval(self):
        self.add("gate", kind="jump")
        pins = self.pins.read_bytes()

        def remove_gate(*args, **kwargs):
            self.hosts(dict(action="remove", name="gate"))
            return True, "approved"

        asm.ask.side_effect = remove_gate
        with self.assertRaisesRegex(asm.ToolError, "changed during approval"):
            self.add("one", jump="gate")
        self.assertEqual(self.pins.read_bytes(), pins)
        self.assertEqual(self.server._resolve("all"), [])
        asm.check_inventory(self.cfg)

    def test_pin_rotation_during_approval_including_another_inventory_alias(self):
        for other in ("web", "alias"):
            with self.subTest(other=other):
                self.pin = "original"
                self.add("web", port=2222)
                self.pin = "pending"

                def rotate_pin(*args, **kwargs):
                    asm.ask.side_effect = None
                    self.pin = "rotated"
                    self.add(other, address="web.example.test", port=2222)
                    return True, "approved"

                asm.ask.side_effect = rotate_pin
                with self.assertRaisesRegex(
                    asm.ToolError, "pins changed during approval"
                ):
                    self.add("web", port=2222, groups=["pending"])
                self.assertEqual(
                    self.pins.read_text(),
                    "[web.example.test]:2222 ssh-ed25519 rotated\n",
                )
                self.assertEqual(self.server._resolve("pending"), [])

    def test_replacing_one_address_preserves_other_names_on_the_same_line(self):
        self.pins.write_text("web.example.test,other.example.test ssh-ed25519 old\n")
        self.add("web")
        self.assertCountEqual(
            self.pins.read_text().splitlines(),
            [
                "web.example.test ssh-ed25519 fixture",
                "other.example.test ssh-ed25519 old",
            ],
        )

    def test_another_port_does_not_invalidate_approval(self):
        def enroll_other_port(*args, **kwargs):
            asm.ask.side_effect = None
            self.pin = "other"
            self.add("second", address="web.example.test", port=2222)
            return True, "approved"

        asm.ask.side_effect = enroll_other_port
        self.add("web")
        self.assertCountEqual(
            self.pins.read_text().splitlines(),
            [
                "web.example.test ssh-ed25519 fixture",
                "[web.example.test]:2222 ssh-ed25519 other",
            ],
        )

    def test_pending_add_cannot_overwrite_concurrent_entry_or_group_edits(self):
        for name, changes in [
            ("first", {}),
            ("second", {"groups": ["east"]}),
            ("third", {"look_user": "other"}),
        ]:
            with self.subTest(name=name):
                if name != "first":
                    self.add(name, groups=["west"])
                saved = []

                def edit_same_host(*args, **kwargs):
                    asm.ask.side_effect = None
                    self.pin = "concurrent"
                    self.add(name, **changes)
                    saved.append((self.inventory.read_bytes(), self.pins.read_bytes()))
                    return True, "approved"

                self.pin = "pending"
                asm.ask.side_effect = edit_same_host
                with self.assertRaisesRegex(
                    asm.ToolError, name + " changed during approval"
                ):
                    self.add(name, groups=["replacement"])
                self.assertEqual(
                    (self.inventory.read_bytes(), self.pins.read_bytes()), saved[0]
                )

    def test_unrelated_add_during_approval_keeps_both_edits(self):
        def edit_other_host(*args, **kwargs):
            asm.ask.side_effect = None
            self.add("two", groups=["fleet"])
            return True, "approved"

        asm.ask.side_effect = edit_other_host
        self.add("one", groups=["fleet"])
        self.assertEqual(self.server._resolve("fleet"), ["one", "two"])
        self.assertEqual(len(self.pins.read_text().splitlines()), 2)

    def test_new_dependent_while_replacing_jump(self):
        self.add("gate", kind="jump")

        def enroll_target(*args, **kwargs):
            asm.ask.side_effect = None
            self.add("one", jump="gate")
            return True, "approved"

        asm.ask.side_effect = enroll_target
        with self.assertRaisesRegex(asm.ToolError, "used by one"):
            self.add("gate", kind="jump", address="replacement.example.test")
        self.assertNotIn("replacement", self.pins.read_text())
        self.assertEqual(self.server._resolve("all"), ["gate", "one"])
        asm.check_inventory(self.cfg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
