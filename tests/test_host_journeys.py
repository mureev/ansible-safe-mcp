"""F2: offline host enrollment and account checks with disposable inventory and simulated SSH."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm


class HostJourneys(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inventory = self.root / "inventory" / "hosts.yml"
        self.pins = self.root / "known_hosts"
        self.pins.write_text("web.example.test ssh-ed25519 original\n")
        self.cfg = SimpleNamespace(
            state=tmp.name,
            inventory=str(self.inventory),
            known_hosts=str(self.pins),
            ask_in_chat=Mock(),
        )
        asm.save_inventory(self.cfg, {"all": {"hosts": {}, "children": {}}})
        self.empty_inventory = self.inventory.read_bytes()
        # Bypass startup, which otherwise initializes the user's project.
        server = asm.Server.__new__(asm.Server)
        server.cfg = self.cfg
        server.audit = Mock()
        self.hosts = server.t_hosts
        self.fingerprint = "SHA256:" + "A" * 43
        self.banner = "reader\nNO-SUDO"
        self.pin = "fixture"
        self.login_rc = 0
        self.contact = self.stub(asm.subprocess, "run", side_effect=self.first_contact)
        self.ask = self.stub(asm, "ask", return_value=(True, "approved"))
        self.ssh = self.stub(asm.routeros, "ssh_exec")
        self.win = self.stub(asm.windows, "win_exec")
        self.router = self.stub(asm.routeros, "run_command")
        self.play = self.stub(asm, "run_playbook")

    def stub(self, obj, name, **kwargs):
        replacement = patch.object(obj, name, **kwargs)
        self.addCleanup(replacement.stop)
        return replacement.start()

    def first_contact(self, cmd, **kwargs):
        if cmd[0] == "ssh-keygen":
            return subprocess.CompletedProcess(
                cmd, 0, f"256 {self.fingerprint} fixture (ED25519)", ""
            )
        self.assertEqual(cmd[0], "ssh")
        self.assertIn("StrictHostKeyChecking=accept-new", cmd)
        self.assertIn("HashKnownHosts=no", cmd)
        scratch = Path(
            next(
                arg.split("=", 1)[1]
                for arg in cmd
                if arg.startswith("UserKnownHostsFile=")
            )
        )
        self.assertEqual(scratch.parent.parent, self.root / "tmp")
        address = cmd[-2].split("@")[1]
        port = cmd[cmd.index("-p") + 1]
        address = getattr(self, "reported_address", address)
        tag = address if port == "22" else f"[{address}]:{port}"
        if self.pin:
            scratch.write_text(f"{tag} ssh-ed25519 {self.pin}\n")
        return subprocess.CompletedProcess(
            cmd, self.login_rc, self.banner, "login refused" if self.login_rc else ""
        )

    def add(self, name="web", **kwargs):
        args = dict(
            action="add",
            name=name,
            address=f"{name}.example.test",
            look_user="reader",
            change_user="operator",
        )
        return self.hosts({**args, **kwargs})

    def test_case_insensitive_route_identity(self):
        self.reported_address = "web.example.test"
        self.ssh.return_value = (0, "allowlist=installed")
        self.banner = "SUDO-OK"
        self.play.return_value = (None, "offline", 1)
        for label in ("first", "second"):
            self.pin = label
            self.add(address="WEB.example.test")
        self.assertEqual(
            self.pins.read_text().split(), ["web.example.test", "ssh-ed25519", "second"]
        )
        locks = asm.HostLocks.__new__(asm.HostLocks)
        locks.cfg = self.cfg
        self.assertEqual(
            locks._pinned_keys({"ansible_host": "WEB.example.test"}),
            ["ssh-ed25519 second"],
        )
        self.assertIn("installed", self.hosts(dict(action="setup", name="web")))
        self.reported_address = "other.example.test"
        self.ask.reset_mock()
        with self.assertRaisesRegex(asm.ToolError, "requested route"):
            self.add()
        self.ask.assert_not_called()

    def test_missing_route_pins_stop_before_contact(self):
        self.ssh.return_value = (0, "")
        self.add("gate", kind="jump", change_user="")
        self.banner = "SUDO-OK"
        self.add(create_look=True)
        self.pins.write_text("")
        self.ask.reset_mock()
        self.contact.reset_mock()
        self.ssh.reset_mock()
        with self.assertRaisesRegex(asm.ToolError, "missing host pins"):
            self.hosts(dict(action="setup", name="web"))
        with self.assertRaisesRegex(asm.ToolError, "missing host pins"):
            self.add("leaf", jump="gate")
        self.ask.assert_not_called()
        self.contact.assert_not_called()
        self.ssh.assert_not_called()

    def test_jump_key_changed_during_approval(self):
        self.ssh.return_value = (0, "")
        self.add("gate", kind="jump", change_user="")
        self.ssh.reset_mock()

        def rotate(*args, **kwargs):
            self.pins.write_text("gate.example.test ssh-ed25519 rotated\n")
            return True, "approved"

        self.ask.side_effect = rotate
        with self.assertRaisesRegex(asm.ToolError, "pins changed"):
            self.add(jump="gate")
        self.ssh.assert_not_called()
        self.assertNotIn("web", asm.hosts_of(asm.load_inventory(self.cfg)))

    def test_setup_replacement_while_waiting(self):
        self.ssh.return_value = (1, "failed")
        self.banner = "SUDO-OK"
        self.add(create_look=True)
        self.ssh.reset_mock()

        def replace(*args, **kwargs):
            inv = asm.load_inventory(self.cfg)
            inv["all"]["hosts"]["web"]["ansible_host"] = "other.example.test"
            asm.save_inventory(self.cfg, inv)
            return True, "approved"

        self.ask.side_effect = replace
        with self.assertRaisesRegex(asm.ToolError, "setup route changed"):
            self.hosts(dict(action="setup", name="web"))
        self.ssh.assert_not_called()

    def test_enrollment_uses_reviewed_data_after_dispatch(self):
        self.ssh.return_value = (0, "")
        self.add("gate", kind="jump", change_user="")
        self.pins.write_text("gate.example.test,web.example.test ssh-ed25519 old\n")
        self.banner = "SUDO-OK"

        def approve(*args, **kwargs):
            (scratch,) = (self.root / "tmp").glob("add-*/known_hosts")
            scratch.write_text("web.example.test ssh-ed25519 injected\n")
            return True, "approved"

        def install(host, user, pins, *args, **kwargs):
            self.pins.write_text("other.example.test ssh-ed25519 new\n")
            asm.save_inventory(self.cfg, {"all": {"hosts": {}, "children": {}}})
            self.assertEqual(host["ansible_host"], "web.example.test")
            self.assertIn(pins, host["asm_proxy_command"])
            self.assertEqual(
                Path(pins).read_text().splitlines(),
                [
                    "web.example.test ssh-ed25519 fixture",
                    "gate.example.test ssh-ed25519 old",
                ],
            )
            return 0, "look=created\nallowlist=installed"

        def ping(cfg, pb, vf, timeout):
            self.assertIn("web", asm.hosts_of(asm.load_inventory(cfg)))
            self.assertIn(
                cfg.known_hosts,
                yaml.safe_load(Path(vf).read_text())["ansible_ssh_args"],
            )
            return {"tasks": [{"hosts": {"web": {"status": "ok"}}}]}, "", 0

        self.ask.side_effect = approve
        self.ssh.side_effect = install
        self.play.side_effect = ping
        self.assertIn("allowlist: installed", self.add(create_look=True, jump="gate"))
        self.assertEqual(self.play.call_count, 2)

    def test_pin_replace_interrupted(self):
        replace = asm.os.replace
        original = self.pins.read_bytes()

        def interrupt(source, destination):
            replace(source, destination)
            if destination == self.cfg.known_hosts:
                raise KeyboardInterrupt()

        with (
            patch.object(asm.os, "replace", side_effect=interrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.add()
        (backup,) = self.root.glob(".recover-*")
        self.assertEqual(backup.read_bytes(), original)
        self.assertNotEqual(self.pins.read_bytes(), original)
        self.assertEqual(self.inventory.read_bytes(), self.empty_inventory)
        self.ssh.assert_not_called()

    def test_saved_files_with_pin_cleanup_failure(self):
        unlink = asm.os.unlink
        original = self.pins.read_bytes()

        def fail(path, **kwargs):
            if Path(path).name.startswith(".recover-"):
                raise PermissionError()
            unlink(path, **kwargs)

        with (
            patch.object(asm.os, "unlink", side_effect=fail),
            self.assertRaisesRegex(asm.ToolError, "Setup and tests did not run"),
        ):
            self.add()
        (backup,) = self.root.glob(".recover-*")
        self.assertEqual(backup.read_bytes(), original)
        self.assertEqual(
            self.pins.read_text(), "web.example.test ssh-ed25519 fixture\n"
        )
        self.assertEqual(
            asm.hosts_of(asm.load_inventory(self.cfg))["web"]["ansible_host"],
            "web.example.test",
        )
        self.ssh.assert_not_called()
        self.play.assert_not_called()

    def test_enrollment_write_failures(self):
        replace = asm.os.replace
        original = self.pins.read_bytes()
        self.pins.chmod(0o600)
        for failure in ("pins", "inventory", "recovery"):

            def fail(source, destination):
                if destination == self.cfg.inventory or (
                    destination == self.cfg.known_hosts
                    and (
                        failure == "pins"
                        or failure == "recovery"
                        and Path(source).name.startswith(".recover-")
                    )
                ):
                    raise OSError("storage failure")
                replace(source, destination)

            with (
                self.subTest(failure=failure),
                patch.object(asm.os, "replace", side_effect=fail),
            ):
                if failure == "recovery":
                    with self.assertRaisesRegex(asm.ToolError, "Recover original pins"):
                        self.add()
                    (backup,) = self.root.glob(".recover-*")
                    self.assertEqual(backup.read_bytes(), original)
                    backup.replace(self.pins)
                else:
                    with self.assertRaisesRegex(OSError, "storage failure"):
                        self.add()
                self.assertEqual(self.pins.read_bytes(), original)
                self.assertEqual(self.pins.stat().st_mode & 0o777, 0o600)
                self.assertEqual(self.inventory.read_bytes(), self.empty_inventory)
                self.assertEqual(list(self.root.glob(".recover-*")), [])
                self.ssh.assert_not_called()
                self.play.assert_not_called()

    def test_linux_create_probe_and_replay(self):
        self.assertIn("No hosts yet", self.hosts({}))
        self.banner = "operator\nSUDO-OK"
        self.ssh.side_effect = [
            (0, "look=created"),
            (0, "allowlist=installed"),
            (0, "look=existed"),
            (0, "allowlist=installed"),
        ]
        probes = []

        def ping(cfg, pb, vf, timeout):
            (play,) = yaml.safe_load(Path(pb).read_text())
            variables = yaml.safe_load(Path(vf).read_text())
            self.assertEqual(play["hosts"], "web")
            self.assertEqual(play["tasks"], [{"ansible.builtin.ping": None}])
            probes.append((variables["ansible_user"], play["become"]))
            return {"tasks": [{"hosts": {"web": {"status": "ok"}}}]}, "", 0

        self.play.side_effect = ping
        for _ in range(2):
            result = self.add(create_look=True, groups=["fleet"])
            self.assertIn("look account: logs in", result)
            self.assertIn("change account: logs in and can sudo", result)
            self.assertIn("look allowlist: installed", result)
            self.assertEqual(
                self.contact.call_args_list[-2].args[0][-2], "operator@web.example.test"
            )
            message = self.ask.call_args.kwargs["chat_message"]
            self.assertIn(self.fingerprint, message)
            self.assertIn("reader", message)
            self.assertIn(asm.LOOK_SUDOERS, message)
            self.assertEqual(
                self.pins.read_text(), "web.example.test ssh-ed25519 fixture\n"
            )
            self.assertEqual(
                asm.groups_of(asm.load_inventory(self.cfg), "web"), ["fleet", "linux"]
            )
            self.assertEqual(list((self.root / "tmp").iterdir()), [])
            self.banner += "\nLOOK-EXISTS"
        self.assertEqual(
            probes,
            [("{{ asm_look_user }}", False), ("{{ asm_change_user }}", True)] * 2,
        )
        self.assertEqual(self.ask.call_count, 2)
        self.assertIn(
            "U=reader; C=operator", self.ssh.call_args_list[0].kwargs["stdin"]
        )
        self.assertIn("visudo -cqf", self.ssh.call_args.kwargs["stdin"])
        for call in self.ssh.call_args_list:
            self.assertEqual(
                (call.args[1], call.args[3]), ("operator", "sudo -n /bin/sh -s")
            )
            self.assertNotEqual(call.args[2], str(self.pins))
            self.assertFalse(Path(call.args[2]).exists())

    def test_partial_enrollment_and_setup_retry(self):
        self.banner = "operator\nSUDO-OK"
        self.ssh.return_value = (1, "error=privileged group")
        self.assertIn(
            "could not be set up: privileged group", self.add(create_look=True)
        )
        self.assertIn("web.example.test", self.hosts({}))
        self.play.assert_not_called()
        self.assertEqual(self.ssh.call_count, 1)
        self.play.side_effect = [
            (None, "unreachable", 4),
            (
                {"tasks": [{"hosts": {"web": {"status": "failed", "msg": "no sudo"}}}]},
                "",
                2,
            ),
        ]
        result = self.hosts(dict(action="test", name="web"))
        self.assertIn("look account: FAILED: unreachable", result)
        self.assertIn("change account: FAILED: no sudo", result)

        setup = dict(action="setup", name="web")
        self.ask.return_value = False, "declined"
        self.assertIn("Not changed", self.hosts(setup))
        self.assertEqual(self.ssh.call_count, 1)
        self.ask.return_value = True, "approved"
        self.ssh.side_effect = [
            (1, "invalid syntax"),
            (0, "allowlist=none"),
            (0, "allowlist=installed"),
        ]
        self.assertIn("FAILED: invalid syntax", self.hosts(setup))
        self.assertIn("not needed", self.hosts(setup))
        self.assertIn("installed", self.hosts(setup))

    def test_jump_rename_and_remove_target(self):
        self.ssh.return_value = 0, ""
        self.assertIn(
            "jump account: logs in", self.add("gate", kind="jump", change_user="")
        )
        self.router.return_value = True, "name: web"
        self.add(kind="routeros", jump="gate", groups=["fleet"], port=2222)
        proxy = asm.hosts_of(asm.load_inventory(self.cfg))["web"]["asm_proxy_command"]
        self.assertIn("reader@gate.example.test", proxy)
        self.assertIn("StrictHostKeyChecking=yes", proxy)
        contact = next(
            x
            for x in self.contact.call_args_list[-2].args[0]
            if x.startswith("ProxyCommand=")
        )
        self.assertNotIn(str(self.pins), contact)
        self.assertIn("reader@gate.example.test", contact)
        self.assertIn("via gate", self.hosts({}))
        with self.assertRaisesRegex(asm.ToolError, "already in"):
            self.hosts(dict(action="rename", name="gate", new_name="web"))
        self.hosts(dict(action="rename", name="gate", new_name="bastion"))
        self.hosts(dict(action="rename", name="web", new_name="edge"))
        asm.check_inventory(self.cfg)
        inv = asm.load_inventory(self.cfg)
        self.assertEqual(set(asm.hosts_of(inv)), {"bastion", "edge"})
        self.assertEqual(asm.hosts_of(inv)["edge"]["asm_jump"], "bastion")
        self.assertEqual(asm.groups_of(inv, "edge"), ["fleet", "routeros"])
        self.assertFalse(asm.groups_of(inv, "web"))
        self.assertIn("via bastion", self.hosts({}))
        pins = self.pins.read_text()
        self.assertIn("[web.example.test]:2222", pins)
        self.assertIn("web.example.test ssh-ed25519 original", pins)
        self.hosts(dict(action="remove", name="edge"))
        self.assertEqual(self.pins.read_text(), pins)
        inv = asm.load_inventory(self.cfg)
        self.assertFalse(asm.groups_of(inv, "edge"))
        self.assertEqual(list(asm.hosts_of(inv)), ["bastion"])
        with self.assertRaisesRegex(asm.ToolError, "no host"):
            self.hosts(dict(action="remove", name="edge"))

    def test_declined_or_cancelled_replacement_preserves_host_and_pins(self):
        self.ssh.return_value = 0, ""
        self.add(kind="jump")
        before = self.inventory.read_bytes(), self.pins.read_bytes()
        self.ssh.reset_mock()
        self.pin = "replacement"
        self.ask.return_value = False, "declined"
        self.assertIn("Not added", self.add(kind="jump", groups=["extra"]))
        self.assertEqual(before, (self.inventory.read_bytes(), self.pins.read_bytes()))
        self.ask.return_value = True, "approved"
        self.cfg.request_cancelled = lambda: True
        with self.assertRaisesRegex(asm.ToolError, "cancelled"):
            self.add(kind="jump", groups=["extra"])
        self.assertEqual(before, (self.inventory.read_bytes(), self.pins.read_bytes()))
        self.assertFalse(list((self.root / "tmp").iterdir()))
        self.ssh.assert_not_called()

    def test_invalid_requests_never_contact_target(self):
        cases = [
            (dict(name="localhost"), "name:"),
            (dict(address="bad address"), "address:"),
            (dict(kind="other"), "kind must"),
            (dict(look_user="root"), "two different accounts"),
            (dict(groups=["all"]), "groups:"),
            (dict(jump="unknown"), "jump:"),
            (dict(kind="windows", create_look=True), "for Linux"),
            (dict(change_user=""), "account names"),
            (dict(key_file=str(self.root / "missing")), "not found"),
        ]
        for options, message in cases:
            with (
                self.subTest(options=options),
                self.assertRaisesRegex(asm.ToolError, message),
            ):
                self.add(**options)
        self.contact.assert_not_called()
        self.ask.assert_not_called()
        self.assertEqual(self.inventory.read_bytes(), self.empty_inventory)

    def test_failed_first_contact_never_asks_or_pins(self):
        before = self.pins.read_bytes()
        for pin, rc, banner, options, reason in [
            ("", 255, "", {}, "could not reach"),
            ("fixture", 255, "", {}, "could not log in"),
            ("fixture", 0, "NO-SUDO", dict(create_look=True), "cannot"),
            ("fixture", 0, "SYNOLOGY", {}, "Synology NAS"),
            (
                "fixture",
                0,
                "NO-SUDO",
                dict(change_user="reader"),
                "two different accounts",
            ),
            ("fixture", 0, "NO-SUDO", {}, "no valid SSH key fingerprint"),
        ]:
            with self.subTest(reason=reason):
                self.pin, self.login_rc, self.banner = pin, rc, banner
                if reason.startswith("no valid"):
                    self.fingerprint = "invalid"
                with self.assertRaisesRegex(asm.ToolError, reason):
                    self.add(**options)
                self.assertEqual(self.pins.read_bytes(), before)
                self.assertEqual(self.inventory.read_bytes(), self.empty_inventory)
                self.assertFalse(list((self.root / "tmp").iterdir()))
        self.ask.assert_not_called()
        self.ssh.assert_not_called()

    def test_platform_specific_change_account_checks(self):
        for kind, transport, command, success, failure, expected in [
            (
                "windows",
                self.win,
                "Administrator",
                (0, "operator\r\nTrue"),
                (0, "False"),
                "as an administrator",
            ),
            (
                "openwrt",
                self.ssh,
                "test -w",
                (0, "operator"),
                (1, "read-only"),
                "can write /etc/config",
            ),
            (
                "synology",
                self.ssh,
                "sudo -n true",
                (0, "operator"),
                (1, "denied"),
                "can sudo",
            ),
            (
                "macos",
                self.ssh,
                "sudo -n true",
                (0, "operator"),
                (1, "denied"),
                "can sudo",
            ),
            (
                "routeros",
                self.router,
                "/system identity print",
                (True, "name: edge"),
                (False, "denied"),
                "logs in",
            ),
        ]:
            with self.subTest(kind=kind):
                look = (True, "name: edge") if kind == "routeros" else (0, "reader")
                for change in (success, failure):
                    transport.reset_mock()
                    transport.side_effect = [look, change] + (
                        [(1, "missing")] if kind == "macos" else []
                    )
                    if change == success:
                        result = self.add("node-" + kind, kind=kind)
                        self.assertRegex(result, "change account: .*" + expected)
                        self.assertNotIn("FAILED", result)
                    else:
                        result = self.hosts(dict(action="test", name="node-" + kind))
                        self.assertIn("change account: FAILED: " + failure[1], result)
                    self.assertIn("look account: logs in", result)
                    calls = transport.call_args_list
                    self.assertEqual(
                        [c.args[1] for c in calls[:2]], ["reader", "operator"]
                    )
                    self.assertIn(command, calls[1].args[3])
                    if kind == "macos":
                        self.assertIn("python: none (not needed", result)

    def test_legacy_inventory_migrates_once_preserving_explicit_identity(self):
        entry = dict(
            asm_kind="routeros",
            ansible_ssh_private_key_file="legacy",
            asm_change_key="override",
        )
        asm.save_inventory(
            self.cfg, {"all": {"hosts": {"edge": entry}, "children": None}}
        )
        asm.migrate_inventory(self.cfg)
        asm.check_inventory(self.cfg)
        self.assertEqual(
            asm.hosts_of(asm.load_inventory(self.cfg))["edge"],
            dict(
                asm_kind="routeros",
                asm_look_key="legacy",
                asm_change_key="override",
                ansible_ssh_use_tty=False,
            ),
        )
        with patch.object(asm, "save_inventory") as save:
            asm.migrate_inventory(self.cfg)
            save.assert_not_called()

    def test_invalid_group_or_host_variables_block_probe(self):
        self.ssh.return_value = 0, ""
        self.add(kind="jump")
        self.ssh.reset_mock()
        for directory in ("group_vars", "host_vars"):
            path = self.inventory.parent / directory / "web.yml"
            path.parent.mkdir()
            for content, reason in [
                ("ansible_connection: local", "ansible_connection"),
                ("asm_kind: linux", "asm_kind"),
                ("[invalid", "not readable YAML"),
                ("- scalar", "not a mapping"),
            ]:
                with self.subTest(directory=directory, content=content):
                    path.write_text(content)
                    with self.assertRaisesRegex(asm.ToolError, reason):
                        self.hosts(dict(action="test", name="web"))
            path.unlink()
            path.symlink_to(self.inventory)
            with self.assertRaisesRegex(asm.ToolError, "symlink"):
                self.hosts(dict(action="test", name="web"))
            path.unlink()
            path.write_text("app_port: 8080")
        self.ssh.assert_not_called()
        self.assertIn("logs in", self.hosts(dict(action="test", name="web")))

    def test_inventory_must_match_generated_connection_before_probe(self):
        self.ssh.return_value = 0, ""
        self.add("gate", kind="jump")
        self.add(kind="openwrt", jump="gate", groups=["fleet"])
        self.ssh.reset_mock()
        original = self.inventory.read_bytes()
        for section, key, value, reason in [
            ("host", "asm_proxy_command", "wrong", "jump settings"),
            ("host", "ansible_ssh_common_args", "wrong", "jump settings"),
            ("host", "ansible_connection", "local", "not set by"),
            ("host", "ansible_host", "invalid address", "ansible_host"),
            ("group", "vars", {"app_port": 80}, "groups may only list hosts"),
            ("group", "hosts", {"web": {"app_port": 80}}, "sets variables"),
            ("all", "vars", {"app_port": 80}, "only hosts and children"),
        ]:
            with self.subTest(section=section, key=key):
                inv = yaml.safe_load(original)
                root = inv["all"]
                target = {
                    "all": root,
                    "group": root["children"]["fleet"],
                    "host": root["hosts"]["web"],
                }
                target[section][key] = value
                asm.save_inventory(self.cfg, inv)
                with self.assertRaisesRegex(asm.ToolError, reason):
                    self.hosts(dict(action="test", name="web"))
        self.ssh.assert_not_called()


if __name__ == "__main__":
    unittest.main()
