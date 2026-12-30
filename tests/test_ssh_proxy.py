"""Test SSH forwarding syntax and inventory validation."""

import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm
import routeros


class SshProxyTest(unittest.TestCase):
    def test_address_validation(self):
        for address in (
            "192.0.2.2",
            "target.example",
            "2001:db8::2",
            "::1",
            "::ffff:192.0.2.2",
        ):
            with self.subTest(address=address):
                self.assertTrue(asm.valid_address(address))
        for address in (
            "[::1]",
            "target.example:22",
            "fe80::1%loopback",
            "::1\n",
            "-target",
        ):
            with self.subTest(address=address):
                self.assertFalse(asm.valid_address(address))

    def test_inventory_accepts_generated_jump_commands_only(self):
        jump = {
            "ansible_host": "192.0.2.1",
            "ansible_port": 22,
            "asm_kind": "jump",
            "asm_look_user": "look",
        }
        with tempfile.TemporaryDirectory() as work:
            cfg = SimpleNamespace(
                inventory=str(Path(work) / "hosts.yml"),
                known_hosts=str(Path(work) / "known hosts"),
            )
            for address, forwarding in (
                ("192.0.2.2", "%h:%p"),
                ("target.example", "%h:%p"),
                ("2001:db8::2", "[%h]:%p"),
                ("::1", "[%h]:%p"),
            ):
                with self.subTest(address=address):
                    proxy = routeros.proxy_command(jump, cfg.known_hosts, address)
                    args = shlex.split(proxy)
                    self.assertEqual(args[args.index("-W") + 1], forwarding)
                    if ":" not in address:
                        self.assertTrue(proxy.endswith("-W %h:%p look@192.0.2.1"))
                    target = {
                        "ansible_host": address,
                        "asm_jump": "jump",
                        "asm_proxy_command": proxy,
                        "ansible_ssh_common_args": f"-o ProxyCommand={shlex.quote(proxy)}",
                    }
                    inv = {"all": {"hosts": {"jump": jump, "target": target}}}
                    with patch.object(asm, "load_inventory", return_value=inv):
                        asm.check_inventory(cfg)
                        for field in ("asm_proxy_command", "ansible_ssh_common_args"):
                            with patch.dict(
                                target,
                                {field: target[field] + " -o ProxyCommand=wrong"},
                            ):
                                with self.assertRaisesRegex(
                                    asm.ToolError, "jump settings"
                                ):
                                    asm.check_inventory(cfg)
                        if ":" in address:
                            legacy = routeros.proxy_command(
                                jump, cfg.known_hosts, "target.example"
                            )
                            target["asm_proxy_command"] = legacy
                            target["ansible_ssh_common_args"] = (
                                f"-o ProxyCommand={shlex.quote(legacy)}"
                            )
                            with self.assertRaisesRegex(asm.ToolError, "jump settings"):
                                asm.check_inventory(cfg)

    @unittest.skipUnless(shutil.which("ssh"), "OpenSSH client required")
    def test_openssh_parses_generated_forward_argument(self):
        jump = {"ansible_host": "127.0.0.1", "asm_look_user": "look"}
        legacy = subprocess.run(
            ["ssh", "-F", "/dev/null", "-G", "-W", "::1:22", "127.0.0.1"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertNotEqual(legacy.returncode, 0)
        self.assertIn("Bad stdio forwarding specification", legacy.stderr)
        for address in ("127.0.0.1", "target.example", "::1", "2001:db8::2"):
            with self.subTest(address=address):
                proxy = routeros.proxy_command(jump, "/dev/null", address)
                args = shlex.split(proxy.replace("%h", address).replace("%p", "22"))
                parsed = subprocess.run(
                    [args[0], "-F", "/dev/null", "-G", *args[1:]],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                self.assertEqual(parsed.returncode, 0, parsed.stderr)
