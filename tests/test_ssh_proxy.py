"""Verify that jump commands can forward IPv6 without changing existing IPv4 pins."""

import shlex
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
    def test_inventory_accepts_native_jump_commands_for_both_address_families(self):
        jump = {
            "ansible_host": "192.0.2.1",
            "ansible_port": 22,
            "asm_kind": "jump",
            "asm_look_user": "look",
        }
        with tempfile.TemporaryDirectory() as work:
            cfg = SimpleNamespace(inventory=str(Path(work) / "hosts.yml"),
                                  known_hosts=str(Path(work) / "known hosts"))
            for address, forwarding in (("192.0.2.2", "%h:%p"),
                                        ("2001:db8::2", "[%h]:%p")):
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
                        target["asm_proxy_command"] += " -o ProxyCommand=wrong"
                        with self.assertRaisesRegex(asm.ToolError, "jump settings"):
                            asm.check_inventory(cfg)
