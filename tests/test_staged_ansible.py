"""Use an actual Ansible executor with disposable controller inputs and output."""

import os
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm


class StagedAnsibleTest(unittest.TestCase):
    def test_invalid_inventory_never_becomes_an_empty_project(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "inventory.yml")
            cfg = SimpleNamespace(inventory=str(path))
            with self.assertRaises(asm.ToolError):
                asm.load_inventory(cfg)
            for raw in (
                "",
                "false",
                "[]",
                "all: [",
                "all: false",
                "all: {hosts: false}",
                "all: {children: {group: {hosts: []}}}",
                "all: {children: {group: {hosts: {web: false}}}}",
                "all: {hosts: {web: false}}",
                "all: {}\nall: {}",
                "all: {hosts: {web: {}, web: {}}}",
            ):
                path.write_text(raw)
                with self.subTest(raw=raw), self.assertRaises(asm.ToolError):
                    asm.migrate_inventory(cfg)
                self.assertEqual(path.read_text(), raw)
            path.write_text("all: {hosts: {web: null}, children: null}")
            self.assertEqual(asm.hosts_of(asm.load_inventory(cfg)), {"web": {}})
            with (
                patch("builtins.open", side_effect=PermissionError),
                self.assertRaises(asm.ToolError),
            ):
                asm.load_inventory(cfg)

    def test_invalid_inventory_blocks_startup_and_status_survives_later_damage(self):
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.dict(
                os.environ, ASM_PROJECT=temp + "/project", ASM_STATE=temp + "/state"
            ),
        ):
            server = asm.Server()
            path = Path(server.cfg.inventory)
            pending = Path(server.cfg.state, "locks", "pending")
            pending.mkdir(parents=True, exist_ok=True)
            (pending / "observed").write_text("abcdef12\n")
            server.cfg.observer_socket = str(Path(temp, "observer.sock"))
            with patch.object(server, "t_look", side_effect=asm.ToolError("fixture")):
                status = server.t_status({"hosts": "web"})
                self.assertIn("host checks unavailable", status)
                self.assertEqual(status.structured["pendingJobs"], ["abcdef12"])
            path.write_text("false")
            status = server.t_status({})
            self.assertIn("hosts: unknown", status)
            self.assertTrue(status.structured["observerConfigured"])
            self.assertTrue(status.structured["enrolled"])
            self.assertEqual(status.structured["pendingJobs"], ["abcdef12"])
            with patch.object(server, "t_look") as look:
                for raw in (
                    "all: {hosts: {web: {asm_jump: [jump]}}}",
                    "all: {hostz: {web: {}}}",
                    'all: !!int ""',
                    "all: !!bool maybe",
                    "all: !!timestamp invalid",
                    "all: " + "[" * 1500 + "]" * 1500,
                    "false",
                ):
                    path.write_text(raw)
                    with self.subTest(raw=raw[:32]):
                        status = server.t_status({"hosts": "web"})
                        self.assertIn("host checks skipped", status)
                        self.assertEqual(status.structured["pendingJobs"], ["abcdef12"])
                        self.assertNotIn(raw, status)
                look.assert_not_called()
            with self.assertRaises(asm.ToolError):
                asm.Server()
            self.assertEqual(path.read_text(), "false")

    def test_only_absent_settings_default_to_no_extra_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            cfg = SimpleNamespace(project=temp)
            path = Path(temp, "ansible-safe.yml")
            self.assertEqual(asm.approve_also(cfg), [])
            path.symlink_to("missing.yml")
            with self.assertRaises(asm.ToolError):
                asm.approve_also(cfg)
            path.unlink()
            for raw in (
                "",
                "false",
                "[]",
                "approve_also: false",
                "approve_also: {}",
                "approve_alos: [../foo]",
                "approve_also: 2020-15-01",
                "approve_also: null",
                "approve_also: []\napprove_also: []",
                "approve_also: [",
            ):
                path.write_text(raw)
                with self.subTest(raw=raw), self.assertRaises(asm.ToolError):
                    asm.approve_also(cfg)
            path.write_text("approve_also: []")
            self.assertEqual(asm.approve_also(cfg), [])

    def test_inventory_role_and_relative_assets_survive_checkout_edits(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.dict(
                os.environ,
                ASM_PROJECT=str(root / "infra" / "ansible"),
                ASM_STATE=str(root / "state"),
            ):
                cfg = asm.Config()
                cfg.setup()
            project = Path(cfg.project)
            (project / "ansible-safe.yml").write_text("approve_also: [../stacks]\n")
            stacks = project.parent / "stacks"
            stacks.mkdir()
            asset = stacks / "message"
            asset.write_text("captured original\n")

            path = "oneoffs/main.yml"
            (project / path).write_text("- import_playbook: child.yml\n")
            child = project / "oneoffs" / "child.yml"
            child.write_text(
                "- hosts: fixture\n  gather_facts: false\n  roles: [stagecheck]\n"
                "  tasks:\n    - import_tasks: tasks/report.yml\n"
            )
            support = project / "oneoffs" / "tasks"
            support.mkdir()
            (support / "report.yml").write_text(
                "- ansible.builtin.debug: {msg: captured one-off task}\n"
            )
            role = project / "roles" / "stagecheck" / "tasks"
            role.mkdir(parents=True)
            output = root / "result.txt"
            (role / "main.yml").write_text(
                '- ansible.builtin.copy:\n    src: "{{ playbook_dir }}/../../stacks/message"\n'
                f'    dest: "{output}"\n'
            )
            inventory = Path(cfg.inventory)
            inventory.write_text(
                "all:\n  hosts:\n    fixture:\n      ansible_connection: local\n      asm_change_user: fixture\n"
                f"      ansible_remote_tmp: '{root / 'remote-tmp'}'\n"
            )

            staged = asm.stage_project(cfg, path, asm.scratch(cfg, "inputs"))
            staged_play = str(Path(staged.project) / path)
            asset.write_text("edited after capture\n")
            child.write_text("- hosts: other\n")
            inventory.write_text("all: {hosts: {other: {ansible_connection: local}}}\n")

            self.assertEqual(
                asm.list_targets(staged, staged_play, "fixture"), ["fixture"]
            )
            wrapper = root / "wrapper.yml"
            wrapper.write_text(f"- import_playbook: {staged_play}\n")
            extra_vars = root / "vars.yml"
            asm.write_vars(extra_vars, "change")
            for playbook, check_mode in ((staged_play, True), (str(wrapper), False)):
                doc, err, rc = asm.run_playbook(
                    staged, playbook, str(extra_vars), limit="fixture", check=check_mode
                )
                self.assertEqual(rc, 0, err or doc)
                self.assertTrue(doc, err)
                self.assertEqual(output.exists(), not check_mode)
            self.assertEqual(output.read_text(), "captured original\n")


if __name__ == "__main__":
    unittest.main()
