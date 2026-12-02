"""Use an actual Ansible executor with disposable controller inputs and output."""

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import ansible_safe_mcp as asm


class StagedAnsibleTest(unittest.TestCase):
    def test_approval_tag_preflight_uses_effective_static_tags(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.dict(os.environ, ASM_PROJECT=str(root / "project"), ASM_STATE=str(root / "state")):
                cfg = asm.Config()
                cfg.setup()
            playbook = Path(cfg.project) / "playbooks" / "main.yml"
            playbook.write_text("- import_playbook: child.yml\n")
            playbook.with_name("child.yml").write_text(
                "- hosts: fixture\n  gather_facts: false\n  tasks:\n"
                "    - ansible.builtin.debug: {msg: routine}\n      tags: [routine]\n"
                "    - ansible.builtin.debug: {msg: access}\n      tags: [t2, routine]\n")
            asm.save_inventory(cfg, {"all": {"hosts": {"fixture": {}}}})
            staged = asm.stage_project(cfg, "playbooks/main.yml", asm.scratch(cfg, "inputs"))
            captured = str(Path(staged.project) / "playbooks" / "main.yml")
            permits = asm.permits_alternate_approval_tags
            self.assertFalse(permits(staged, captured, "fixture", {}, []))
            self.assertFalse(permits(staged, captured, "fixture", {}, ["--tags", "routine"]))
            self.assertTrue(permits(
                staged, captured, "fixture", {}, ["--tags", "routine", "--skip-tags", "t2"]))
            play = "- hosts: fixture\n  gather_facts: false\n  tasks:\n"
            for section in ("rescue", "always"):
                with self.subTest(section=section):
                    Path(captured).with_name("child.yml").write_text(
                        play + "    - block:\n        - ansible.builtin.debug: {msg: routine}\n"
                        f"      {section}:\n        - ansible.builtin.debug: {{msg: access}}\n"
                        "          tags: [t2, routine]\n")
                    self.assertFalse(permits(staged, captured, "fixture", {}, ["--tags", "routine"]))
            Path(captured).with_name("child.yml").write_text(
                play + "    - ansible.builtin.debug: {msg: routine}\n      tags: [routine]\n"
                "  handlers:\n    - name: access handler\n      ansible.builtin.debug: {msg: access}\n"
                "      tags: [t2]\n")
            self.assertFalse(permits(staged, captured, "fixture", {}, ["--tags", "routine"]))

    def test_inventory_role_and_relative_assets_survive_checkout_edits(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.dict(os.environ, ASM_PROJECT=str(root / "infra" / "ansible"),
                            ASM_STATE=str(root / "state")):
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
                "  tasks:\n    - import_tasks: tasks/report.yml\n")
            support = project / "oneoffs" / "tasks"
            support.mkdir()
            (support / "report.yml").write_text("- ansible.builtin.debug: {msg: captured one-off task}\n")
            role = project / "roles" / "stagecheck" / "tasks"
            role.mkdir(parents=True)
            output = root / "result.txt"
            (role / "main.yml").write_text(
                '- ansible.builtin.copy:\n    src: "{{ playbook_dir }}/../../stacks/message"\n'
                f'    dest: "{output}"\n')
            inventory = Path(cfg.inventory)
            inventory.write_text(
                "all:\n  hosts:\n    fixture:\n      ansible_connection: local\n      asm_change_user: fixture\n"
                f"      ansible_remote_tmp: '{root / 'remote-tmp'}'\n")

            staged = asm.stage_project(cfg, path, asm.scratch(cfg, "inputs"))
            staged_play = str(Path(staged.project) / path)
            asset.write_text("edited after capture\n")
            child.write_text("- hosts: other\n")
            inventory.write_text("all: {hosts: {other: {ansible_connection: local}}}\n")

            self.assertEqual(asm.list_targets(staged, staged_play, "fixture"), ["fixture"])
            wrapper = root / "wrapper.yml"
            wrapper.write_text(f"- import_playbook: {staged_play}\n")
            extra_vars = root / "vars.yml"
            asm.write_vars(extra_vars, "change")
            for playbook, check_mode in ((staged_play, True), (str(wrapper), False)):
                doc, err, rc = asm.run_playbook(staged, playbook, str(extra_vars), limit="fixture", check=check_mode)
                self.assertEqual(rc, 0, err or doc)
                self.assertTrue(doc, err)
                self.assertEqual(output.exists(), not check_mode)
            self.assertEqual(output.read_text(), "captured original\n")


if __name__ == "__main__":
    unittest.main()
