"""Offline regression checks for dependency resolution."""

import sys
import tempfile
from unittest.mock import patch
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
import resolve


class ResolutionTest(unittest.TestCase):
    def test_inputs(self):
        root = Path(__file__).resolve().parents[1]
        script = (root / "install.sh").read_text()
        workflow = (root / ".github/workflows/offline-tests.yml").read_text()
        self.assertIn("installer", resolve.inputs(script, workflow))
        for changed in (
            script + "\npip install extra",
            script + "\npip3  install extra",
            script + '\n"$VENV/bin/pip3" install extra',
            script + "\npip3 --quiet install extra",
            script.replace("pip install", "pip install extra"),
        ):
            with self.assertRaises(ValueError):
                resolve.inputs(changed, workflow)

    def test_collection_matrix(self):
        root = Path(__file__).resolve().parents[1]
        script = (root / "install.sh").read_text()
        workflow = (root / ".github/workflows/offline-tests.yml").read_text()
        basic = workflow.split("\n  collection:")[0]
        expanded = (
            basic
            + """
  collection:
    strategy:
      matrix:
        core: ["2.17.14", "2.18.20", "2.19.15", "2.20.12", "2.21.7", "2.22.1"]
    steps:
      - uses: actions/setup-python@fixture
        with:
          python-version: ${{ startsWith(matrix.core, '2.22.') && '3.13' || '3.12' }}
      - run: >-
          python -m pip install --only-binary=:all: ansible-core==${{ matrix.core }}
"""
        )
        old = resolve.inputs(script, basic)
        self.assertEqual(set(old), {"installer", "minimum", "maximum"})
        runs = resolve.inputs(script, expanded)
        self.assertEqual(len(runs), 9)
        self.assertEqual(runs["collection-2.22.1"], ["ansible-core==2.22.1"])
        for bad in (
            expanded.replace(
                "matrix.ansible }}", "matrix.ansible }}\n          extra==1.0.0"
            ),
            expanded.replace(
                "matrix.core }}", "matrix.core }}\n\n          extra==1.0.0"
            ),
            expanded.replace("2.22.1", "2.21.7"),
            expanded.replace("3.13", "3.12"),
            expanded.replace("ruff==", "--option=="),
            expanded.replace("2.22.1", "2.22.*"),
            expanded.replace('"2.22.1"', "null"),
            expanded.replace("matrix.core", "matrix.other"),
            expanded.replace("matrix.core }}", "matrix.core }} extra"),
            expanded + "\n  - run: pip install extra",
            expanded.rsplit("    steps:", 1)[0],
        ):
            with self.assertRaises(ValueError):
                resolve.inputs(script, bad)

        def fake_pip(command, check):
            self.assertTrue(check)
            report = Path(command[command.index("--report") + 1])
            if report.parent.name == "collection-2.22.1":
                self.assertEqual(command[command.index("--python-version") + 1], "3.13")
            else:
                self.assertNotIn("--python-version", command)
            report.write_text(
                '{"install":[{"metadata":{"name":"ansible-core","version":"2.22.1"}}]}'
            )

        with (
            tempfile.TemporaryDirectory() as output,
            patch.object(resolve, "environments", return_value=runs),
            patch.object(resolve.subprocess, "run", side_effect=fake_pip),
        ):
            resolve.resolve(root, Path(output))
            self.assertEqual(
                (Path(output) / "collection-2.22.1/requirements.txt").read_text(),
                "ansible-core==2.22.1\n",
            )


if __name__ == "__main__":
    unittest.main()
