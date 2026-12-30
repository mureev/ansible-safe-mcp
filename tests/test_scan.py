"""Offline regression checks for security comparison. Use synthetic findings only."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
import compare


class ScanTest(unittest.TestCase):
    def test_incomplete_scan(self):
        with self.assertRaises(ValueError):
            compare.code(
                {"paths": {"scanned": ["server/ansible_safe_mcp.py"]}, "errors": []}
            )

    def test_duplicates_and_line_moves(self):
        def scan(*lines):
            return compare.code(
                {
                    "paths": {
                        "scanned": [
                            "server/ansible_safe_mcp.py",
                            "clients/dsh/index.js",
                        ]
                    },
                    "errors": [],
                    "results": [
                        {
                            "check_id": "example",
                            "path": "file.py",
                            "start": {"line": line},
                            "extra": {"severity": "ERROR", "lines": "fixture"},
                        }
                        for line in lines
                    ],
                }
            )[0]

        self.assertFalse(scan(2) - scan(1))
        self.assertEqual((scan(2, 5) - scan(1)).total(), 1)
        with self.assertRaises(ValueError):
            compare.code({"paths": {"scanned": []}, "errors": []})

    def test_dependency_coverage_and_severity(self):
        expected = {
            name: ["ansible-core==2.17.14"]
            for name in ("minimum", "maximum", "installer")
        }

        def scan(severity):
            return compare.inventory(
                {
                    "Results": [
                        {
                            "Target": name + "/requirements.txt",
                            "Packages": [
                                {"Name": p, "Version": "2.17.14"}
                                for p in ("ansible-core", "Jinja2", "PyYAML")
                            ],
                            "Vulnerabilities": [
                                {
                                    "Severity": severity,
                                    "VulnerabilityID": "fixture",
                                    "PkgName": "Jinja2",
                                }
                            ],
                        }
                        for name in ("minimum", "maximum", "installer")
                    ]
                },
                expected,
            )[0]

        self.assertEqual((scan("CRITICAL") - scan("HIGH")).total(), 3)
        expected["collection-2.22.1"] = ["ansible-core==2.22.1"]
        with self.assertRaises(ValueError):
            scan("HIGH")
        del expected["collection-2.22.1"]
        expected["minimum"] = ["ansible-core==2.22.1"]
        with self.assertRaises(ValueError):
            scan("HIGH")
        with self.assertRaises(ValueError):
            compare.inventory(
                {"Results": [{"Target": "requirements.txt", "Packages": []}]}, expected
            )

    def test_patch_bumps_keep_existing_findings(self):
        def scan(version):
            target = "collection-" + version
            result = {
                "Target": target + "/requirements.txt",
                "Packages": [
                    {"Name": "ansible-core", "Version": version},
                    {"Name": "Jinja2", "Version": "3.1.6"},
                    {"Name": "PyYAML", "Version": "6.0.3"},
                ],
                "Vulnerabilities": [
                    {
                        "Severity": "HIGH",
                        "VulnerabilityID": "fixture",
                        "PkgName": "Jinja2",
                    }
                ],
            }
            return compare.inventory(
                {"Results": [result]}, {target: ["ansible-core==" + version]}
            )[0]

        self.assertEqual(scan("2.22.1"), scan("2.22.2"))
        self.assertNotEqual(scan("2.21.1"), scan("2.22.1"))

    def test_history_match(self):
        self.assertEqual(
            compare.secrets([{"RuleID": "fixture", "File": "gone"}])[0].total(), 1
        )
        with self.assertRaises(ValueError):
            compare.secrets(None)


if __name__ == "__main__":
    unittest.main()
