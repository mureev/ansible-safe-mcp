"""Offline checks for the disposable lab. Never start a VM or contact a host."""

from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

LAB = Path(__file__).resolve().parents[1] / "rollbacktimer/lab"
verify = runpy.run_path(str(LAB / "verify.py"))["verify"]
STAMP = b"2026-01-02T03:04:05Z"
LOCK = b"reverted " + STAMP + b" lablock (timeout) \n"
APP = b"reverted " + STAMP + b" labapplication (check failed: probe 2) \n"
OBSERVER = (
    b"reverted " + STAMP + b" labobserver (check failed: independent observer) \n"
)


class LabResults(unittest.TestCase):
    def test_guest_marker_must_match_before_setup(self):
        source = (LAB / "run.sh").read_text()
        start = source.index("target 'set -eu")
        preflight = source[start : source.index("ansible_command()", start)]
        # Keep the actual remote command and quoting, stopping at the next guest check.
        preflight = preflight.replace("/etc/rollbacktimer-disposable", "marker")
        boundary = preflight.index('  test "$(cat /proc/1/comm)"')
        script = (
            'set -eu\ntarget() { sh -c "$1"; }\n'
            + preflight[:boundary]
            + "'\necho setup"
        )
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "marker"
            expected = b"rollbacktimer-lab\n"
            for data in (
                None,
                expected.rstrip(),
                expected + b"\n",
                b"rollbacktimer-bad\n",
                expected,
            ):
                with self.subTest(data=data):
                    if data is not None:
                        marker.write_bytes(data)
                    result = subprocess.run(
                        ["bash", "-c", script], cwd=tmp, capture_output=True, timeout=5
                    )
                    valid = data == expected
                    self.assertEqual(result.returncode == 0, valid)
                    self.assertEqual(result.stdout, b"setup\n" if valid else b"")

    def test_require_the_whole_record_and_restored_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            last = state / "last"
            value = root / "value"
            health = root / "health"
            value.write_bytes(b"kept\n")
            health.write_bytes(b"healthy\n")
            for case, record, previous in (
                ("application", APP, LOCK),
                ("observer", OBSERVER, APP),
            ):
                with self.subTest(case=case):
                    for invalid in (
                        previous,
                        previous + record,
                        record + b"\n",
                        record.replace(STAMP, b"yesterday"),
                        record.replace(b"lab", b"other"),
                        record.replace(b"failed", b"timeout"),
                    ):
                        last.write_bytes(invalid)
                        with self.assertRaises(ValueError):
                            verify(case, state, root)
                    last.write_bytes(record)
                    self.assertEqual(verify(case, state, root), record.decode())
                    for path in (value, health):
                        original = path.read_bytes()
                        path.write_bytes(original.rstrip())
                        with self.assertRaises(ValueError):
                            verify(case, state, root)
                        path.write_bytes(original)
                    (state / "armed").touch()
                    with self.assertRaises(ValueError):
                        verify(case, state, root)
                    (state / "armed").unlink()

    def test_refusal_loop_cannot_pass_on_exit_zero_alone(self):
        # Exercise only the reporting loop. The SSH and playbook functions are local fakes.
        source = (LAB / "run.sh").read_text()
        verifier = source[source.index("verify() {") : source.index("verify keep")]
        loop = source[source.index("for scenario in application observer; do") :]
        stubs = """
set -eu
target() {
  if [[ $1 == true ]]; then return 0; fi
  local name=${1##* }
  if [[ $mode == ssh_error ]]; then return 255; fi
  if [[ $mode == skipped ]]; then return 0; fi
  if [[ $mode == both ]]; then echo "verified $name"; else echo "verified $mode"; fi
}
ansible_command() { test "$mode" != error; }
"""
        for mode, completed in (
            ("error", []),
            ("skipped", []),
            ("ssh_error", []),
            ("observer", []),
            ("application", ["application"]),
            ("both", ["application", "observer"]),
        ):
            with self.subTest(mode=mode):
                result = subprocess.run(
                    ["bash", "-c", stubs + verifier + loop],
                    env={"mode": mode, "lab": str(LAB)},
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                self.assertEqual(result.returncode == 0, mode == "both")
                self.assertEqual(
                    result.stdout.splitlines(),
                    [
                        f"PASS {case} refusal and immediate restore"
                        for case in completed
                    ],
                )


if __name__ == "__main__":
    unittest.main()
