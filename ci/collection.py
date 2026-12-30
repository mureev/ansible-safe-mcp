"""Run shared tests and verify that targeted regressions break the expected assertions."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
COLLECTION = Path("collections/ansible_collections/rollbacktimer/guard")
UNIT = COLLECTION / "tests/unit"
ACTION = COLLECTION / "plugins/action/confirm.py"
GUARD = COLLECTION / "plugins/module_utils/guard.py"
OBSERVER = GUARD.with_name("observer.py")
DEADLINE = 'if ! [ "$(now)" -lt "$confirm_deadline" ]; then'
ENTRY = "test_entrypoints.ConfirmationTests.test_"
OBS = "test_observer.Observation.test_"
CLOCK = "test_guard_transitions.GuardTransitions.test_"

CASES = [
    (
        ACTION,
        'and r["port"] == int(port)',
        "and True",
        ENTRY + "port_requires_started_receipt_for_requested_port",
        "accepted invalid port receipt",
    ),
    (
        ACTION,
        'and r.get("changed") is True',
        "and True",
        ENTRY + "transitions_require_changed_and_matching_history",
        "accepted conflicting transition",
    ),
    (
        ACTION,
        'or r.get("changed") is not True',
        "or False",
        ENTRY + "transitions_require_changed_and_matching_history",
        "accepted conflicting transition",
    ),
    (
        ACTION,
        'and r.get("id") == want',
        'and (not args.get("require_observer") or r.get("id") == want)',
        ENTRY + "automatic_revert_rejects_conflicting_receipts",
        "accepted unbound automatic revert",
    ),
    (
        ACTION,
        'if args.get("fresh_connection", True):',
        "if False:",
        ENTRY + "checks_follow_reset_and_only_then_confirm_observed_id",
        "reset before probes",
    ),
    (
        ACTION,
        'if want and st.get("id") != want:',
        "if False:",
        ENTRY + "preview_and_wrong_job_never_reset_or_confirm",
        "wrong job touched device",
    ),
    (
        ACTION,
        'if args.get("require_observer"):\n                    result.update(',
        "if False:\n                    result.update(",
        OBS + "prior_confirmation_is_not_fresh_evidence",
        "accepted prior confirmation",
    ),
    (
        ACTION,
        'or r.get("id") != want',
        "or False",
        OBS + "wrong_device_receipt_cannot_inherit_requested_id",
        "accepted wrong receipt",
    ),
    (
        ACTION,
        'and r.get("id") == want',
        "and True",
        OBS + "denial_needs_an_exact_revert_receipt",
        "accepted wrong revert",
    ),
    (
        ACTION,
        'and observer.request(endpoint, scope, "verify")',
        'and (observer.request(endpoint, scope, "verify") or True)',
        OBS + "consumer_response_controls_confirmation",
        "observer decision ignored",
    ),
    (
        ACTION,
        'scope["plan"]\n                    and',
        "True\n                    and",
        OBS + "device_confirmation_boundary",
        "invalid scope {'plan': ''}",
    ),
    (
        ACTION,
        'scope["job"] == want',
        "True",
        OBS + "device_confirmation_boundary",
        "invalid scope {'job': 'other'}",
    ),
    (
        ACTION,
        'scope["host"] == task_vars["inventory_hostname"]',
        "True",
        OBS + "device_confirmation_boundary",
        "invalid scope {'host': 'other'}",
    ),
    (
        ACTION,
        'scope["job"] == want',
        '(not scope["job"] or scope["job"] == want)',
        OBS + "device_confirmation_boundary",
        "invalid scope {'job': ''}",
    ),
    (
        ACTION,
        'scope["host"] == task_vars["inventory_hostname"]',
        '(not scope["host"] or scope["host"] == task_vars["inventory_hostname"])',
        OBS + "device_confirmation_boundary",
        "invalid scope {'host': ''}",
    ),
    (
        OBSERVER,
        "reply += data",
        "reply += data\n                if reply.startswith(expected): return True",
        OBS + "round_trip",
        "accepted extra",
    ),
    (
        OBSERVER,
        "reply == expected",
        """reply in (expected, b"PASS " + hashlib.sha256(body.replace(b'attempt', b'earlier')).hexdigest().encode() + b"\\n")""",
        OBS + "round_trip",
        "accepted other-attempt",
    ),
    (
        OBSERVER,
        "reply == expected",
        """reply in (expected, b"PASS " + hashlib.sha256(body.replace(b'"plan":"r"', b'"plan":"s"')).hexdigest().encode() + b"\\n")""",
        OBS + "round_trip",
        "accepted other-plan",
    ),
    (
        GUARD,
        'not $want"; return 3\n  fi\n  ' + DEADLINE,
        'not $want"; return 3\n  fi\n  if false; then',
        CLOCK + "confirmation_after_the_deadline_restores_instead",
        "expired before stop",
    ),
    (
        GUARD,
        "confirm_backend=$(backend)\n  " + DEADLINE,
        "confirm_backend=$(backend)\n  if false; then",
        CLOCK + "deadline_before_timer_dispatch",
        "expired systemd-confirm-99",
    ),
    (
        GUARD,
        "unschedule\n    " + DEADLINE,
        "unschedule\n    if false; then",
        CLOCK + "slow_timer_cancellation_cannot_confirm_late",
        "expired after cancel",
    ),
]


def run_tests(target=None, expected=None):
    sys.path[:0] = [str(ROOT / UNIT), str(ROOT / "tests")]
    loader = unittest.TestLoader()
    if target:
        suite = loader.loadTestsFromName(target)
    else:
        suite = loader.discover(str(ROOT / UNIT))
        suite.addTests(loader.loadTestsFromName("test_observer"))
    result = unittest.TextTestRunner().run(suite)
    if not result.testsRun or result.errors or result.skipped or loader.errors:
        raise SystemExit("Missing or broken collection tests")
    if target:
        if (
            result.testsRun != 1
            or len(result.failures) != 1
            or "AssertionError:" not in result.failures[0][1]
            or not result.failures[0][1].rstrip().endswith(" : " + expected)
        ):
            raise SystemExit(f"Regression escaped its assertion: {target}")
    elif not result.wasSuccessful():
        raise SystemExit("Baseline failed")


def verify():
    run_tests(None)
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp)
        for folder in ("ci", "collections", "tests"):
            shutil.copytree(
                ROOT / folder,
                dest / folder,
                ignore=shutil.ignore_patterns("__pycache__"),
            )
        for path, before, after, target, expected in CASES:
            source = (ROOT / path).read_text()
            if source.count(before) != 1:
                raise SystemExit(f"Review mutation for {target}")
            (dest / path).write_text(source.replace(before, after))
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(dest / "ci/collection.py"),
                    target,
                    expected,
                ],
                cwd=dest,
                capture_output=True,
                text=True,
                timeout=60,
                env={
                    **os.environ,
                    "ANSIBLE_COLLECTIONS_PATH": str(dest / "collections"),
                },
            )
            if result.returncode:
                raise SystemExit(result.stderr)
            print("Detected:", target, expected)
            (dest / path).write_text(source)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        run_tests(*sys.argv[1:])
    else:
        verify()
