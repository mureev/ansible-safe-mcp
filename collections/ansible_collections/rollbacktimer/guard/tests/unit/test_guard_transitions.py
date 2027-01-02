"""Exercise the POSIX guard with a fake scheduler, without system services or root."""

import fcntl
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest


COLLECTION = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "mureev_guard", COLLECTION / "plugins/module_utils/guard.py"
)
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)

FAKE_SCHEDULER = r"""
PLIST="$D/test.plist"
has_systemd() {
  if [ "${MARK_CONTENDER:-}" = yes ]; then : > "$D/contender-started"; fi
  return 0
}
is_darwin() { [ "${FAKE_DARWIN:-}" = yes ]; }
install_boot_unit() { [ "${FAIL_BOOT_UNIT:-}" != yes ]; }
systemctl() {
  if [ "${PARTIAL:-}" != yes ]; then
    for anchor in init.scope system.slice -.mount; do
      case "$1" in
        list-units) echo "$anchor loaded active active";;
        show) printf 'Id=%s\nNeedDaemonReload=no\n\n' "$anchor";;
      esac
    done
  fi
  if [ "$1" = list-units ]; then
    if [ -e "$D/queried" ] && [ -n "${AFTER_LIST:-}" ]; then
      echo "$AFTER_LIST"
    else
      echo "${LISTING-fixture.service loaded active running}"
    fi
    return "${LIST_RC:-0}"
  fi
  if [ "$1" = show ]; then
    if [ -e "$D/queried" ] && [ "${LATE_EDIT:-}" = yes ]; then
      echo "Id=fixture.service"; echo "NeedDaemonReload=yes"; return 0
    fi
    : > "$D/queried"
    printf '%s\n' "${MANAGER-Id=fixture.service
NeedDaemonReload=no}"
    return "${SHOW_RC:-0}"
  fi
  return 0
}
schedule() {
  if [ "${CANCEL_EXIT:-}" = scheduling ]; then exit 98; fi
  if [ "${FAIL_SCHEDULE:-}" = yes ]; then return 1; fi
  printf '%s %s\n' "$1" "$2" >> "$D/schedules"
}
unschedule() {
  if [ "${CANCEL_EXIT:-}" = before ]; then exit 98; fi
  if [ "${INTERRUPT_AFTER_COMMIT:-}" = yes ]; then exit 99; fi
  if [ -n "${AFTER_CANCEL:-}" ]; then echo "$AFTER_CANCEL" > "$D/clock"; fi
  if [ "${CANCEL_EXIT:-}" = after ]; then exit 98; fi
  return 0
}
timer_alive() { echo yes; }
stop_writers() {
  if [ -f "$D/confirming" ]; then : > "$D/stopped-for-confirm"; fi
  if [ -n "${AFTER_STOP:-}" ]; then echo "$AFTER_STOP" > "$D/clock"; fi
  if [ "${INTERRUPT_BEFORE_COMMIT:-}" = yes ]; then exit 99; fi
  [ "${WRITER_STOP_FAILED:-}" != yes ]
}
sync() { return 0; }
now() {
  if [ "${TIMER_CLAIM:-}" = yes ] && [ -f "$D/armed" ]; then mv "$D/armed" "$D/reverting"; fi
  if [ -f "$D/clock" ]; then cat "$D/clock"; return; fi
  if [ "${PAUSE_BEFORE_ARM:-}" = yes ]; then
    : > "$D/snapshot-ready"
    while [ ! -e "$D/resume" ]; do sleep 0.02; done
  fi
  date +%s
}
"""


class GuardTransitions(unittest.TestCase):
    def test_systemd_schedule_sets_explicit_timer_accuracy(self):
        body = guard.GUARD_SH.split("\nschedule() {", 1)[1].split("\n}", 1)[0]
        script = (
            """
backend() { echo systemd; }
systemctl() { return 0; }
fake_run() { printf '%s\\n' "$@"; return "$RESULT"; }
UNIT=sample
schedule() {"""
            + body.replace("systemd-run ", "fake_run ")
            + "\n}\nschedule 30 example"
        )
        for code in (0, 1):
            result = subprocess.run(
                ["sh", "-c", script],
                env=dict(os.environ, RESULT=str(code)),
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(result.returncode, code, result.stderr)
            args = result.stdout.splitlines()
            self.assertIn("--timer-property=AccuracySec=1s", args)
            self.assertIn("--on-active=30", args)
            self.assertEqual(args[-3:], ["revert", "timeout", "example"])

    def test_plist_without_loaded_daemon_is_not_a_timer(self):
        body = guard.GUARD_SH.split("timer_alive() {", 1)[1].split("\n}", 1)[0]
        script = (
            'PLIST="$1"; backend() { echo launchd; }; launchctl() { return "$2_status"; }; timer_alive() {'
            + body
        )
        for status, expected in ((1, "no"), (0, "yes")):
            result = subprocess.check_output(
                [
                    "sh",
                    "-c",
                    script.replace('"$2_status"', str(status)) + "\n}\ntimer_alive",
                    "fixture",
                    str(self.script),
                ],
                text=True,
            )
            self.assertEqual(result.strip(), expected)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # BSD tar refuses to restore through macOS's /var symlink.
        self.state = Path(self.tmp.name).resolve()
        self.script = self.state / "guard.sh"
        entry = 'mkdir -p "$D"; chmod 755 "$D"'
        self.script.write_text(guard.GUARD_SH.replace(entry, FAKE_SCHEDULER + entry))
        # macOS provides flock(2) even when the flock command is absent.
        flock = self.state / "flock"
        # Keep interpreter startup hooks out of the fake utility's timing.
        flock.write_text(
            "#!/bin/sh\n"
            "exec python3 -I -S - \"$@\" <<'PY'\n"
            "import fcntl, sys\n"
            "flag, fd = sys.argv[1:]\n"
            "fcntl.flock(int(fd), {'-x': fcntl.LOCK_EX, '-u': fcntl.LOCK_UN}[flag])\n"
            "PY\n"
        )
        flock.chmod(0o700)

    def test_lock_helper_releases_the_inherited_descriptor(self):
        path = self.state / "test.lock"
        with path.open("w") as owner, path.open("r+") as contender:

            def invoke(flag):
                subprocess.run(
                    [self.state / "flock", flag, str(owner.fileno())],
                    pass_fds=(owner.fileno(),),
                    check=True,
                    timeout=5,
                )

            invoke("-x")
            with self.assertRaises(BlockingIOError):
                fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
            invoke("-u")
            fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def run_guard(self, *args, background=False, payload=None, **env):
        command = ["/bin/sh", str(self.script), *map(str, args)]
        environment = dict(os.environ, **env)
        environment.update(
            ANSIBLE_CONFIRMED_DIR=str(self.state),
            PATH=str(self.state) + os.pathsep + environment.get("PATH", ""),
        )
        options = dict(
            env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        if background:
            return subprocess.Popen(command, **options)
        return subprocess.run(
            command, timeout=10, input=payload, check=False, **options
        )

    def request(self, name):
        directory = self.state / ("req." + name)
        directory.mkdir()
        (directory / "paths").write_text(str(self.state / name) + "\n")
        (directory / "services").write_text("")
        (directory / "firewall").write_text("0\n")
        return directory

    def prepare_creation(self):
        # Substitute the test user, fixture directory and simulated cgroup only.
        script = self.script.read_text()
        script = script.replace(
            "info.st_uid == 0 and", "info.st_uid == os.getuid() and"
        )
        script = script.replace(
            "info.st_uid == info.st_gid == 0",
            "info.st_uid == os.getuid() and info.st_gid == os.getgid()",
        )
        script = script.replace(
            "os.fchown(out.fileno(), 0, 0)",
            "os.fchown(out.fileno(), os.getuid(), os.getgid())",
        )
        script = script.replace(
            'os.open("/", os.O_DIRECTORY)', "os.open(state, os.O_DIRECTORY)"
        )
        script = script.replace(
            "directory.parts[1:]", "directory.relative_to(state).parts"
        )
        script = script.replace("/sys/fs/cgroup/cgroup.controllers", "$D/fixture")
        script = script.replace("! command -v setpriv", "! command -v sh")
        script = script.replace("/proc/self/cgroup", '"$D/fixture"')
        self.script.write_text(script)
        (self.state / "fixture").write_text(
            "0::/ansibleconfirmed.slice/ansibleconfirmed-job.slice/scope"
        )
        directory = self.state / "etc"
        directory.mkdir(mode=0o755)
        self.dest = directory / "public"
        req = self.request("create")
        (req / "paths").unlink()
        (req / "fence").write_text("1")
        pin = hashlib.sha256(b"public data").hexdigest()
        digest = hashlib.sha256(script.encode()).hexdigest()
        (req / "create").write_text(f"{digest} {pin} {self.dest}")
        result = self.run_guard("arm", "job", 120, req)
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual((self.state / "snap/absent").read_bytes(), b"")

    def publish(self):
        result = self.run_guard("create", "job", payload="public data")
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(result.stdout, "state=created\nid=job\n")
        self.assertEqual(self.dest.stat().st_nlink, 2)

    def test_create_confirm_requires_proof_after_stop(self):
        self.prepare_creation()
        self.assertNotEqual(
            self.run_guard("create", "job", payload="wrong").returncode, 0
        )
        self.assertNotEqual(self.run_guard("confirm", "job").returncode, 0)
        self.publish()
        self.assertEqual(self.run_guard("confirm", "job").returncode, 0)
        self.assertEqual(self.dest.read_bytes(), b"public data")
        self.assertEqual(self.dest.stat().st_nlink, 1)
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o644)

    def test_creation_boot_timeout_removes_only_our_file(self):
        self.prepare_creation()
        self.publish()
        (self.state / "armed").write_text("job 1\n")
        self.assertIn("state=reverted", self.run_guard("boot").stdout)
        self.assertFalse(self.dest.exists())

    def test_replaced_or_modified_file_blocks_confirm_and_revert(self):
        self.prepare_creation()
        self.publish()
        self.dest.write_bytes(b"modified")
        self.assertNotEqual(self.run_guard("confirm", "job").returncode, 0)
        self.dest.write_bytes(b"public data")
        self.dest.unlink()
        self.dest.write_bytes(b"public data")
        self.assertNotEqual(self.run_guard("confirm", "job").returncode, 0)
        self.assertIn(
            "state=revert-failed", self.run_guard("revert", "timeout", "job").stdout
        )
        self.assertTrue(self.dest.exists())
        self.assertTrue((self.state / "snap/witness").exists())

    def test_racing_symlink_survives_failed_link_and_rollback(self):
        self.prepare_creation()
        self.dest.symlink_to(self.script)
        self.assertNotEqual(
            self.run_guard("create", "job", payload="public data").returncode, 0
        )
        self.assertIn(
            "state=revert-failed", self.run_guard("revert", "timeout", "job").stdout
        )
        self.assertTrue(self.dest.is_symlink())
        self.dest.unlink()
        self.assertIn("state=reverted", self.run_guard("boot").stdout)

    def wait_for(self, name):
        deadline = time.monotonic() + 5
        while not (self.state / name).exists():
            self.assertLess(time.monotonic(), deadline, "timed out waiting for " + name)
            time.sleep(0.02)

    def test_arm_requires_clean_manager_before_snapshot_and_boot_setup(self):
        clean = "Id=fixture.service\nNeedDaemonReload=no"
        for index, value in enumerate(
            (
                "",
                "Id=incomplete",
                clean + "\n\n" + clean,
                clean + "\n\nId=other.service\nNeedDaemonReload=yes",
                "NeedDaemonReload=no\nId=fixture.service",
            )
        ):
            request = self.request("fixture" + str(index))
            result = self.run_guard(
                "arm",
                "current",
                120,
                request,
                MANAGER=value,
                SHOW_RC="1" if index == 4 else "0",
            )
            self.assertEqual(result.returncode, 5, result.stdout + result.stderr)
            self.assertFalse(request.exists())
            self.assertFalse((self.state / "snap").exists())
            self.assertFalse((self.state / "armed").exists())
        (self.state / "queried").unlink()
        result = self.run_guard(
            "arm", "current", 120, self.request("late"), LATE_EDIT="yes"
        )
        self.assertEqual(result.returncode, 5)
        self.assertFalse((self.state / "schedules").exists())
        self.assertFalse((self.state / "armed").exists())

    def test_partial_or_changing_manager_cannot_arm(self):
        one = "fixture.service loaded active running"
        two = one + "\nother.timer loaded active waiting"
        for index, env in enumerate(
            (
                dict(LISTING=two),
                dict(AFTER_LIST=two),
                dict(LISTING=two, AFTER_LIST=one),
                dict(AFTER_LIST="replacement.service loaded active running"),
                dict(LISTING=one + "\n" + one),
                dict(LIST_RC="1"),
                dict(PARTIAL="yes"),
                dict(MANAGER="Id=fixture.service\nNeedDaemonReload=yes"),
                dict(LISTING=""),
            )
        ):
            with self.subTest(env=env):
                (self.state / "queried").unlink(missing_ok=True)
                request = self.request("incomplete" + str(index))
                result = self.run_guard("arm", "current", 120, request, **env)
                self.assertEqual(result.returncode, 5, result.stdout + result.stderr)
                self.assertFalse(request.exists())
                self.assertFalse((self.state / "armed").exists())
                self.assertFalse((self.state / "snap").exists())

    def test_pending_manager_edits_do_not_block_recovery(self):
        result = self.run_guard(
            "arm",
            "current",
            120,
            self.request("fixture"),
            LISTING="fixture.service loaded active running\nother.timer loaded active waiting",
            MANAGER="NeedDaemonReload=no\nId=other.timer\n\nId=fixture.service\nNeedDaemonReload=no",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result = self.run_guard("revert", "timeout", "current", SHOW_RC="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_two_concurrent_arms_preserve_the_first_snapshot(self):
        first = self.run_guard(
            "arm",
            "first",
            120,
            self.request("first"),
            background=True,
            PAUSE_BEFORE_ARM="yes",
        )
        second = None
        try:
            self.wait_for("snapshot-ready")
            second = self.run_guard(
                "arm",
                "second",
                120,
                self.request("second"),
                background=True,
                MARK_CONTENDER="yes",
            )
            self.wait_for("contender-started")
        finally:
            (self.state / "resume").touch()
            first_out, first_err = first.communicate(timeout=10)
            if second is not None:
                second_out, second_err = second.communicate(timeout=10)
        self.assertEqual(first.returncode, 0, first_out + first_err)
        self.assertEqual(second.returncode, 3, second_out + second_err)
        self.assertTrue((self.state / "armed").read_text().startswith("first "))
        self.assertEqual(
            (self.state / "snap/absent").read_text(), str(self.state / "first") + "\n"
        )
        self.assertEqual((self.state / "schedules").read_text(), "120 first\n")

    def test_extend_checks_id_before_changing_the_deadline(self):
        armed = self.run_guard("arm", "current", 120, self.request("current"))
        self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
        before = (self.state / "armed").read_bytes()
        stale = self.run_guard("extend", 600, "previous")
        self.assertEqual(stale.returncode, 3, stale.stdout + stale.stderr)
        self.assertEqual((self.state / "armed").read_bytes(), before)
        self.assertEqual((self.state / "schedules").read_text(), "120 current\n")

        extended = self.run_guard("extend", 600, "current")
        self.assertEqual(extended.returncode, 0, extended.stdout + extended.stderr)
        self.assertIn("id=current", extended.stdout)
        self.assertEqual(
            (self.state / "schedules").read_text(), "120 current\n600 current\n"
        )

    def test_late_timer_cannot_revert_another_id(self):
        armed = self.run_guard("arm", "new", 120, self.request("new"))
        self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
        late = self.run_guard("revert", "timeout", "old")
        self.assertEqual(late.returncode, 3, late.stdout + late.stderr)
        self.assertTrue((self.state / "armed").read_text().startswith("new "))

    def test_detached_callback_keeps_original_job_id(self):
        body = guard.GUARD_SH.split("\nschedule() {", 1)[1].split("\n}", 1)[0]
        command = body.split("nohup setsid ", 1)[1].split("</dev/null", 1)[0]
        self.script.write_text('printf "%s\\n" "$@"\n')
        result = subprocess.run(
            [
                "sh",
                "-c",
                "D=$1; secs=0; timer_id=previous; " + command,
                "fixture",
                str(self.state),
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["revert", "timeout", "previous"])

    def test_failed_extension_restores_snapshot_instead_of_leaving_no_timer(self):
        armed = self.run_guard("arm", "current", 120, self.request("current"))
        self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
        changed = self.state / "current"
        changed.write_text("new data\n")
        result = self.run_guard("extend", 600, "current", FAIL_SCHEDULE="yes")
        self.assertEqual(result.returncode, 5, result.stdout + result.stderr)
        self.assertIn("state=reverted", result.stdout)
        self.assertFalse(changed.exists())
        self.assertFalse((self.state / "armed").exists())

    def test_systemd_arm_requires_boot_recovery(self):
        result = self.run_guard(
            "arm", "current", 120, self.request("current"), FAIL_BOOT_UNIT="yes"
        )
        self.assertEqual(result.returncode, 5, result.stdout + result.stderr)
        self.assertIn("could not enable boot recovery", result.stdout)
        self.assertFalse((self.state / "armed").exists())
        self.assertFalse((self.state / "schedules").exists())

    def test_darwin_rejects_symbolic_path_parents_before_arming(self):
        target = self.state / "actual"
        target.mkdir()
        (target / "existing").write_text("original\n")
        alias = self.state / "alias"
        alias.symlink_to(target, target_is_directory=True)
        for path in (alias / "existing", alias / "absent" / "file"):
            with self.subTest(path=path):
                request = self.request("current")
                (request / "paths").write_text(str(path) + "\n")
                arm = self.run_guard("arm", "current", 120, request, FAKE_DARWIN="yes")
                self.assertEqual(arm.returncode, 4, arm.stdout + arm.stderr)
                self.assertIn("symbolic-link parent", arm.stdout)
                self.assertFalse((self.state / "armed").exists())
                self.assertFalse((self.state / "schedules").exists())
                self.assertEqual((target / "existing").read_text(), "original\n")

    def interrupt_restore(self):
        target = self.state / "target"
        target.write_text("original\n")
        armed = self.run_guard("arm", "current", 120, self.request("target"))
        self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
        target.write_text("updated\n")
        archive = self.state / "snap/files.tar"
        saved = archive.read_bytes()
        archive.unlink()
        result = self.run_guard("revert", "manual", "current")
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertIn("state=revert-failed", result.stdout)
        self.assertEqual(target.read_text(), "updated\n")
        state = guard.read_state(str(self.state))
        self.assertEqual((state["state"], state["id"]), ("reverting", "current"))
        archive.write_bytes(saved)
        return target

    def test_partial_restore_can_be_retried_by_its_original_id(self):
        target = self.interrupt_restore()
        wrong_job = self.run_guard("revert", "retry", "previous")
        self.assertEqual(wrong_job.returncode, 3, wrong_job.stdout + wrong_job.stderr)
        self.assertEqual(target.read_text(), "updated\n")
        result = self.run_guard("revert", "retry", "current")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        receipt = guard.parse_output(result.stdout)
        self.assertEqual((receipt["state"], receipt["id"]), ("reverted", "current"))
        self.assertEqual(target.read_text(), "original\n")
        self.assertFalse((self.state / "reverting").exists())

    def test_boot_resumes_partial_restore(self):
        target = self.interrupt_restore()
        result = self.run_guard("boot")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("current (reboot-resume)", result.stdout)
        self.assertEqual(target.read_text(), "original\n")

    def test_writers_must_stop_before_the_snapshot_is_restored(self):
        target = self.state / "fixture"
        target.write_text("original\n")
        armed = self.run_guard("arm", "current", 120, self.request("fixture"))
        self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
        target.write_text("updated\n")
        result = self.run_guard("revert", "manual", "current", WRITER_STOP_FAILED="yes")
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertIn("guarded writers have not stopped", result.stdout)
        self.assertEqual(target.read_text(), "updated\n")
        self.assertTrue((self.state / "snap/files.tar").exists())
        result = self.run_guard("revert", "retry", "current")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(target.read_text(), "original\n")

    def test_confirmation_after_the_deadline_restores_instead(self):
        armed = self.run_guard("arm", "current", 120, self.request("fixture"))
        self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
        (self.state / "armed").write_text("current 1\n")
        target = self.state / "fixture"
        target.write_text("updated\n")
        result = self.run_guard("confirm", "current")
        self.assertEqual(result.returncode, 6, result.stdout + result.stderr)
        self.assertIn("was already reverted after the deadline", result.stdout)
        self.assertFalse(target.exists())

        self.assertFalse(
            (self.state / "stopped-for-confirm").exists(), "expired before stop"
        )

    def test_deadline_before_timer_dispatch(self):
        for backend in ("detached", "systemd", "launchd"):
            for action, start, end in [
                ("confirm", 100, 100),
                ("confirm", 99, 101),
                ("extend", 101, 101),
                ("extend", 99, 100),
            ]:
                with self.subTest(backend=backend, action=action, start=start):
                    job = f"{backend}-{action}-{start}"
                    armed = self.run_guard("arm", job, 120, self.request(job))
                    self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
                    (self.state / "backend").write_text(backend + "\n")
                    (self.state / "armed").write_text(job + " 100\n")
                    (self.state / "clock").write_text(str(start))
                    target = self.state / job
                    target.write_text("candidate")
                    args = (
                        ("confirm", job) if action == "confirm" else ("extend", 30, job)
                    )
                    result = self.run_guard(
                        *args, AFTER_STOP=str(end), AFTER_CANCEL=str(end)
                    )
                    self.assertEqual(
                        result.returncode,
                        6,
                        f"expired {job}",
                    )
                    self.assertIn("state=reverted", result.stdout)
                    self.assertIn(
                        f" {job} (expired-", (self.state / "last").read_text()
                    )
                    self.assertFalse(target.exists())
                    self.assertFalse((self.state / "snap").exists())

    def test_slow_timer_cancellation_cannot_confirm_late(self):
        for backend in ("launchd", "detached"):
            armed = self.run_guard("arm", backend, 120, self.request(backend))
            self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
            (self.state / "backend").write_text(backend + "\n")
            (self.state / "armed").write_text(backend + " 100\n")
            (self.state / "clock").write_text("99")
            target = self.state / backend
            target.write_text("candidate")
            result = self.run_guard(
                "confirm", backend, AFTER_STOP="99", AFTER_CANCEL="101"
            )
            self.assertEqual(
                result.returncode,
                6,
                "expired after cancel",
            )
            self.assertFalse(target.exists())

    def test_extension_cannot_recreate_a_claimed_marker(self):
        armed = self.run_guard("arm", "current", 120, self.request("fixture"))
        self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
        result = self.run_guard("extend", 600, "current", TIMER_CLAIM="yes")
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertFalse((self.state / "armed").exists())
        self.assertTrue((self.state / "reverting").exists())
        self.assertEqual((self.state / "schedules").read_text(), "120 current\n")

    def test_interrupted_confirmation_is_not_idle_without_a_transition_lock(self):
        for backend in ("launchd", "detached"):
            with self.subTest(backend=backend):
                self.assertEqual(
                    self.run_guard(
                        "arm", backend, 120, self.request(backend)
                    ).returncode,
                    0,
                )
                (self.state / "backend").write_text(backend + "\n")
                stopped = self.run_guard("confirm", backend, CANCEL_EXIT="after")
                self.assertEqual(stopped.returncode, 98)
                self.assertIn("state=confirming", self.run_guard("status").stdout)
                self.assertEqual(
                    guard.read_state(str(self.state))["state"], "confirming"
                )
                self.assertEqual(self.run_guard("confirm", backend).returncode, 5)
                self.assertEqual(
                    self.run_guard("revert", "manual", backend).returncode, 7
                )
                self.assertTrue((self.state / "snap").exists())
                # The fixture knows the original process has exited. Restore the fixture manually.
                (self.state / "confirming").rename(self.state / "armed")
                self.assertEqual(
                    self.run_guard("revert", "manual", backend).returncode, 0
                )

    def test_interrupted_extension_is_visible_and_recoverable(self):
        for backend in ("detached", "launchd"):
            for phase in ("before", "after", "scheduling"):
                name = backend + phase
                armed = self.run_guard("arm", name, 120, self.request(name))
                self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
                (self.state / "backend").write_text(backend + "\n")
                target = self.state / name
                target.write_text("candidate")
                stopped = self.run_guard(
                    "extend", 300, name, CANCEL_EXIT=phase, AFTER_CANCEL="101"
                )
                self.assertEqual(
                    stopped.returncode, 98, stopped.stdout + stopped.stderr
                )
                self.assertIn(
                    "state=extending\nid=" + name, self.run_guard("status").stdout
                )
                state = guard.read_state(str(self.state))
                self.assertEqual((state["state"], state["id"]), ("extending", name))
                self.assertEqual(self.run_guard("confirm", name).returncode, 5)
                self.assertEqual(
                    self.run_guard(
                        "arm", "other", 120, self.request("other")
                    ).returncode,
                    3,
                )
                self.assertEqual(
                    self.run_guard("revert", "manual", "previous").returncode, 3
                )
                self.assertTrue(target.exists())
                result = (
                    self.run_guard("boot")
                    if phase == "before"
                    else self.run_guard("revert", "manual", name)
                )
                self.assertIn("state=reverted", result.stdout)
                self.assertFalse(target.exists())

    def test_launchd_watcher_restores_interrupted_timer_replacement(self):
        result = self.run_guard("arm", "current", 120, self.request("fixture"))
        self.assertEqual(result.returncode, 0, result.stderr)
        (self.state / "backend").write_text("launchd\n")
        target = self.state / "fixture"
        target.write_text("candidate")
        stopped = self.run_guard("extend", 300, "current", CANCEL_EXIT="scheduling")
        self.assertEqual(stopped.returncode, 98)
        watcher = self.run_guard("watch")
        self.assertIn("state=reverted", watcher.stdout)
        self.assertFalse(target.exists())

    def test_live_extension_cannot_be_taken_over(self):
        armed = self.run_guard("arm", "current", 120, self.request("fixture"))
        self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
        claim = self.state / f"extending.{os.getpid()}"
        (self.state / "armed").rename(claim)
        result = self.run_guard("revert", "manual", "current")
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertTrue(claim.exists())
        self.assertTrue((self.state / "snap").exists())

    def test_expired_confirmation_with_incomplete_snapshot(self):
        armed = self.run_guard("arm", "current", 120, self.request("fixture"))
        self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
        (self.state / "armed").write_text("current 1\n")
        (self.state / "snap/present").unlink()
        result = self.run_guard("confirm", "current")
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertIn("state=revert-failed", result.stdout)
        self.assertTrue((self.state / "snap").exists())

    def interrupt_confirmation(self, phase):
        target = self.state / "confirm-target"
        target.write_text("original\n")
        armed = self.run_guard("arm", "current", 120, self.request(target.name))
        self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
        target.write_text("updated\n")
        stopped = self.run_guard(
            "confirm", "current", **{f"INTERRUPT_{phase}_COMMIT": "yes"}
        )
        self.assertEqual(stopped.returncode, 99, stopped.stdout + stopped.stderr)
        return target

    def test_timer_restores_interrupted_confirmation_before_commit(self):
        target = self.interrupt_confirmation("BEFORE")
        status = self.run_guard("status")
        self.assertIn("state=confirming\nid=current", status.stdout)
        state = guard.read_state(str(self.state))
        self.assertEqual((state["state"], state["id"]), ("confirming", "current"))
        stale = self.run_guard("revert", "timeout", "previous")
        self.assertEqual(stale.returncode, 3, stale.stdout + stale.stderr)
        self.assertEqual(target.read_text(), "updated\n")
        timer = self.run_guard("revert", "timeout", "current")
        self.assertEqual(timer.returncode, 0, timer.stdout + timer.stderr)
        self.assertIn("state=reverted", timer.stdout)
        self.assertEqual(target.read_text(), "original\n")

    def test_boot_recovers_legacy_confirming_marker_with_snapshot(self):
        target = self.interrupt_confirmation("BEFORE")
        result = self.run_guard("boot")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("current (reboot-resume)", result.stdout)
        self.assertEqual(target.read_text(), "original\n")

    def test_incomplete_legacy_snapshot_stays_visible_for_recovery(self):
        target = self.interrupt_confirmation("BEFORE")
        (self.state / "snap/present").unlink()
        result = self.run_guard("boot")
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertIn("snapshot metadata missing", result.stdout)
        self.assertEqual(target.read_text(), "updated\n")
        self.assertTrue((self.state / "reverting").exists())

    def test_missing_legacy_archive_does_not_remove_new_files(self):
        target = self.interrupt_confirmation("BEFORE")
        created = self.state / "created"
        (self.state / "snap/absent").write_text(str(created) + "\n")
        created.write_text("new\n")
        (self.state / "snap/files.tar").unlink()
        result = self.run_guard("revert", "manual", "current")
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertIn("snapshot archive missing", result.stdout)
        self.assertEqual(target.read_text(), "updated\n")
        self.assertEqual(created.read_text(), "new\n")

    def test_late_timer_only_cleans_up_an_interrupted_committed_confirmation(self):
        target = self.interrupt_confirmation("AFTER")
        state = guard.read_state(str(self.state))
        self.assertEqual((state["state"], state["id"]), ("confirmed", "current"))
        self.assertTrue((self.state / "snap/files.tar").exists())
        timer = self.run_guard("revert", "timeout", "current")
        self.assertEqual(timer.returncode, 0, timer.stdout + timer.stderr)
        self.assertIn("state=idle", timer.stdout)
        self.assertEqual(target.read_text(), "updated\n")
        self.assertIn(" current ", timer.stdout)
        self.assertFalse((self.state / "committed").exists())
        self.assertFalse((self.state / "snap").exists())

    def test_new_arm_can_clean_up_a_previously_committed_confirmation(self):
        target = self.interrupt_confirmation("AFTER")
        armed = self.run_guard("arm", "next", 120, self.request("next-target"))
        self.assertEqual(armed.returncode, 0, armed.stdout + armed.stderr)
        self.assertIn("state=armed\nid=next", armed.stdout)
        self.assertFalse((self.state / "committed").exists())
        self.assertEqual(target.read_text(), "updated\n")

    def test_boot_cleans_up_an_interrupted_committed_confirmation(self):
        target = self.interrupt_confirmation("AFTER")
        result = self.run_guard("boot")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(target.read_text(), "updated\n")
        self.assertIn(" current ", (self.state / "last").read_text())
        self.assertFalse((self.state / "committed").exists())


if __name__ == "__main__":
    unittest.main()
