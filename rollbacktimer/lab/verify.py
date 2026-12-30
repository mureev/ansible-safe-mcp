"""Read the disposable guest independently after each play, including zero-task runs."""

from datetime import datetime
from pathlib import Path
import sys

OUTCOMES = {
    "keep": ("confirmed", "labkeep"),
    "lock": ("reverted", "lablock (timeout)"),
    "application": ("reverted", "labapplication (check failed: probe 2)"),
    "observer": ("reverted", "labobserver (check failed: independent observer)"),
}


def verify(case, state, fixture):
    action, change = OUTCOMES[case]
    if (state / "armed").exists():
        raise ValueError("the timer is still armed")
    record = (state / "last").read_bytes().decode("ascii")
    _, timestamp, _ = record.split(" ", 2)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    stamp = datetime.strptime(timestamp, fmt).strftime(fmt)
    if record != f"{action} {stamp} {change} \n":
        raise ValueError(f"unexpected guard history for {case}")
    if (fixture / "value").read_bytes() != b"kept\n":
        raise ValueError("unexpected fixture contents")
    if (fixture / "health").read_bytes() != b"healthy\n":
        raise ValueError("health file not restored")
    return record


if __name__ == "__main__":
    scenario = sys.argv[1]
    if Path("/etc/rollbacktimer-disposable").read_bytes() != b"rollbacktimer-lab\n":
        sys.exit("wrong guest marker")
    if Path("/etc/ssh/sshd_config.d/91-rollbacktimer-lab.conf").exists():
        sys.exit("the SSH restriction is still present")
    history = verify(
        scenario,
        Path("/var/lib/ansible-confirmed"),
        Path("/var/tmp/rollbacktimer-fixture"),
    )
    print(history, end="", file=sys.stderr)
    print(f"verified {scenario}")
