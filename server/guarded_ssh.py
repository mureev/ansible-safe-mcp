"""Put each Ansible SSH command in its on-host job scope."""

import os
import re
import shlex
import sys


def ssh_arguments(ssh, job, args):
    if not re.fullmatch(r"[A-Za-z0-9]{1,64}", job):
        raise ValueError("invalid guarded job id")
    # Ansible's reset uses an OpenSSH control operation without a remote command.
    if len(args) >= 3 and args[-3] == "-O":
        return [ssh, *args]
    if len(args) < 2:
        raise ValueError("guarded SSH requires a remote command")
    remote = [
        "sudo",
        "-n",
        "/bin/sh",
        "/var/lib/ansible-confirmed/guard.sh",
        "run-scoped",
        job,
        args[-1],
    ]
    return [ssh, *args[:-1], shlex.join(remote)]


if __name__ == "__main__":
    arguments = ssh_arguments(sys.argv[1], sys.argv[2], sys.argv[3:])
    os.execv(arguments[0], arguments)
