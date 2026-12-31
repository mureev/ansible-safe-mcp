"""Put each Ansible SSH command in its on-host job scope."""

import os
import re
import shlex
import socket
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
    args = sys.argv[1:]
    if args[0] == "--task":
        with socket.socket(socket.AF_UNIX) as gate:
            gate.settimeout(2)
            gate.connect(args[1])
            if gate.recv(1) != b"Y":
                raise SystemExit("task closed")
        args = args[2:]
    arguments = ssh_arguments(args[0], args[1], args[2:])
    os.execv(arguments[0], arguments)
