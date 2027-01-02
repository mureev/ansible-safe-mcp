"""Operator-defined, create-only public file transfers. No project tasks or variables."""

from dataclasses import dataclass
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

import certificate_source
import file_source
import routeros


SSH_OPTIONS = [
    "-F",
    "/dev/null",
    "-o",
    "GlobalKnownHostsFile=/dev/null",
    "-o",
    "UpdateHostKeys=no",
]


@dataclass(frozen=True)
class Route:
    source: str
    path: str
    target: str
    destination: str
    pin: str
    profile: str
    role: str = ""
    identity: str = ""

    def __post_init__(self):
        if self.source == self.target or not all(
            isinstance(h, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", h)
            for h in (self.source, self.target)
        ):
            raise ValueError("two different inventory names required")
        for path in (self.path, self.destination):
            if self.profile == "public-file" and self.role == self.identity == "":
                file_source.validate(path, self.pin)
            elif self.profile == "public-certificate":
                certificate_source.validate(path, self.pin, self.role, self.identity)
            else:
                raise ValueError("invalid public file profile")

    def describe(self):
        pin = bytes.fromhex(self.pin).hex(":")
        cert = self.profile == "public-certificate"
        label = (
            f"Public {self.role} certificate for {self.identity}"
            if cert
            else "Public file"
        )
        return (
            f"{label}\n"
            f"Read {self.source} → {self.path}\n"
            f"Create {self.target} → {self.destination} (root, 0644)\n"
            "Rollback removes only the unchanged new file.\n"
            f"{'DER' if cert else 'File'} SHA-256 {pin}"
        )

    def preview(self):
        return json.dumps(
            [
                dict(
                    hosts=self.target,
                    gather_facts=False,
                    become=True,
                    tasks=[
                        {
                            "ansible.builtin.stat": dict(
                                path=self.destination,
                                follow=False,
                                get_checksum=False,
                                get_mime=False,
                                get_attributes=False,
                            ),
                            "register": "asm_peer",
                        },
                        {
                            "ansible.builtin.assert": {
                                "that": "not asm_peer.stat.exists",
                                "fail_msg": "Destination must be absent",
                            }
                        },
                    ],
                )
            ]
        )

    def payload(self, stack, cfg, record):
        ssh = routeros.ssh_base(
            record,
            record["asm_look_user"],
            cfg.frozen_hosts,
            record.get("asm_look_key"),
        )
        ssh[1:1] = SSH_OPTIONS
        data = (
            file_source.read(ssh, self.path, self.pin)
            if self.profile == "public-file"
            else certificate_source.read(
                ssh, self.path, self.pin, self.role, self.identity
            )
        )
        file = stack.enter_context(tempfile.TemporaryFile(dir=cfg.project))
        file.write(
            json.dumps({"asm_payload": base64.b64encode(data).decode("ascii")}).encode()
        )
        file.seek(0)
        return file.fileno(), hashlib.sha256(data).hexdigest()


def routes(settings):
    entries = settings.get("files", {})
    if not isinstance(entries, dict):
        raise ValueError("expected named routes")
    result = {}
    for name, spec in entries.items():
        if not isinstance(name, str) or not re.fullmatch("[a-z][a-z0-9_-]{0,47}", name):
            raise ValueError("invalid route name")
        result[f"files/{name}.yml"] = Route(**spec)
    return result


def stage(cfg, directory, rel, route):
    # A separate playbook and inventory root excludes project plugins and host_vars.
    root = Path(directory) / "route"
    (root / "files").mkdir(parents=True, mode=0o700)
    (root / rel).write_text(route.preview())
    (root / "hosts.yml").write_bytes(Path(cfg.inventory).read_bytes())
    (root / "ansible-safe.yml").write_bytes(
        (Path(cfg.project) / "ansible-safe.yml").read_bytes()
    )
    (root / "pins").write_bytes(Path(cfg.known_hosts).read_bytes())
    cfg.project = os.fspath(root)
    cfg.inventory = str(root / "hosts.yml")
    cfg.frozen_hosts = str(root / "pins")
    cfg.route = route


def writer(job, target, executable):
    decoder = (
        "import base64,subprocess,sys;"
        "data=base64.b64decode(sys.stdin.buffer.read(),validate=True);"
        "subprocess.run(['/bin/sh','/var/lib/ansible-confirmed/guard.sh','create',sys.argv[1]],input=data,check=True)"
    )
    return [
        f"- hosts: {json.dumps(target)}",
        "  gather_facts: false",
        "  become: true",
        "  vars:",
        "    ansible_connection: ssh",
        f"    ansible_ssh_executable: {json.dumps(executable)}",
        "  tasks:",
        "    - name: Create the pinned public file",
        "      no_log: true",
        "      diff: false",
        "      ansible.builtin.command:",
        "        argv: "
        + json.dumps(["/usr/bin/python3", "-I", "-S", "-c", decoder, job]),
        '        stdin: "{{ asm_payload }}"',
        "        stdin_add_newline: false",
    ]
