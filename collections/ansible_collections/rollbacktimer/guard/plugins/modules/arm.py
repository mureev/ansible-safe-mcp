#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright (c) 2026 Constantine Mureev
# MIT License (see LICENSE)
from __future__ import annotations

DOCUMENTATION = r"""
module: arm
short_description: Snapshot what a change will touch and start a revert timer on the host
description:
  - Commit-confirmed for Linux hosts. Takes a snapshot of O(paths) (and the firewall ruleset with O(firewall)), then
    starts a timer on the host itself. Unless M(rollbacktimer.guard.confirm) runs before the deadline, the host restores
    the snapshot and restarts O(services) on its own, even if Ansible, the SSH connection or the controller is gone.
  - Uses a C(systemd-run) timer plus a boot check when systemd is running; otherwise a detached process (which a reboot
    inside the window loses; RV(survives_reboot) says which).
  - Fails, and arms nothing, if another change is already armed on the host or the timer can't be started.
    Put it before the change, so a failed arm stops the play before anything changes.
version_added: 0.1.0
options:
  id:
    description: Name for this change (letters, digits, C(.-_)). Generated when omitted.
    type: str
  window:
    description: How long the change may stay unconfirmed. Seconds, or C(90s), C(10m), C(1h). 5s to 24h.
    type: raw
    default: 10m
  paths:
    description:
      - Absolute paths the change may create, modify or delete. Paths that don't exist yet are removed on revert;
        directories get back exactly their old contents.
    type: list
    elements: path
    default: []
  create_sha256:
    description:
      - Requires the default O(state_dir) for autonomous recovery.
      - Lowercase SHA-256 of one new public file, supplied later via C(guard.sh create ID).
      - Requires O(fence), one missing path, Python 3 and hard links to the state filesystem.
        Excludes services and firewall. Confirmation verifies the file after stopping writers.
    type: str
    version_added: 0.3.0
  services:
    description: Units to reload or restart after a revert, in this order (systemd, else C(service)).
    type: list
    elements: str
    default: []
  firewall:
    description: Also snapshot and restore the whole firewall ruleset (nft, else iptables-save).
    type: bool
    default: false
  fence:
    description: Require systemd and cgroup v2 and stop the job slice before restoring the snapshot.
    type: bool
    default: false
  state_dir:
    description: Where the guard keeps its script, snapshot and notes on the host.
    type: path
    default: /var/lib/ansible-confirmed
notes:
  - Needs root (C(become)). Systemd hosts also need C(flock) to serialize guard transitions.
    Check mode reports what it would arm and arms nothing.
  - A revert restores files and firewall rules. It can't bring back deleted data outside O(paths), undo calls to
    other systems, or downgrade packages.
author: Constantine Mureev (@mureev)
"""

EXAMPLES = r"""
- name: Change sshd under a 10-minute safety net
  hosts: web
  become: true
  tasks:
    - rollbacktimer.guard.arm:
        window: 10m
        paths: [/etc/ssh/sshd_config.d/50-hardening.conf]
        services: [ssh]
    - ansible.builtin.copy:
        src: 50-hardening.conf
        dest: /etc/ssh/sshd_config.d/50-hardening.conf
    - ansible.builtin.service:
        name: ssh
        state: reloaded
    - rollbacktimer.guard.confirm:
        checks: [ssh]
"""

RETURN = r"""
id:
  description: The change's id.
  type: str
  returned: always
deadline:
  description: Unix time at which the host reverts unless confirmed.
  type: int
  returned: success
deadline_iso:
  description: The deadline in UTC, ISO 8601.
  type: str
  returned: success
backend:
  description: C(systemd) or C(detached).
  type: str
  returned: success
survives_reboot:
  description: Whether the guard still reverts if the host reboots inside the window.
  type: bool
  returned: success
"""

import hashlib
import os
import re
import shutil
import tempfile
import uuid

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.rollbacktimer.guard.plugins.module_utils import guard


def main():
    module = AnsibleModule(
        argument_spec=dict(
            id=dict(type="str"),
            window=dict(type="raw", default="10m"),
            paths=dict(type="list", elements="path", default=[]),
            services=dict(type="list", elements="str", default=[]),
            create_sha256=dict(type="str"),
            firewall=dict(type="bool", default=False),
            fence=dict(type="bool", default=False),
            state_dir=dict(type="path", default=guard.DEFAULT_DIR),
        ),
        supports_check_mode=True,
    )
    p = module.params
    try:
        secs = guard.parse_window(p["window"])
    except ValueError as e:
        module.fail_json(msg="Invalid arm window (%s)" % type(e).__name__)
    cid = p["id"] or uuid.uuid4().hex[:8]
    sd = p["state_dir"].rstrip("/")
    paths = []
    for path in p["paths"]:
        norm = os.path.normpath(path)
        if not os.path.isabs(norm) or "\n" in norm:
            module.fail_json(msg="paths must be absolute: %r" % path)
        if (
            norm == "/"
            or norm == sd
            or norm.startswith(sd + "/")
            or sd.startswith(norm + "/")
        ):
            module.fail_json(
                msg="refusing to snapshot %s: it is / or overlaps the guard state %s"
                % (norm, sd)
            )
        paths.append(norm)
    for s in p["services"]:
        if not s or "\n" in s or "/" in s:
            module.fail_json(msg="bad service name: %r" % s)

    pin = p.get("create_sha256")
    if pin is not None and (
        not re.fullmatch("[0-9a-f]{64}", pin)
        or not p["fence"]
        or p["services"]
        or p["firewall"]
        or len(paths) != 1
        or paths != p["paths"]
        or paths[0].startswith("//")
        or "\r" in paths[0]
        or sd != guard.DEFAULT_DIR
        or not re.fullmatch("[A-Za-z0-9]+", cid)
    ):
        module.fail_json(
            msg="create_sha256 requires the default state directory, a digest, fence, alphanumeric id and one clean absolute path only"
        )

    if module.check_mode:
        module.exit_json(
            changed=True,
            id=cid,
            armed=False,
            window=secs,
            msg="would arm %s for %ds over %d paths" % (cid, secs, len(paths)),
        )

    os.makedirs(sd, mode=0o755, exist_ok=True)
    req = tempfile.mkdtemp(prefix="req.", dir=sd)
    try:
        if pin is None:
            with open(os.path.join(req, "paths"), "w") as f:
                f.write("".join(x + "\n" for x in paths))
        else:
            with open(os.path.join(req, "create"), "w") as f:
                script = hashlib.sha256(guard.GUARD_SH.encode()).hexdigest()
                f.write(f"{script} {pin} {paths[0]}")
        with open(os.path.join(req, "services"), "w") as f:
            f.write("".join(x + "\n" for x in p["services"]))
        with open(os.path.join(req, "firewall"), "w") as f:
            f.write("1\n" if p["firewall"] else "0\n")
        with open(os.path.join(req, "fence"), "w") as f:
            f.write("1\n" if p["fence"] else "0\n")
        rc, data, out, err = guard.run(module, sd, "arm", cid, secs, req)
    finally:
        try:
            shutil.rmtree(req)
        except FileNotFoundError:
            module.debug(
                "Guard already consumed the staged request (FileNotFoundError)"
            )
        except OSError as exc:
            module.warn("Guard request cleanup failed (%s)" % type(exc).__name__)
    if rc != 0 or data.get("state") != "armed":
        module.fail_json(
            msg="not armed: %s" % (data.get("error") or err.strip() or out.strip()),
            id=cid,
            rc=rc,
        )
    data["survives_reboot"] = data.get("backend") == "systemd"
    data["window"] = secs
    module.exit_json(changed=True, armed=True, **data)


if __name__ == "__main__":
    main()
