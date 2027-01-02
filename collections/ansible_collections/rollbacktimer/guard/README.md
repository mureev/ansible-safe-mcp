---
last_reviewed: 2026-12-31
---

# RollbackTimer

## Purpose

Run a guarded Linux change from an ordinary Ansible playbook. The target takes a
snapshot and starts its own timer before the change. If the controller cannot
confirm before the deadline, the host attempts to restore the snapshot.

## Install from an archive

With Python and `ansible-core` 2.17 or newer, choose one archive.

For the [v0.7.0 release](https://github.com/mureev/ansible-safe-mcp/releases/tag/v0.7.0),
download the archive and `SHA256SUMS` to an empty `dist/` directory, then run

```sh
(cd dist && shasum -a 256 -c SHA256SUMS) &&
ansible-galaxy collection install dist/rollbacktimer-guard-0.2.0.tar.gz &&
ansible-doc rollbacktimer.guard.arm
```

To build 0.3.0 from this checkout instead, run

```sh
mkdir -p dist &&
ansible-galaxy collection build collections/ansible_collections/rollbacktimer/guard --output-path dist &&
ansible-galaxy collection install dist/rollbacktimer-guard-0.3.0.tar.gz &&
ansible-doc rollbacktimer.guard.arm
```

Ansible Galaxy publication of `rollbacktimer.guard` is pending.

## Usage

```yaml
- hosts: web
  become: true
  tasks:
    - rollbacktimer.guard.arm:
        id: appconfig1
        window: 10m
        paths: [/etc/example-app/config.yml]
        services: [example-app]
    - ansible.builtin.copy:
        src: config.yml
        dest: /etc/example-app/config.yml
    - ansible.builtin.service:
        name: example-app
        state: restarted
    - rollbacktimer.guard.confirm:
        id: appconfig1
        checks: [ssh, "url:http://127.0.0.1:8080/health"]
```

Adapt the inventory, file, service and health endpoint. Allow time for the
change, a fresh SSH connection and all the checks. The default check verifies
Ansible can connect and execute a module. Supply a check that exercises your
application. A failed check after a successful connection attempts immediate
recovery. If SSH is unavailable, the host timer remains responsible for recovery.

Use `status` to read the pending and last outcomes, `extend` to move the deadline,
and `revert` to request immediate recovery. Match the ID and check the restored
files and the application before doing further work.

## Create one new public file (0.3.0 source build)

For a fenced Linux writer, set `arm` options `paths: [/etc/example/peer.pem]`,
the default `state_dir`, `fence: true`, an alphanumeric `id` and `create_sha256` with the lowercase
SHA-256 of the exact bytes. Omit services and firewall. In the matching
`guard.sh run-scoped` job slice, run as root
`/var/lib/ansible-confirmed/guard.sh create ID` with 1–65536 bytes on stdin.
Use `no_log: true` and `stdin_add_newline: false`. Check the application
before calling `confirm` from outside the writer slice.

The destination must be absent. Its parents and the state directory must
be root-controlled physical directories on the same filesystem with hard
links. Keep other administrators and older controllers out of the window.
Requires systemd, cgroup v2, setpriv, flock, sync -f and /usr/bin/python3.
The guard creates a root-owned 0644 file and retains a private hard link
until confirmation or rollback. After stopping writers it checks identity,
permissions, link count and digest. A missing file blocks confirmation.
Rollback accepts absence or unlinks the verified file. On conflict it
reports `revert-failed` and retains the snapshot for manual investigation.
Verify the path and resolve the conflict before retrying `revert` by ID.

## Consumers

Use the collection from an Ansible controller over SSH. The target owns the
snapshot, timer and last outcome. The controller runs the checks and confirms
the specific change ID.

## Recovery limits

- Linux target with Python, SSH and privilege escalation. Systemd uses a
  transient timer and a boot check. The detached fallback cannot recover a
  pending change across reboot. Run one guarded change at a time per target.
  Where systemd is absent, serialize runs through your controller.
- The snapshot covers explicitly listed files or directories, and the firewall
  ruleset if requested. A previously absent path is removed on restore.
  Listed services are reloaded or restarted. Keep a separate backup for data
  outside those paths, packages, databases and effects on other systems.
- Standalone playbooks default to no writer fencing. Keep writers in the
  foreground and allow them to finish inside the window. Already-running
  services, external writes and late writes may need their own recovery.
- Independent observer evidence is opt-in. With `require_observer: true`,
  missing evidence prevents confirmation even when SSH and the application
  pass. Use the [observer contract](https://github.com/mureev/ansible-safe-mcp/blob/main/docs/observer.md)
  when configuring independent verification.

## Versioning

The archive version comes from this collection's `galaxy.yml`. Pin an archive
version for each controller and finish or verify active changes before upgrading.
Read the [packaging decision](https://github.com/mureev/ansible-safe-mcp/blob/main/docs/adr/0001-package-rollbacktimer-from-shared-source.md)
for the relationship between RollbackTimer and MCP.

[Disposable SSH lab](https://github.com/mureev/ansible-safe-mcp/blob/main/rollbacktimer/lab/README.md)
