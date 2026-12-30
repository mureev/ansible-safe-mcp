# Example playbooks

Review the playbook and [recovery limits](../docs/runbook.md#platform-recovery) before use.
Copy it with `playbook action=write` or stage it separately in [observer mode](../docs/observer.md).
Review `plan` before `apply`. Keep checks and rollback options identical.

A saved local approval can cover a matching version and scope. Codex forms and external decisions
cover one operation. [Chat policy](../clients/README.md#when-the-server-asks) can require a fresh decision.
Verify each result through the intended client and [resolve uncertainty](../docs/runbook.md#reconcile-a-missing-result)
before repeating a change.

| Playbook | Hosts | What it does | Apply with |
|---|---|---|---|
| `updates-apt.yml` | Debian, Ubuntu | safe upgrade, reports a pending reboot | — |
| `docker-update.yml` | Linux with Docker Compose | pull newer images, recreate changed containers | `params={"project_dir": "/srv/app"}`, `checks=["url:…"]` |
| `updates-windows.yml` | Windows | Windows Update through a one-time SYSTEM task (Windows refuses to install updates from an SSH session) | `paths=["HKLM:\\SOFTWARE\\asm-updates"]` |
| `keep-awake-windows.yml` | Windows | no sleep for 4 hours, then it ends by itself | `paths=["HKLM:\\SOFTWARE\\asm-awake"]` |
| `keep-awake-macos.yml` | macOS | `caffeinate` for 4 hours | `paths=["/private/var/tmp/asm-awake"]` |

A revert can't uninstall updates or bring old images back; the plan says so.
