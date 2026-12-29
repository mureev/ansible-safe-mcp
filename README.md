<div align="center">

# Ansible Safe MCP

**Run approved Ansible changes from Claude or Codex under a rollback timer.**

![Status](https://img.shields.io/badge/status-0.4%20preview-d29922)
![Ansible](https://img.shields.io/badge/ansible--core-2.17%2B-EE0000)
[![Galaxy](https://img.shields.io/badge/galaxy-mureev.confirmed-EE0000?logo=ansible&logoColor=white)](https://galaxy.ansible.com/ui/repo/published/mureev/confirmed/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

<img src="docs/hero.svg" width="760" alt="On the host's clock: arm at 21:04, apply, SSH lost at 21:05, deadline at 21:14. With block/rescue the undo waits on the controller and the host is still changed at the deadline. With ansible-safe-mcp the undo was armed on the host for a 10-minute window, and the host is restored at the deadline.">

Claude or Codex writes the playbook and can show you a diff. On Linux, confirmation comes before the remote dry run and the change runs under a timer that lives on the host.<br>
To install it, give your agent this link:

```
https://github.com/mureev/ansible-safe-mcp
```

</div>

---

## Why it's safe

The fear that stops people from letting an agent near their servers is specific: *it changes something, loses the
connection, and nobody can get back in.* Ansible's own safety net can't catch that, because the rescue runs on the
machine that just lost the connection. Network gear solved this long ago with *commit confirmed*: apply, start a
timer on the device, and roll back unless someone reconnects and says "keep it". This brings that to every host
Ansible can reach (Linux: a systemd timer; Windows: a SYSTEM task; macOS: a LaunchDaemon; RouterOS: Safe Mode;
OpenWrt: a timer in RAM), and puts four more gates in front of it:

<img src="docs/gates.svg" width="760" alt="Five steps: inspect through the look account, validate the playbook, approve its version, arm an on-host snapshot and timer, then verify the change. If verification fails, the guard attempts to restore the snapshot.">

The timer restores the files and settings covered by the platform's snapshot. Linux MCP apply uses systemd
and cgroup v2 to stop the job's own workers before restoring files. Keep mutating workers in the foreground
so they stay with the job. Package changes, existing services, external calls and data outside the snapshot
need their own recovery procedure. Leave enough window for the longest step and its verification.

The approval binds the captured project files, inventory and declared external assets. An apply's dry run and
execution use the same captured files. Playbooks use relative paths for controller-side assets in the project
or declared in `approve_also`. The optional `ansible-safe.yml` must contain a YAML mapping.
Its only supported key is `approve_also`. Use `approve_also: []` for no extra paths. The managed inventory needs a single `all` group.
Unreadable files, duplicate keys and empty documents stop processing. Repair invalid inventory before starting the server. An already running server still reports job status if inventory becomes unreadable. Controller isolation is a separate area of work.

For single-host Linux changes, an administrator can also require an [independent observer](docs/observer.md)
before arming, before confirmation and again after the host commits. If the last check fails,
the host may keep the change. The server holds further work for investigation. This mode
requires a separately managed local service.

## Is it for you?

You run a few servers, routers or PCs over SSH and want Claude to do the chores: patch, fix, look into why the disk
filled up. It works on **Linux, Windows, macOS, MikroTik RouterOS and OpenWrt**, directly or through a jump host,
from the Claude desktop app (chat or Cowork) or OpenAI Codex on a Mac. If you have Ansible Automation Platform, Red Hat's own MCP server fits better
([the other options](AGENTS.md#why-not-the-standard-options)).

The timers also work without Claude: [`mureev.confirmed`](https://galaxy.ansible.com/ui/repo/published/mureev/confirmed/)
is a plain Ansible collection on Galaxy.

## For agents

To check whether your MCP client displays an approval card, ask it to run `approval_probe`. The test contacts no
hosts. It reports whether the client returned an explicit decision, declined, or timed out.
Set `ASM_CHAT_APPROVALS=1` in Codex to show the server's confirmations in chat. A client with neither a native
dialog nor MCP elicitation gets an adapter — DeepSeek Harness has one in [`clients/dsh/`](clients/dsh/README.md);
it installs the deciding plugin and its bridge outside the checkout, binds each card to the tool call that asked in
DSH's own event stream, and treats the card's "Allow once" as one run. [`clients/`](clients/README.md) describes the
channel model. Existing approval rules and rollback protections still apply. [In-chat approvals](docs/chat-approval.md)

Everything an agent needs, to install it and then to use it, is in **[AGENTS.md](AGENTS.md)**. Read it before installing.

## License

MIT. Ansible® is a registered trademark of Red Hat, Inc. This project is not affiliated with or endorsed by Red Hat.
