# Ansible Safe MCP: instructions for agents

For the agent installing it, then the one using it. The short version for people is the [README](README.md).

## Why this exists

Ansible is how most people already change their servers, routers and laptops, and Claude is good at writing
playbooks. What stops people from letting the two meet is one fear: *the agent changes something, loses the
connection, and nobody can get back in.*

Ansible's own answer is `block`/`rescue`, and it can't help in exactly that case. A rescue runs **on the
controller**. When the change cut the controller off from the host, there is nobody left to run it. Network
engineers solved this decades ago with *commit confirmed*: the device applies the change, starts a timer, and rolls
back on its own unless someone reconnects and confirms. Junos has it, Cisco has a revert timer, OpenWrt's LuCI uses it
on every Save & Apply. Linux, Windows and macOS don't have it at all.

This project brings commit-confirmed to everything Ansible manages, and gives Claude an MCP server built around it:

1. **Look** with shipped reads. Account privileges depend on enrollment. Observer mode refuses commands and custom checks.
2. **Plan** freely when you want a separate diff. On Linux, `apply` runs its own `--check --diff` after approval.
3. **Change** with your yes, under a timer on the host. Kept only after the agent proves,
   over a brand-new connection, that the host still answers and still works.

Ready-made playbooks for common chores are in [`examples/`](examples/README.md).

**Your project in your own repo.** Point `ASM_PROJECT` at a folder of your infra repo (`ASM_PROJECT=~/infra/ansible
bash install.sh` once; later installs keep it). The server then makes no nested `.git` and leaves committing to you.
If plays read files outside that folder (`{{ playbook_dir }}/../../stacks`), name those folders in
`<project>/ansible-safe.yml` so a change there needs a new approval:

```yaml
approve_also: [../stacks]
```

## How a change runs

![Five gates between Claude and your hosts](docs/gates.svg)

On Linux confirmation follows local validation of the requested playbook and hosts and precedes the remote
dry run. Agents can pass `why` to describe the purpose. The dry run must pass before the guard is armed.
If you want to see the remote diff before you decide, run the read-only `plan` first.

For a reusable local approval of a Linux playbook you want to run on one host at a time, send `approval_limit`
with the entire agreed set and `limit` with just the current host. The dialog names both the current host and the
set it is approving. A new Codex card authorizes only the current run. Run and verify each job before starting
the next. Keep `approval_limit`, checks, extra rollback paths and services the same when planning and applying
so each one-host run uses the same approval. Changing the playbook version or scope
requires a new approval.

Checks, extra rollback paths and restart services are part of the approval for every apply. Pass the same values
to plan and apply. Static `import_playbook` dependencies are included in the fingerprint. Linux tag exclusions
that would suppress the rollback guard are refused.

Each plan and apply captures the input files in a private working directory. The apply's dry run and execution
use the same copy. Relative layout is preserved for `approve_also` paths. The version includes the inventory
and sibling playbooks or task includes available to the run. Updates to any of those can prompt again.
Controller-side assets belong in regular files under the project or declared relative `approve_also` paths.
Project `checks/`, `docs/`, Git data and unrelated one-offs are outside the working copy. Controller isolation
is tracked separately.

The timer runs on the target. Linux MCP apply requires systemd, cgroup v2 and `setpriv`. It places the remote
Ansible commands and their child processes in the job's slice. The guard closes the job to further writes and
stops the slice before restoring its snapshot. A failed restore retains its snapshot for a same-ID
`job(action="revert")` retry or the next boot. Keep mutating work in the foreground. Changes performed by
already-running services or through external APIs need their own recovery procedure.

| Host | Timer | Snapshot | On expiry |
|---|---|---|---|
| Linux | `systemd-run` timer, plus a boot check for pending deadlines | files the plan touches, firewall ruleset, unit states | restore, reload, restart units |
| Windows | one-time scheduled task as SYSTEM (`\\ansible-safe\\asm-guard-revert`), runs late if the PC was off | the registry keys and files you list (`paths=`) | restore |
| macOS | LaunchDaemon that rereads its deadline at boot (the server sends the guard over SSH: no Python needed) | the paths you list | restore, restart services |
| Synology DSM | a detached timer process (DSM has no `systemd-run`; a reboot inside the window loses it) | the paths you list | restore |
| MikroTik RouterOS | Safe Mode, held by the server for the change (the router undoes it if the session ends abnormally) | the router's own Safe Mode history | Ctrl+D; or the router itself when the session drops |
| OpenWrt | a timer process on the device, in RAM (no Python needed) | `/etc/config`, dropbear, crontabs, firewall and passwd files, in `/tmp` | restore, `reload_config` |

## What it looks like

<img src="docs/readme-session.svg" width="760" alt="A Claude session where a router change that cut SSH undid itself at the deadline.">

**A routine change**

> **You:** Updates are pending on the web servers. Patch them, one at a time.
>
> **Claude:** *(plan)* 2 hosts, 14 packages, kernel unchanged, no reboot needed. `updates.yml` is the version you
> approved last month, so this runs without asking.
>
> **Claude:** web-1: armed (10 min), applied, nginx and the app answer over a fresh connection, confirmed.
> web-2: same, confirmed. Both done; nothing left pending.

**A change that would have locked you out**

> **You:** Move the router's management to VLAN 99 and stop SSH on the LAN.
>
> **Claude:** *(plan)* 3 changes on edge-router. Approve? → applied under a 10-minute window → a fresh SSH
> connection times out, so I can't confirm. The rollback is due at 21:14. I will check the result then.
>
> *(ten minutes later)* edge-router is reachable again and reports change `7f3a` reverted at 21:14. The plan had no
> untagged port for this Mac on VLAN 99. Here is the fixed plan.

**Remote hands, for the one-off job outside observer mode**

In [observer mode](docs/observer.md), plan and apply require Linux. Hands and project edits are disabled. Prepare the saved
play separately. Bind the exact plan attempt (`planJobId`) and digest to the reviewed policy.
Verify the final settle result even after the host confirms. If recovery is uncertain, check
the guard and service independently before any retry.

> **You:** The NAS ran out of space. Find what grew and clear the Docker build cache.
>
> **Claude:** *(looks)* `/var/lib/docker` grew 61 GB this week, almost all build cache. The fix is one command. I'll
> wrap it as a guarded one-off (cache only, images untouched) and save it to `oneoffs/` so next time it's a playbook.

## Tools

| Tool | Does | Asks you? |
|---|---|---|
| `hosts` | List, add, test and remove hosts. Adding connects once, shows you the host key's fingerprint, pins it, and checks both accounts (look, change); `rename` renames. On Linux it also gives the look account `docker ps/logs/inspect` and `journalctl` through sudo, nothing else; `setup` does that for a host added earlier; `create_look` makes the look account on a Linux host that has none. | adding a host, `setup` |
| `look` | Read state: shipped reads (services, containers, logs, disk, updates, router status, interfaces) or a one-off read command, run as the configured look account; or `check=<name>`, a script of your own from `checks/<kind>/` (see [Checks](#checks)). Output is masked. | A script can use a saved local approval. A Codex card authorizes one operation. |
| `backup` | Pull a copy of config into the server's state folder (not the project repo): RouterOS `/export terse`, OpenWrt `sysupgrade -b` and `uci export`, the paths you list on Linux, macOS and Windows (registry keys as `.reg`). Files are 0600; the tool returns path, size and sha256, never the contents. | no |
| `playbook` | Create, edit and list playbooks in the project folder (a git repo). Lint runs on every save. | no |
| `plan` | `--check --diff` for a playbook and a host list: what would change, per host. | no |
| `apply` | Run a playbook under the guard. On Linux, do the dry run after approval, then arm, apply and verify over a fresh connection. | Local approval can be saved per playbook version. A Codex card authorizes one run. |
| `hands` | A one-off change ("remote hands"): Claude's steps become a generated playbook under the same guard, saved to `oneoffs/`. | **yes, each time** |
| `job` | Follow a running change; extend its window; revert it now. | no |
| `status` | Pending windows, recent reverts, what the lint guard refused, and the audit log. | no |

## Checks

A check is a read-only script you keep in the project, for the reads the look account can't do: firewall rules, a
panel's settings, the full Docker picture. `checks/<kind>/<name>.sh` (linux, macos, synology, openwrt), `.rsc`
(routeros) or `.ps1` (windows); `checks/<kind>/_lib.<ext>` is prepended to every check of that kind. Write them with
`playbook action=write path=checks/linux/firewall.sh`, run them with `look hosts=web check=firewall`.

- They run as **root** on Linux, macOS and Synology (`sudo -n bash`, script on stdin), as the device's account on
  OpenWrt, as the read-only account on RouterOS and as the administrator on Windows. So a saved local approval covers the exact project, script
  and library version, execution role and selected inventory records for that platform. Earlier platform-wide
  approvals must be renewed. A Codex card approves one operation. Observer mode disables project checks.
  Keep checks read-only. The controller cannot enforce that inside a privileged script.
- RouterOS checks are blocks, one SSH exec each: `## title` starts a block (each command runs under `:do ...
  on-error`, so a missing menu fails only its block), `## title [raw]` sends one command as it is (an export must be
  one), `## title [tail=N]` keeps the last N lines, `#> label` names the next command.
- **All `look` output is masked** before it reaches the chat: private keys, bearer tokens, URL passwords, secret
  `key=value` pairs, uci secret options, WireGuard keys and opaque tokens (stable pseudonyms, so two values stay
  apart), UUIDs, RouterOS script bodies (length + hash), hardware serials (last 4 characters). Set
  `ASM_MASK_DOMAINS=example.org` to hide URL paths on your own domains too. It is a backstop: a check should not print
  secrets in the first place.

## Safety model

| Risk | What stops it |
|---|---|
| Two clients change the same host at once | The server takes an exclusive lock in its state directory for the whole guarded run, under every inventory name and every pinned SSH host key of the host, so two routes to one device collide; the second run fails instead of arming over the first. An inherited lock can outlive the server until the last worker closes its descriptor. Check the guard independently. |
| A change locks you out | The on-host revert timer. Confirmation needs a **new** connection, not a reused one: Ansible keeps SSH connections open, and an old connection can survive a firewall change that blocks every new one. |
| Claude changes things you didn't approve | Use separate accounts where supported. Some platforms can share an administrator account. Observer mode restricts look to shipped reads. For separate accounts: on Linux no sudo beyond a short list of read commands (`/etc/sudoers.d/ansible-safe-look`: docker ps/logs/inspect/images/stats, journalctl `--no-pager`), checked with `visudo` before it is installed, and not in the `docker` group (Docker's socket is root in disguise); a read-only group on RouterOS. Testing connections, planning and backups can also use change credentials. Protect them independently. |
| Approving so often you stop reading | A saved local approval binds the playbook version, including tracked inputs, roles and exact hosts. That approved scope can rerun without asking. A Codex card authorizes one operation. On Linux confirmation precedes the remote dry run. Parameter values declared in `asm_params` are checked against the declaration, forbid template braces, and reach Ansible marked `!unsafe`. |
| Someone else edits the approvals | Each saved local approval is signed with a key kept in the macOS Keychain, which sandboxed shells can't read. Only approvals signed by this server verify. |
| Someone else edits the inventory | The server refuses to run if the inventory holds anything its `hosts` tool wouldn't write: a connection variable, a jump command that differs from the one it would generate. Your own variables may sit in `inventory/group_vars` and `host_vars`, but no `ansible_*` or `asm_*` key there. |
| Hosts behind a bastion or a reverse tunnel | Add the bastion with `kind="jump"` (its own account, key and pinned host key), then hosts with `jump=<name>`. The server writes the `ProxyCommand`; jump hosts are never targets. |
| A playbook runs code on **your** Mac | Playbooks run on the hosts, but some constructs run on the machine running Ansible: `delegate_to`, `local_action`, `connection: local`, plays on `localhost`, lookups and `with_<lookup>` loops, Jinja `include`/`import` and `__` internals, `src:` paths outside the project, `fetch`, connection and user variables, plugin folders and `ansible.cfg` next to playbooks. The lint guard refuses all of them in the whole project, and plan and apply don't run while anything is refused. The server writes its own `ansible.cfg` (YAML inventory only, no inventory scripts). **Limit:** the lint guard reads the text, so a `src:` built from a variable (`{{ stacks_dir }}/x`) isn't checked; the variable's file is part of the approved version, and folders outside the project that plays read belong in `approve_also`. Next: every run inside a macOS sandbox that can read only the project and those folders. |
| A "dry run" that isn't one | `check_mode: false` makes a task run for real in check mode. The lint guard refuses it, so `plan` stays a plan. |
| A playbook disables the guard | Lint refuses changes to the guard's own timers, tasks and scheduler entries. |
| Nobody notices a revert | The revert writes a note on the host. The next `look` or `status` reports it. |
| Your keys | The server uses your SSH agent and never reads `~/.ssh` itself. |
| Recent activity | The append-only, hash-chained audit log records operation types and selected outcomes. |

Audit records (schema 2) contain UTC time, tool, optional event, job ID and version prefix, plus chain hashes.
Job outcomes are combined across hosts. Commands, parameters, host names, paths and free text stay out of new
records. Earlier entries may still contain private data. They stay on disk unchanged and only their timestamp
and known tool name appear in recent activity. Appends check the last ten records and their links. A damaged
tail blocks appends and appears in status. Writes check the tail before starting. Emergency job recovery stays
available. A late audit failure warns separately from the result. Preserve the file for local inspection before repair. This checks
the end of the log only and cannot establish completeness or prevent deliberate rewriting.

**What a revert can't undo:** deleted data, calls to outside services (an API, a DNS provider, a payment), and package
downgrades (new packages can be removed; an old version usually can't be restored cleanly). Back up data you can't
lose before a change that touches it; the plan says when a playbook does.

## Why not the standard options

| Option | Why it isn't this |
|---|---|
| **Red Hat's Ansible Automation Platform MCP server** | Needs Ansible Automation Platform (a paid enterprise platform). If you run it, use that. |
| **Red Hat's Ansible development tools MCP server** (in the VS Code extension) | For writing playbooks: lint, scaffold, docs. No rollback, no host management, no approval model. A good companion to this one. |
| **Community `ansible-mcp` servers** | Thin wrappers around `ansible-playbook`. They either never ask or ask about everything, have no rollback, and run whatever playbook Claude wrote, including the parts that execute on your Mac. |
| **Claude Code on the server** | One host at a time, Linux or macOS only, no routers, and no undo when the change cuts its own connection. |
| **Plain Ansible with `block`/`rescue`** | The rescue runs on the controller. If the change cut the controller off, it never runs. |

## The collection: rollback for any Ansible user

The timers are a normal Ansible collection, [`mureev.confirmed` on Galaxy](https://galaxy.ansible.com/ui/repo/published/mureev/confirmed/)
(`ansible-galaxy collection install mureev.confirmed`; source in
[`collections/`](collections/ansible_collections/mureev/confirmed)). It works in any playbook, with or without Claude:

```yaml
- hosts: web
  become: true
  tasks:
    - mureev.confirmed.arm:
        window: 10m
        paths: [/etc/ssh/sshd_config.d/50-hardening.conf]
        services: [ssh]
    - ansible.builtin.copy:
        src: 50-hardening.conf
        dest: /etc/ssh/sshd_config.d/50-hardening.conf
    - ansible.builtin.service: {name: ssh, state: reloaded}
    - mureev.confirmed.confirm:
        checks: [ssh, service:nginx]   # over a fresh connection; a failed check reverts at once
```

## Install

**Requirements:** macOS with the Claude desktop app (chat or Cowork) or OpenAI Codex (CLI or app), and Python
3.10+ (3.11+ for Codex registration). The installer gets Python with `uv` if needed.
SSH access to each host with two accounts: one that can only read (no sudo, not in the `docker` group) and one with
passwordless sudo, both accepting a key from your ssh-agent.

**Per kind of host:** Linux needs Python for Ansible's modules; `create_look=true` makes the look account for you. macOS needs nothing extra: reads, the guard and the
change all go over plain SSH, so playbooks there are `raw` shell commands (run with sudo), and changes take
`paths=[...]`. Use physical snapshot paths such as `/private/var/tmp/...` on macOS, where `/var` is a symlink.
Windows needs the OpenSSH server and an administrator change account; playbooks there are
`raw` PowerShell commands, and changes take `paths=[...]` (registry keys as `HKLM:\...`, or files). Synology NAS: `kind="synology"`
(DSM's Python is too old for Ansible, so it works like macOS: raw commands over SSH, `paths=[...]`; DSM lets only
administrators log in over SSH, so one account does both). RouterOS needs a
read-only group for the look account; OpenWrt can use root for both. Hosts behind a bastion: add the bastion with
`kind="jump"` first.

Run this in Terminal (it quits Claude while it edits Claude's config, then reopens it):

```
[ -d ~/ansible-safe-mcp ] || git clone https://github.com/mureev/ansible-safe-mcp ~/ansible-safe-mcp
bash ~/ansible-safe-mcp/install.sh
```

It makes a venv with `ansible-core` at `~/.config/claude-mcp/ansible-safe-mcp/venv`, installs a read-only copy of the
server and the collection next to it, checks the copy answers the MCP handshake, backs up
`claude_desktop_config.json` and adds only the `ansible-safe` entry. **Codex:** when `~/.codex` exists (or with
`ASM_CODEX=1`), it also writes `[mcp_servers.ansible-safe]` into `~/.codex/config.toml` (backed up first; nothing
else in it changes), with `tool_timeout_sec = 120`; reconnect the MCP server to load it. Codex reads this file
(`AGENTS.md`) too. The default approval is a local dialog. With `ASM_CHAT_APPROVALS=1`, Codex shows each
required Ansible Safe confirmation in chat, including T2, while Claude stays on local approval. A decision in
the MCP form authorizes one operation. `--check` reports the installed copy. [In-chat approvals](docs/chat-approval.md)
`--remove` removes the registration and app copy. Your playbooks live in `~/ansible-safe` or in `ASM_PROJECT`. In a standalone project with its own
`.git` directory, each changed playbook, check or one-off gets a separate commit. Resolve any local edits to that
file first and avoid editing it during the operation. Git can include a concurrent edit to the same path.
The server verifies committed bytes before reporting success. On a mismatch or Git failure, inspect status
and history before retrying. Other staged files
stay staged. Projects inside a larger repo leave commits to you. Find state, approvals and the audit log in `~/.local/state/ansible-safe-mcp`.

Run `bash install.sh --app-only` between jobs to update an existing installation. It validates the staged copy,
keeps the previous copy for rollback, and preserves the Python environment and client settings. Before starting
another job, reconnect MCP in each client that uses it and check the version reported by `status`.

**Local Network:** macOS asks before a new program may reach devices on your LAN. Allow "Python" when it asks
(or in System Settings → Privacy & Security → Local Network); until then LAN hosts fail with "No route to host".

If you also use [mac-terminal-mcp](https://github.com/mureev/mac-terminal-mcp), add
`~/.local/state/ansible-safe-mcp` to its `deny_paths`, so a sandboxed shell can't touch this server's state.

**Other MCP clients:** run `server/ansible_safe_mcp.py` with a Python that has `ansible-core`, with `ASM_PROJECT`,
`ASM_COLLECTIONS` (this repo's `collections/`) and `ASM_APPROVER` (a command that gets the request as JSON on stdin and
approves by exiting 0; the contract is [docs/approvers.md](docs/approvers.md)). A client with neither a native dialog nor
MCP elicitation needs its own adapter: see [clients/](clients/README.md). DeepSeek Harness has one in
[clients/dsh/](clients/dsh/README.md).

## Tests

- `collections/ansible_collections/mureev/confirmed/tests/e2e/`: the collection against a real SSH host: a confirmed
  change stays; a failed check reverts at once; a second arm is refused; and a `DenyUsers` change that locks Ansible
  out is put back by the host at the deadline.
- `tests/test_redact.py`: the output masking, including hostile input that must stay fast.
- `tests/test_dsh_approver.py`: the DeepSeek Harness bridge command against a stand-in socket (approve, decline,
  missing bridge, malformed input, the log's permissions). No hosts, no Ansible.
- `tests/test_dsh_plugin.mjs`: the deciding plugin against a stand-in DSH context and a real Unix socket (a card
  bound to one call, two sessions refused as ambiguous, a stale request, withdrawal when the turn ends or the call
  is cancelled, the installed-copy check). Run with `node --test tests/test_dsh_plugin.mjs`. No hosts, no DSH.
- `tests/test_approval_channel.py`: the external approver contract (exit 0/1/other), cancellation before the process
  starts, one-run-only approval, masking of the card text and stderr, `approved_by` in the record and the key file's
  mode. No hosts, no Ansible.
- `tests/test_host_lock.py`: one guarded run per physical host across clients, including two inventory names that
  share a pinned SSH host key, a multi-host run and the lock file's mode. No hosts, no Ansible.
- `tests/test_openwrt_guard.py`: the OpenWrt guard's snapshot is built beside the live names and switched in by
  rename; two concurrent arms do not overwrite each other. No device.
- `tests/test_tool_contract.py`: every tool and argument described, titles, protocol negotiation.
- `tests/test_install_codex.sh`: the Codex entry in `~/.codex/config.toml` is written and removed without touching
  anything else.
- `tests/test_dsh_configure.sh`: the DeepSeek Harness bundle and bridge are installed outside the checkout, the
  generated patch names the installed copy, and a bundle inside the checkout is refused.
- `tests/e2e_server.py`: the MCP server over stdio, 99 checks: adding a host, reads as the look account (not
  templated, no sudo), every lint refusal, plan, approve once, rerun without asking, edited playbook asks again,
  decline, a half-failed change reverted at once, the lockout, a tampered inventory, the audit log's hash chain, and
  macOS's server-driven guard, RouterOS under Safe Mode against a stand-in console (confirm; a lockout undone through the held session; a bad
  command undoing the whole change), and OpenWrt against a stand-in account (confirm with a uci diff; a lockout the
  device reverts by itself; a failing command undone at once).

Both need a disposable host they may break: see [tests/README.md](tests/README.md). `ansible-test sanity` passes on
the collection.

**On real hardware** (November 2026):

| Host | Proven |
|---|---|
| Ubuntu server, systemd | a change kept after confirmation; a change left unconfirmed reverted by the systemd timer on the host |
| MikroTik hAP ax², RouterOS 7.24.5 | a change confirmed under Safe Mode; a typo in the second command undid the whole change, export identical |
| OpenWrt router | a change confirmed with a uci diff; a typo undone at once |
| Windows 11 Home (Russian locale) | a registry change confirmed; a typo undone at once; an orphaned arm reverted by the SYSTEM task at its deadline |
| macOS 26 on a 2019 MacBook Pro, no Python, behind a jump host | a file change confirmed; a typo undone at once, file back as it was |
| Synology DS216j, DSM 7.4 | a file change confirmed; a typo undone at once |
| Windows 11 PC behind a jump host (reverse tunnel) | a job cut off by a network switch: the SYSTEM task restored the PC at its deadline |

## Roadmap

| Version | Adds |
|---|---|
| **0.1** ✓ | The collection for Linux; the MCP server with `hosts`, `look`, `playbook`, `plan`, `apply`, `job`, `status`; approval once per playbook version, with declared parameters; lint guard; audit log; RouterOS changes under Safe Mode held by the server |
| **0.2** ✓ | `hands` (one-off changes); OpenWrt; apply as a job that answers while you decide; the collection on Galaxy |
| **0.3** | Windows and macOS hosts; jump hosts |
| 0.4 | Every run inside a macOS sandbox (the [mac-terminal](https://github.com/mureev/mac-terminal-mcp) fence); Touch ID approvals |
| **0.5** ✓ | One guarded run per host across clients; the external-approver contract; the DeepSeek Harness adapter |

## Public repository

This repository is public. Commits, comments, changelog entries and docs describe the server in generic terms only:
no details of any real deployment (host names, addresses, real port numbers, network layout, incident stories) and
no links to private agent sessions. Reread the message and the diff before committing.
