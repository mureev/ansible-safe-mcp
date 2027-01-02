# Ansible Safe MCP task guide

Read the [operating limits](../AGENTS.md) before installation or host work.

## Project setup

For a read, use a built-in inspection or saved check. For a change, look for an existing
playbook with the same effect, targets and recovery steps. For example, when asked to
update one service, avoid a play that updates every service. If a recurring task differs
only by a service name, consider a validated parameter. Keep operations with different
privileges or recovery steps separate.

The server checks whether a saved approval covers the request. Keep the requested scope
and checks intact. Follow any fresh approval prompt. Check `status` for [chat hours](chat-approval.md#one-hour-in-this-chat).
Describe the scope once. For repeated routine work without an existing grant, use
`job(action="authorize")` once when enabled. If unsure, preview first. Follow the
[approval guidance](chat-approval.md#one-hour-in-this-chat) for each step of a mixed task.
Use `fresh=true` on `apply` or `hands` for access outside an [access hour](chat-approval.md#access-hour), other sensitive operations or uncertain risk in chat hour mode.
Stop on uncertain checks.

Ready-made playbooks for common chores are in [`examples/`](../examples/README.md).

**Your project in your own repo.** Point `ASM_PROJECT` at a folder of your infra repo (`ASM_PROJECT=~/example/project
bash install.sh` once; later installs keep it). The server then makes no nested `.git` and leaves committing to you.
If plays read files outside that folder (`{{ playbook_dir }}/../../stacks`), name those folders in
`<project>/ansible-safe.yml` so a change there invalidates the saved version match:

```yaml
approve_also: [../stacks]
```

The optional `ansible-safe.yml` must be a mapping. Supported keys are `approve_also` and [`files`](#transfer-a-public-file).
Use `approve_also: []` for no extra paths. The managed inventory needs a single `all` group.
Unreadable files, duplicate keys and empty documents stop processing. Fix invalid inventory
before startup. A running server can still report job status if inventory becomes unreadable.

### Transfer a public file

Use a named `files/` route when two managed Linux hosts need the same public
bytes. No model, clipboard, project playbook or persistent download handles
the payload. The operator adds routes to `ansible-safe.yml` after reviewing
the exact content independently. Upgrade all clients before adding this key.
Older servers reject unknown settings. A hash cannot establish that data is public.

```yaml
files:
  banner:
    profile: public-file
    source: publisher
    path: /srv/public/banner.txt
    target: web
    destination: /srv/site/banner.txt
    pin: "<lowercase SHA-256 of exact file bytes>"
  service:
    profile: public-certificate
    source: web
    path: /etc/example/server.pem
    target: consumer
    destination: /etc/example/peer.pem
    pin: "<lowercase SHA-256 of certificate DER>"
    role: server
    identity: service.example.org
```

Use a trusted independent record for each pin. For the reverse direction
define another route with `role: client` and the client's exact identity.
Run and verify each direction separately.

1. Find the route with `playbook(action="list")`. Check
   `playbook(action="read", path="files/banner.yml")` against the request.
2. Run `plan(playbook="files/banner.yml", limit="web")`. The preview checks
   destination absence. Zero changes in this check still means creation at apply.
3. Review both endpoints and the pin. Use
   `apply(playbook="files/banner.yml", limit="web", plan_id="…", plan_job_id="…")`
   with `planId` and `jobId` from that successful attempt. Only ordinary chat
   mode is supported. Require a fresh decision unless an access hour includes both endpoints.
4. Read the job ID from the `apply` text. Follow `job(id="…")` through
   confirmation and match `planJobId` to the reviewed attempt.
   Check access as the intended
   reader and test the application separately. On uncertainty, reconcile
   the job before retrying. Never paste data or fall back to a shell copy.

The source look account must read a root-owned regular file with mode 0644,
one link and trusted directories without symlinks. Use distinct pinned SSH
keys. Both endpoints need Python 3. Use the bundled RollbackTimer 0.3.0
and a controller with inherited file descriptors under `/dev/fd`.
The destination uses the change account, systemd and cgroup v2.
Its parent must already exist on the guard state filesystem. The new file
is root:root 0644. No replacement, services or firewall changes.
Exclude concurrent administrators and earlier controllers. A conflict at
rollback keeps the file and recovery evidence for manual inspection.

* **public-file** accepts 1–65,536 bytes including binary data under a
  subdirectory of `/etc`, `/opt`, `/srv` or `/var/lib`. See the
  [allowed suffixes and exclusions](../server/file_source.py).
  Never use logs, credentials, private data or certificate containers.
  Format filters can reject harmless files and miss disguised secrets.
* **public-certificate** requires OpenSSL 3 at source and controller, a
  single canonical PEM under an `/etc` subdirectory, at most 4096 bytes.
  Both sides verify the DER pin, self-signature, CA false, exact TLS role,
  one matching DNS or IPv4 SAN and at least seven days remaining.

## How a change runs

For an ordinary apply, a separate plan is optional. To bind an apply to one successful plan
attempt on a single Linux target, pass `planId` and `jobId` from that attempt as `plan_id` and
`plan_job_id`. Check the exact `planJobId` in the apply status. Identical plans share a
`planId` and have different job IDs. Older ordinary plans may need a fresh preview to record
a verified process exit.

For exact binding in ordinary mode, require MCP 0.9.0 or later in the running
server's initialization response before applying. Version 0.8.0 advertised
the field for observer mode but ignored it in ordinary mode. Stop clients
that require exact binding before downgrading. For hash-only calls omit
`plan_job_id` entirely, including when a client would otherwise send null.
Check the final status and each host outcome even when the ID matches.
A failed job can also identify the selected attempt.

[Observer mode](observer.md) requires both IDs even with saved approval. Check the final
settle result after host confirmation. If recovery is uncertain, verify the guard and service
independently before any retry.

On Linux, approval follows local validation of the requested playbook and hosts and precedes the remote
dry run. Agents can pass `why` to describe the purpose. The dry run must pass before the guard is armed.
To preview supported changes, review the playbook and its privileges before running `plan`.

For a reusable local approval of a Linux playbook you want to run on one host at a time, send `approval_limit`
with the entire agreed set and `limit` with just the current host. The dialog names both the current host and the
set it is approving. Run and verify each job before starting
the next. Keep `approval_limit`, checks, extra rollback paths and services the same when planning and applying
to allow reuse. A different version or scope needs a new match for local reuse.
See [approval channels](../clients/README.md).

Checks, extra rollback paths and restart services are part of the approval for every apply. Pass the same values
to plan and apply. Static `import_playbook` dependencies are included in the fingerprint. Linux tag exclusions
that would suppress the rollback guard are refused.

Each plan and apply captures the input files in a private working directory. The apply's dry run and execution
use the same copy. Relative layout is preserved for `approve_also` paths. The version includes the inventory
and sibling playbooks or task includes available to the run. Updates to any of those can prompt again.
Controller-side assets belong in regular files under the project or declared relative `approve_also` paths.
Project `checks/`, `docs/`, Git data and unrelated one-offs are outside the working copy. Controller isolation
is tracked separately.

Review [platform recovery](runbook.md#platform-recovery) before relying on a timer.
Linux MCP apply requires systemd, cgroup v2 and `setpriv`. It places the remote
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

These examples illustrate decisions in an MCP client. For a live Linux exercise, use the
[standalone RollbackTimer lab](../rollbacktimer/lab/README.md).

**A routine change**

> **You:** Updates are pending on the web servers. Patch them, one at a time.
>
> **Claude:** *(plan)* 2 hosts, 14 packages, kernel unchanged, no reboot needed. `updates.yml` is the version you
> approved last month. The saved local approval covers these targets and options, and policy allows reuse.
>
> **Claude:** web-1: armed (10 min), applied, nginx and the app answer over a fresh connection, confirmed.
> web-2: same, confirmed. Both done; nothing left pending.

**A failed Linux deployment**

> **You:** Update the web configuration. Check the health endpoint before confirming.
>
> **Agent:** I can still log in, but the configured URL check failed. I requested rollback.
> Before trying again, I’ll match the guard result to this job and check the restored
> configuration and health endpoint through a fresh connection.

**Remote hands, for the one-off job outside observer mode**

> **You:** The NAS ran out of space. Find what grew and clear the Docker build cache.
>
> **Claude:** *(looks)* `/var/lib/docker` grew 61 GB this week, almost all build cache. The fix is one command. I'll
> wrap it as a guarded one-off (cache only, images untouched) and save it to `oneoffs/` so next time it's a playbook.

## Tools

These operations describe ordinary mode. Check [observer restrictions](observer.md) first.

| Tool | Does | Asks you? |
|---|---|---|
| `hosts` | List, add, test and remove hosts. Adding connects once, shows you the host key's fingerprint, pins it, and checks both accounts (look, change); `rename` renames. On Linux it also gives the look account `docker ps/logs/inspect` and `journalctl` through sudo, nothing else; `setup` does that for a host added earlier; `create_look` makes the look account on a Linux host that has none. | adding a host, `setup` |
| `look` | Read state: shipped reads (services, containers, logs, disk, updates, router status, interfaces) or a one-off read command, run as the configured look account (which may be privileged); or `check=<name>`, a script of your own from `checks/<kind>/` (see [Checks](#checks)). Output is masked. | A script can use a saved local approval. A chat hour can cover multiple checks unless policy requires a fresh decision. |
| `backup` | Pull a copy of config into the server's state folder (not the project repo): RouterOS `/export terse`, OpenWrt `sysupgrade -b` and `uci export`, the paths you list on Linux, macOS and Windows (registry keys as `.reg`). Files are 0600; the tool returns path, size and sha256, never the contents. | no |
| `playbook` | Create, edit and list playbooks in the project folder (a git repo). Lint runs on every save. | no |
| `plan` | `--check --diff` for a playbook and a host list: what would change, per host. | no |
| `apply` | Run a playbook under the guard. On Linux, do the dry run after approval, then arm, apply and verify over a fresh connection. | A saved local approval covers the matching version and scope. A default Codex card covers one run. A chat hour can cover different plays. |
| `hands` | A one-off change ("remote hands"): the supplied steps become a generated playbook under the same guard, saved to `oneoffs/`. | A chat hour can cover it. Each call creates a new file, so expect a new decision outside the hour. |
| `job` | Follow a job, extend its rollback window, revert it or manage session approval. | `authorize` asks when starting a chat hour. |
| `status` | Pending windows, recent reverts, what the lint guard refused, and the audit log. | no |

## Checks

For RouterOS apply checks and Windows timeout recovery see [platform recovery](runbook.md#platform-recovery).

A check is a read-only script you keep in the project, for the reads the look account can't do: firewall rules, a
panel's settings, the full Docker picture. `checks/<kind>/<name>.sh` (linux, macos, synology, openwrt), `.rsc`
(routeros) or `.ps1` (windows); `checks/<kind>/_lib.<ext>` is prepended to every check of that kind. Write them with
`playbook action=write path=checks/linux/firewall.sh`, run them with `look hosts=web check=firewall`.

- They run as **root** on Linux, macOS and Synology (`sudo -n bash`, script on stdin), as the device's account on
  OpenWrt, as the read-only account on RouterOS and as the administrator on Windows. So a saved local approval covers the exact project, script
  and library version, execution role and selected inventory records for that platform. Earlier platform-wide
  approvals must be renewed. Observer mode disables project checks.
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
| Unintended privileged operations | Use separate accounts where supported. Enrollment, checks, plans and backups may use privileged credentials. Review [effective privileges](runbook.md#accounts) and the [check execution model](#checks). |
| Approving so often you stop reading | A saved local approval binds the playbook version, including tracked inputs, roles and exact hosts. Reuse depends on [approval policy](../clients/README.md#when-the-server-asks). A Codex card authorizes one operation by default. On Linux approval precedes the remote dry run. Parameter values declared in `asm_params` are checked against the declaration, forbid template braces, and reach Ansible marked `!unsafe`. |
| Someone else edits the approvals | The server verifies the signature on each saved local approval. Protect the signing key and server state from other writers. The server can use a key file when the macOS Keychain is unavailable or a file is configured. |
| Someone else edits the inventory | The server refuses to run if the inventory holds anything its `hosts` tool wouldn't write: a connection variable, a jump command that differs from the one it would generate. Your own variables may sit in `inventory/group_vars` and `host_vars`, but no `ansible_*` or `asm_*` key there. |
| Hosts behind a bastion or a reverse tunnel | Add the bastion with `kind="jump"` (its own account, key and pinned host key), then hosts with `jump=<name>`. The server writes the `ProxyCommand`; jump hosts are never targets. |
| A playbook runs code on **your** Mac | Playbooks run on the hosts, but some constructs run on the machine running Ansible: `delegate_to`, `local_action`, `connection: local`, plays on `localhost`, lookups and `with_<lookup>` loops, Jinja `include`/`import` and `__` internals, `src:` paths outside the project, `fetch`, connection and user variables, plugin folders and `ansible.cfg` next to playbooks. The lint guard refuses all of them in the whole project, and plan and apply don't run while anything is refused. The server writes its own `ansible.cfg` (YAML inventory only, no inventory scripts). **Limit:** the lint guard reads the text, so a `src:` built from a variable (`{{ stacks_dir }}/x`) isn't checked; the variable's file is part of the approved version, and folders outside the project that plays read belong in `approve_also`. Use only trusted playbooks. |
| A "dry run" that isn't one | `check_mode: false` makes a task run for real in check mode. The lint guard refuses it, so `plan` stays a plan. |
| A playbook disables the guard | Lint refuses changes to the guard's own timers, tasks and scheduler entries. |
| Nobody notices a revert | The revert writes a note on the host. The next `look` or `status` reports it. |
| Your keys | SSH can use your SSH agent or a configured key file. Keep credentials outside the project. |
| Recent activity | The append-only, hash-chained audit log records operation types and selected outcomes. |

Audit records (schema 2) contain UTC time, tool, optional event, job ID and version prefix, plus chain hashes.
Job outcomes are combined across hosts. Commands, parameters, host names, paths and free text stay out of new
records. Earlier entries may still contain private data. They stay on disk unchanged and only their timestamp
and known tool name appear in recent activity. Appends check the last ten records and their links. A damaged
tail blocks appends and appears in status. Writes check the tail before starting. Emergency job recovery stays
available. A late audit failure warns separately from the result. Preserve the file for local inspection before repair. This checks
the end of the log only and cannot establish completeness, prove the service outcome or prevent deliberate rewriting.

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
| **Plain Ansible with `block`/`rescue`** | A failed task can trigger `rescue`. An [unreachable host](https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_blocks.html#handling-errors-with-blocks) does not. A timer armed on the host can still run. |

## The collection: rollback for any Ansible user

Use the [standalone installation and playbook example](../collections/ansible_collections/rollbacktimer/guard/README.md).
Review its [recovery limits](../collections/ansible_collections/rollbacktimer/guard/README.md#recovery-limits)
before relying on the timer outside MCP.

## Install

Start with the [upgrade and verification procedure](runbook.md#install-or-upgrade).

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

If needed, clone the source with `git clone https://github.com/mureev/ansible-safe-mcp`.
Run the installer from the reviewed checkout in Terminal. It quits Claude while editing its
configuration, then reopens it.

```
bash install.sh
```

It makes a venv with `ansible-core` at `~/.config/claude-mcp/ansible-safe-mcp/venv`, installs a read-only copy of the
server and the collection next to it, checks the copy answers the MCP handshake, backs up
`claude_desktop_config.json` and adds only the `ansible-safe` entry.
**Codex.** When `~/.codex` exists or `ASM_CODEX=1`, the installer backs up `~/.codex/config.toml`
and writes the `ansible-safe` entry with `tool_timeout_sec = 120`. It skips that edit if the
entry already declares `ASM_TASK_SECONDS` or `ASM_CHAT_SESSION_SECONDS` in its environment. For a custom launcher,
follow the [upgrade instructions](runbook.md#install-or-upgrade). Reconnect after installation.

The default approval channel is a local dialog. With `ASM_CHAT_APPROVALS=1`, Codex requests
required confirmations in [chat](chat-approval.md), including T2. Claude stays on local approval.
A form covers one operation unless you use [a chat hour](chat-approval.md#one-hour-in-this-chat) or configured [conversation approval](observer.md#optional-conversation-approval)
for Linux with an independent observer.

`--check` reports the installed copy.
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
approves by exiting 0; the contract is [docs/approvers.md](approvers.md)). A client with neither a native dialog nor
MCP elicitation needs its own adapter: see [clients/](../clients/README.md). DeepSeek Harness has one in
[clients/dsh/](../clients/dsh/README.md).

## Tests

- [RollbackTimer SSH lab](../rollbacktimer/lab/README.md): the installed standalone collection on a disposable Ubuntu VM.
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

The MCP SSH suite needs its own [disposable host](../tests/README.md). Rehearse on the intended
platform before relying on recovery. See the [changelog](../CHANGELOG.md) for historical changes.
