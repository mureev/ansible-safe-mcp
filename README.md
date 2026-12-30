---
last_reviewed: 2026-12-30
---

# RollbackTimer + Ansible Safe MCP

**What if your playbook cuts off SSH?** Before the change, the Linux host snapshots selected paths and starts a timer. If confirmation never arrives, the host attempts recovery on its own.

**RollbackTimer** · Guard a Linux playbook without AI or MCP.<br>
[Build & install archive](collections/ansible_collections/rollbacktimer/guard/README.md#install-from-an-archive) · [Example](collections/ansible_collections/rollbacktimer/guard/README.md#usage) · [SSH lab](rollbacktimer/lab/README.md)

**Ansible Safe MCP** · Let an AI agent preview existing playbooks. You approve changes for specific targets.<br>
[Local test](#run-locally) · [Install server](docs/task-guide.md#install) · [Agent guide](AGENTS.md)

## Test [RollbackTimer](rollbacktimer/lab/README.md) on a disposable Ubuntu VM

Use a fresh Ubuntu 24.04 VM with console access. The lab temporarily blocks SSH for its test account.

| Lab scenario | What happens |
|---|---|
| **Checks pass** | The lab verifies the confirmed change after the deadline. |
| **SSH denied** | The host attempts recovery at timeout. The lab verifies a new login and file contents. |
| **HTTP 404** | SSH still works. An explicit URL check blocks confirmation and requests immediate recovery. |

The fourth case blocks confirmation when required observer evidence is missing.
Look for four `PASS` lines and a zero exit code.

By default, confirmation tests Ansible connectivity. Add a URL check for application health.
The target runs this check, so `127.0.0.1` in the example refers to the target.
Database writes and external effects need [separate recovery](collections/ansible_collections/rollbacktimer/guard/README.md#recovery-limits).

## Purpose

Ansible runs `rescue` after a task fails, but [an unreachable host does not trigger it](https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_blocks.html#handling-errors-with-blocks).
RollbackTimer puts the recovery work on the host **before** the risky task. The timer can run
even if the controller loses contact. Restoring a configuration can fix a lockout, but a
physical outage needs separate repair. Only include paths you can safely restore. Verify the
result through a fresh connection and check the application itself.

Ansible Safe MCP manages the guard for Linux changes. Start with the narrowest existing
playbook that fits the request. Review its targets and [approval scope](docs/task-guide.md#how-a-change-runs)
before applying. If the result is uncertain, [reconcile the job](docs/runbook.md#reconcile-a-missing-result)
before retrying.

## Consumers & Dependencies

The [clients](clients/README.md) start a Python server over standard input and output.
The server uses Ansible, SSH and the [collection](collections/ansible_collections/rollbacktimer/guard/README.md).
The project holds inventory and playbooks. Local state holds approvals, pinned hosts, jobs and backups.
Keep both directories private. See [installation and configuration](docs/task-guide.md#install),
[tool contracts](docs/task-guide.md#tools) and [approval responses](docs/chat-approval.md).

## Main flows

| ID | Actor and trigger | Result to verify | Failure to check |
|---|---|---|---|
| F1 | Operator requests a plan, apply or one-off change | Check the selected targets, decision, final job outcome and the result through the intended client | Decline stops dispatch. Loss of access leaves recovery to verify. |
| F2 | Administrator adds, tests, renames or removes a host | Check inventory membership, pinned identity and required accounts | After approval, account setup may fail with the inventory and pins already saved. Stop using the host, repair setup and repeat the connection test. |
| F3 | Operator requests a read or a saved check | Check the intended target, execution account and masked result | An unavailable target gives no evidence about the service. |
| F4 | Author edits a playbook or check | Read back the saved file, inspect lint and confirm the Git scope | A failed syntax check may leave an edited file. Inspect before using it. |
| F5 | Operator requests a backup | Verify the expected files and test restoration on an isolated target | A partial transfer or a hash alone cannot establish recoverability. |
| F6 | Operator follows a job or requests recovery | Match the job to the guard and verify the resulting service | Lost or conflicting evidence requires reconciliation before retry. |

## Run locally

From the repository root with Python, PyYAML and ansible-core 2.17 or newer, run this isolated MCP handshake.
It must return the server name and version for request 1. It contacts no managed host.

```sh
(
  set -eu
  scratch=$(mktemp -d)
  trap 'rm -rf "$scratch"' EXIT
  export ASM_PROJECT="$scratch/project" ASM_STATE="$scratch/state"
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' |
    python3 -B server/ansible_safe_mcp.py
)
```

[Offline checks](.github/workflows/offline-tests.yml) run on disposable inputs.
The [SSH integration suites](tests/README.md) require a dedicated disposable environment.

## Operations

Start with [the recovery guide](docs/runbook.md) for deployment, job evidence and uncertain outcomes.

## How MCP protects a change

[Review the playbook and targets](docs/task-guide.md#how-a-change-runs). A saved approval can
cover a matching version and scope when policy permits. A chat card authorizes one operation.
On Linux, the server runs a dry run after approval and arms the timer before applying the change.

[Recovery varies by platform](docs/runbook.md#platform-recovery). RouterOS uses Safe Mode.
Windows uses a scheduled task, macOS a LaunchDaemon and OpenWrt a timer in RAM.
Recovery can fail. Linux MCP apply uses systemd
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

## For agents

To check whether your MCP client displays an approval card, ask it to run `approval_probe`. The test contacts no
hosts. It reports whether the client returned an explicit decision, declined, or timed out.
Set `ASM_CHAT_APPROVALS=1` in Codex to show the server's confirmations in chat. A client with neither a native
dialog nor MCP elicitation gets an adapter — DeepSeek Harness has one in [`clients/dsh/`](clients/dsh/README.md);
it installs the deciding plugin and its bridge outside the checkout, binds each card to the tool call that asked in
DSH's own event stream, and treats the card's "Allow once" as one run. [`clients/`](clients/README.md) describes the
channel model. Existing approval rules and rollback protections still apply. [In-chat approvals](docs/chat-approval.md)

Start with [AGENTS.md](AGENTS.md) before installing or using the server.

## License

MIT. Ansible® is a registered trademark of Red Hat, Inc. This project is not affiliated with or endorsed by Red Hat.
