---
last_reviewed: 2026-12-30
---

# Ansible Safe MCP + RollbackTimer

**For AI agents managing servers with Ansible**

Find the narrowest existing playbook that fits the request. Preview the change, respect the operator’s approval scope and verify the service.

[Agent guide](AGENTS.md) · [Install MCP server](docs/task-guide.md#install) · [Test locally](#run-locally)

**RollbackTimer** works in a Linux playbook without AI or MCP.<br>
[Build & install archive](collections/ansible_collections/rollbacktimer/guard/README.md#install-from-an-archive) · [Example](collections/ansible_collections/rollbacktimer/guard/README.md#usage) · [SSH lab](rollbacktimer/lab/README.md)

## For agents

For one web service, skip any play that updates the entire stack.

1. Use `playbook` to list and read before writing. Match targets, privileges and [recovery limits](docs/runbook.md#platform-recovery).
2. Include an explicit health check in `plan`. Keep the same scope and checks for `apply`. Follow [approval policy](clients/README.md#when-the-server-asks). A chat approval covers one operation. Stop on refusal.
3. Follow `job` through settlement and verify the application. If the reply is missing, [reconcile before retrying](docs/runbook.md#reconcile-a-missing-result).

## Purpose

If a change cuts off SSH, [Ansible rescue](https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_blocks.html#handling-errors-with-blocks) won’t run on an unreachable host.
On Linux, RollbackTimer snapshots selected paths before the change. If confirmation never arrives,
a timer on the host starts a recovery attempt. [Check coverage](collections/ansible_collections/rollbacktimer/guard/README.md#recovery-limits) first.

| [Disposable Ubuntu lab](rollbacktimer/lab/README.md) | What to verify |
|---|---|
| Confirmed | The change survives the deadline. |
| New SSH login denied | The timer attempts recovery. Verify a fresh login and file contents. |
| SSH works, HTTP 404 | An explicit URL check blocks confirmation and requests immediate recovery. |

Confirmation checks connectivity by default. The target runs any URL check.
The fourth case blocks confirmation when required observer evidence is missing.
Use a fresh Ubuntu 24.04 VM with console access. The lab blocks SSH for its test account. Expect four `PASS` lines and exit code 0.

## Run locally

With Python, PyYAML and ansible-core 2.17+, test the MCP handshake from the checkout.
Expect server name and version for request 1. No hosts are contacted.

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

## Consumers & Dependencies

[MCP clients](clients/README.md) start the Python server over stdio. It uses Ansible and SSH, with RollbackTimer for Linux changes.
Keep project files, approvals, host keys and job state private. See [configuration](docs/task-guide.md#project-setup)
and [tools](docs/task-guide.md#tools).

## Main flows

| ID | Request | Verify |
|---|---|---|
| [F1](docs/task-guide.md#how-a-change-runs) | Operator plans or applies a change | Scope, approval, job and service health |
| [F2](docs/runbook.md#accounts) | Admin changes inventory | Host key, accounts and any partial setup |
| [F3](docs/task-guide.md#checks) | Operator reads a host | Target, account and masked result |
| [F4](docs/task-guide.md#project-setup) | Author edits a playbook | Saved file, lint and Git diff |
| [F5](docs/runbook.md#evidence-and-backups) | Operator requests backup | Restore on an isolated target |
| [F6](docs/runbook.md#reconcile-a-missing-result) | Operator investigates recovery | Job ID, guard outcome and service |

## Operations

[Runbook](docs/runbook.md) · [Chat approvals](docs/chat-approval.md) · [Observer mode](docs/observer.md) · [Tests](tests/README.md) · [CI](.github/workflows/offline-tests.yml)

Recovery can fail. Database writes, package changes and external effects need separate recovery.

## License

MIT. Ansible® is a registered trademark of Red Hat, Inc. This project is not affiliated with or endorsed by Red Hat.
