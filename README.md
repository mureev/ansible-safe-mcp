<!-- last_reviewed: 2027-01-01 -->

# Ansible Safe MCP + RollbackTimer

**Let AI agents run Ansible within the scope you approve.**
RollbackTimer starts a timer on the Linux host before a change. [If SSH drops](docs/task-guide.md#why-not-the-standard-options), the host can still attempt to restore selected paths.

[Agents](AGENTS.md) · [Install](docs/task-guide.md#install) · [Local test](#run-locally) · [Without AI](collections/ansible_collections/rollbacktimer/guard/README.md)

## Purpose

1. List and read playbooks with `playbook`. Reuse the narrowest match. For one service, skip stack-wide updates.
2. Add a URL check to `plan` for web services. SSH alone misses HTTP 404. Keep scope and checks unchanged for `apply`. Follow [approval policy](clients/README.md#when-the-server-asks). Stop on refusal.
3. Follow `job` through settlement. Verify the service. If the reply is missing, [reconcile before retrying](docs/runbook.md#reconcile-a-missing-result).

## Run locally

Use the [v0.9.0 source ZIP](https://github.com/mureev/ansible-safe-mcp/releases/tag/v0.9.0) or this checkout.
By default, each chat approval covers one operation. Opt into [a chat hour](docs/chat-approval.md#one-hour-in-this-chat) to cover different tasks across all registered hosts in this project.
[Observed conversation approvals](docs/observer.md#optional-conversation-approval) require an independent observer and the bundled collection (0.2.0 in v0.9.0, 0.3.0 in this checkout).
[Public file transfers](docs/task-guide.md#transfer-a-public-file) require this checkout and ordinary chat approvals.

**MCP** · Expect `id: 1` and the server name and version `0.9.0` for the release or `0.10.0-rc.1` for this checkout in `result.serverInfo`. No host required.

<details>
<summary>Run the local handshake (Python, PyYAML, ansible-core 2.17+)</summary>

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

</details>

**RollbackTimer without MCP** · Releases v0.7.0, v0.8.0 and v0.9.0 ship the same RollbackTimer 0.2.0 archive. Install the archive from [GitHub Releases](https://github.com/mureev/ansible-safe-mcp/releases) or [build the collection](collections/ansible_collections/rollbacktimer/guard/README.md#install-from-an-archive). Then [adapt the example](collections/ansible_collections/rollbacktimer/guard/README.md#usage).

**Optional** · [Test recovery after SSH loss and HTTP 404](rollbacktimer/lab/README.md) on a disposable VM with console access. Skip installation. The lab installs the archive and blocks SSH for its test account.

## Consumers & Dependencies

[MCP clients](clients/README.md) start a Python stdio server using Ansible and SSH.
Keep [project configuration](docs/task-guide.md#project-setup) and server state private.

## Main flows

| ID | Request | Verify |
|---|---|---|
| [F1](docs/task-guide.md#how-a-change-runs) | Operator applies changes | Scope, approval and health |
| [F2](docs/runbook.md#accounts) | Admin enrolls hosts | Identity and accounts |
| [F3](docs/task-guide.md#checks) | Operator reads state | Target and redaction |
| [F4](docs/task-guide.md#project-setup) | Author edits playbooks | Lint and diff |
| [F5](docs/runbook.md#evidence-and-backups) | Operator backs up | Isolated restoration |
| [F6](docs/runbook.md#reconcile-a-missing-result) | Operator investigates recovery | Job ID, guard and service |

## Operations

[Tools](docs/task-guide.md#tools) · [Runbook](docs/runbook.md) · [Observer mode](docs/observer.md) · [Tests](tests/README.md)

[Recovery](docs/runbook.md#platform-recovery) can fail. Packages, database writes and external effects need separate recovery.

## License

MIT. Ansible® is a registered trademark of Red Hat, Inc. This project is not affiliated with or endorsed by Red Hat.
