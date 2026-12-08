# External approvers

`ASM_APPROVER` is how a client that can neither show the macOS dialog nor use the MCP form answers the server's
approval questions. The server runs one command, writes the question to its stdin, and reads the outcome from its
exit code. [DeepSeek Harness](../clients/dsh/README.md) is one implementation.

## Contract

- **stdin:** one JSON object, `{"title": "...", "text": "..."}`, then EOF. The text is the same text the native
  dialog would show: the playbook, hosts, version, rollback window and details.
- **exit 0:** approved. The version is recorded and the run continues.
- **exit 1:** declined by the person. Nothing runs and no approval is recorded.
- **any other exit, a signal, or a failure to start:** a broken channel, not a decision. The server shows the last
  stderr line and records no approval. A bridge that is down can never look like a refusal.
- **timeout:** 600 seconds; the command is killed and counts as a broken channel.
- **cancellation:** while the command is still waiting inside an MCP request, cancelling that request terminates it
  and records no approval. `apply` returns its job before it asks, so an apply's question is not tied to the request;
  it ends by its own timeout.
- **records:** a granted playbook version stores `approved_by` (which channel granted it) in `approvals.json`, and the
  apply audit entry carries the same `how`.

Precedence when more than one channel is configured: the chat form, then `ASM_APPROVER`, then the native dialog.

## Security

The command is the gate. Keep it outside any directory an agent can write to, and do not let an agent edit or
replace it; a command that always exits 0 removes the gate for every client sharing this state.

## Example

```sh
#!/bin/sh
# Ask somewhere and exit 0 to approve, 1 to decline, 2 on a channel failure.
payload=$(cat)
printf '%s\n' "$payload" | your-approval-tool || exit 2
```

Set it as `ASM_APPROVER='/path/to/approve.sh'` in the MCP server's environment.
