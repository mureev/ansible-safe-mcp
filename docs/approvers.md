# External approvers

`ASM_APPROVER` is how a client that can neither show the macOS dialog nor use the MCP form answers the server's
approval questions. The server runs one command, writes the question to its stdin, and reads the outcome from its
exit code. [DeepSeek Harness](../clients/dsh/README.md) is one implementation.

## Contract

- **stdin:** one JSON object, `{"title": "...", "text": "..."}`, then EOF. The text is the same text the native
  dialog would show: the playbook, hosts, version, rollback window and details. It is already masked: URL paths on
  `ASM_MASK_DOMAINS`, secret-looking values, UUIDs and hardware serials are hidden before the command (and its log)
  sees them.
- **exit 0:** approved for **this run only**. The command cannot say whether the person meant "always", so the server
  records no saved version approval; the next run asks again unless another client already saved one.
- **exit 1:** declined by the person. Nothing runs and no approval is recorded.
- **any other exit, a signal, or a failure to start:** a broken channel, not a decision. The server shows the last
  stderr line and records no approval. A bridge that is down can never look like a refusal.
- **timeout:** 600 seconds; the command is killed and counts as a broken channel.
- **cancellation:** a cancellation is remembered from the moment the request arrives, so it also wins if it beats
  the command's start. It terminates a waiting command, and no approval is recorded. A channel that shows a card
  should withdraw it when the originating turn ends; the server also refuses to start work after a cancellation.
- **records:** an external approval is recorded as `how=approver` in the apply or check audit entry and in
  `approved_by` only when the channel is a saved one (the native dialog). There is no `approvals.json` record for an
  external approver, so a later run asks again.

Precedence when more than one channel is configured: the chat form, then `ASM_APPROVER`, then the native dialog.

## Security

The command is the gate. Keep it outside any directory an agent can write to during normal work, and do not let an
agent edit or replace it; a command that always exits 0 removes the gate for every client sharing this state. A
client plugin that decides the answer is part of the gate too, so install it outside the checkout as well. This
protects a repo-writing agent: a session with full access to the whole home folder can still rewrite the installed
copy, so grant that only when you accept it.

## Example

```sh
#!/bin/sh
# Ask somewhere and exit 0 to approve, 1 to decline, 2 on a channel failure.
payload=$(cat)
printf '%s\n' "$payload" | your-approval-tool || exit 2
```

Set it as `ASM_APPROVER='/path/to/approve.sh'` in the MCP server's environment.
