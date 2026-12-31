# Approval channels

The server owns **when** to ask and the record of the answer; each client owns how the question looks. This folder
holds the adapters that need client-side code.

| Client | Channel | Where |
|---|---|---|
| Claude desktop | native macOS dialog (`osascript`) | `server/ansible_safe_mcp.py`, `ask()` |
| Codex | MCP form in the chat (`ASM_CHAT_APPROVALS=1`) | `server/chat_approval.py`, [docs/chat-approval.md](../docs/chat-approval.md) |
| DeepSeek Harness | external approver (`ASM_APPROVER`) answered by the conversation's approval card | [`clients/dsh/`](dsh/README.md) |

The MCP form is sent by the server, so Codex needs no adapter here: only a client with neither a usable dialog nor
MCP elicitation needs one. `ASM_APPROVER` is the general seam for those: the server runs a command with
`{"title", "text"}` on stdin and treats exit 0 as approval, exit 1 as a decline and anything else as a broken
channel. The full contract is [docs/approvers.md](../docs/approvers.md).

## When the server asks

Clients sharing server state can reuse a signed local approval for a matching version and scope.
For an apply, check the captured inputs, approved host set, tags, checks, rollback paths and services
in the [task guide](../docs/task-guide.md#how-a-change-runs). A different scope can require approval
even if the playbook file is unchanged. [Project checks](../docs/task-guide.md#checks) have their own scope.

For a repeated task, reuse the narrowest matching playbook. A saved local approval can
cover different validated parameter values and rollback windows. Each change still needs
its own matching plan ID if you supply one. Keep the requested scope and health checks.
If the service changes, verify that its checks still cover the intended service.

An external approver or a default Codex form authorizes one operation.
A [chat hour](../docs/chat-approval.md#one-hour-in-this-chat) can cover multiple hosts and platforms.
[Observed conversation approval](../docs/observer.md#optional-conversation-approval) requires
a separately operated observer and a Linux target. Check all clients sharing state before enrollment.

With chat approvals enabled,
[policy](../docs/chat-approval.md#enable-in-codex) can require a fresh decision even on an exact match.
If a required decision is unavailable, the operation stops.
