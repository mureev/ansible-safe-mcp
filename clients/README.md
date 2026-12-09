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

A saved local approval still decides **whether** the server asks: an unchanged playbook version never prompts, and a
channel that cannot ask denies the change rather than applying it. An external approver's yes is not saved, so that
channel asks for each run.
