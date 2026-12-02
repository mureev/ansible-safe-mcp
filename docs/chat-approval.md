# In-chat approvals

Ansible Safe can ask an MCP client for a one-time approval using an MCP form. The tool call waits for the response
in the originating session. An explicit approval allows only that operation. Declining, dismissing, or timing out
closes the request before remote work. Chat messages do not answer the form. A client that can't return a form
response cannot run a job selected for in-chat approval.

## Test the client

Ask the client to run `approval_probe`. It submits a real MCP form and reports the result without contacting a host.
The form opens in the chat. Run the probe in the desktop client before enabling it for real operations.
Keep the client's approval settings manual. Ansible Safe trusts the MCP client's response, so a client with rules
or hooks that can answer forms automatically is unsuitable for this mode.

## Enable in Codex

Set `ASM_CHAT_APPROVALS=1` in the Codex MCP configuration and reconnect it. The installer applies this option
only to Codex. Eligible single-host Linux checks and playbooks that would need a new approval ask in chat.
Existing approvals and exact temporary owner grants continue to apply. The `apply` card shows the target,
playbook and rollback window. To review details,
ask Codex to show the plan in that chat with the same options. The `plan` tool includes the full playbook path,
version, reason, parameters, tags, checks and rollback settings. Explicit approval starts the existing dry run and
rollback guard. A chat approval authorizes one run.

An existing `chat-policy.json` can still require a fresh card for an exact operation even if it has another
approval. This file is optional and must be private and owner-controlled if present. The card identifies the check,
host and execution account. The check scope, script and policy are verified again before dispatch.
Follow the returned job ID for the check result.

Keep access-affecting operations on the existing local approval path. Router changes, one-offs and multi-host
scopes are excluded. Before using an alternate approval method, the server inspects effective static task tags
in the captured playbook, including recovery blocks and handlers. A selected `t2` task, a `t2` handler, or an
unavailable inspection retains the local approval policy. Tag access-affecting tasks and their dynamic includes
with `t2` so they keep their local approval route.

## Temporary owner grants

The controller owner can place `check-grant.json` in the same private install directory. Use mode `0600` and
restrict the parent directory to the same owner. The file holds a `digests` array from `server/check_grant.py`,
plus Unix timestamps `issued` and `expires` at most 24 hours apart. List only reviewed operations. A grant covers
each exact check or eligible single-host `apply`, with the same version and options. Removing the file revokes
the grant. The grant applies to clients using the same controller and project. The controller checks again after
the apply dry run, keeps the normal rollback guard, and records
use in the audit log. A grant creates no reusable approval. An operation selected for in-chat approval still
requires a card response.
