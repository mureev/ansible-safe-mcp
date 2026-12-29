# In-chat approvals

Ansible Safe can ask for one-time approval using an MCP form in the originating Codex session. An explicit
approval allows only that operation. Declining, dismissing, timing out, or using a client without form support
stops the request. Submit the decision in the MCP form.
If the client reports a decline without a form choice, Ansible Safe reports that no approval was received. A
client can return this response without showing a card.

## Test the client

Ask the client to run `approval_probe`. It submits a real MCP form and reports the result without contacting a host.
The form opens in the chat. Run the probe in the desktop client before enabling it for real operations.
Keep the client's approval settings manual. Ansible Safe trusts the MCP client's response, so a client with rules
or hooks that can answer forms automatically is unsuitable for this mode.

## Enable in Codex

Set `ASM_CHAT_APPROVALS=1` in the Codex MCP configuration and reconnect it. This selects the chat channel for
all confirmations Ansible Safe would otherwise request, including project checks, `apply` and `hands` (including
T2), and host enrollment or setup. Host enrollment presents the same SSH fingerprint for verification. Codex
uses the local dialog with this setting off. The installer leaves Claude on local approval.

Existing signed approvals continue to apply. An existing `chat-policy.json`
can still require fresh approval for an exact operation, even when it could reuse another approval. The file
is optional, and the Codex setting selects the channel for all confirmations. Captured inputs, preflight checks,
risk rules and rollback continue to apply.

The `apply` card shows the target, playbook and rollback window. To review details, ask Codex to show the plan
in that chat with the same options. Pass the returned Plan ID as `plan_id` to `apply` to require an exact match
before it asks. The Linux plan includes the full playbook path, version, reason, parameters, tags, checks and
rollback settings. Check cards identify the script, targets and execution account.

`plan` and `job` return a readable result and, on MCP `2025-06-18` or newer supported revisions, a structured
summary. `jobId` identifies the saved job, `version` is the full fingerprint when available, and a completed plan
includes `planId`. An apply job includes `planId` only when the caller supplied a matching `plan_id`.
Older apply records omit it. Compare it to the saved plan before attributing results to that plan.
Even a failed job can carry the ID. It proves neither approval nor successful execution.

`status: done` means processing finished. Check `outcomes` for each host and `reason` when
the server reports a stop or failure. List requests to `job` return summaries under `jobs`. For `extend` and
`revert`, `actionOutcomes` reports each host's response to that call.
