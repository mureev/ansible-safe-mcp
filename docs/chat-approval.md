# In-chat approvals

Ansible Safe can ask for one-time approval using an MCP form in the originating Codex session. An explicit
approval allows only that operation. Declining, dismissing, timing out, or using a client without form support
stops the request. Submit the decision in the MCP form.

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

Existing signed approvals and exact temporary owner grants continue to apply. An existing `chat-policy.json`
can still require fresh approval for an exact operation, even when it could reuse another approval. The file
is optional, and the Codex setting selects the channel for all confirmations. Captured inputs, preflight checks,
risk rules and rollback continue to apply.

The `apply` card shows the target, playbook and rollback window. To review details, ask Codex to show the plan
in that chat with the same options. The Linux plan includes the full playbook path, version, reason, parameters,
tags, checks and rollback settings. Check cards identify the script, targets and execution account.

## Temporary owner grants

The controller owner can place `check-grant.json` in the same private install directory. Use mode `0600` and
restrict the parent directory to the same owner. The file holds a `digests` array from `server/check_grant.py`,
plus Unix timestamps `issued` and `expires` at most 24 hours apart. List only reviewed operations. A grant covers
each exact check or eligible single-host `apply`, with the same version and options. Removing the file revokes
the grant. The grant applies to clients using the same controller and project. The controller checks again after
the apply dry run, keeps the normal rollback guard, and records use in the audit log. A grant creates no reusable
approval. T2 remains outside grant eligibility even when its ordinary confirmation is shown in Codex.
