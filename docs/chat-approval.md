# In-chat approvals

By default a Codex form approves one operation in the originating conversation.
Declining, dismissing, timing out or using a client without form support stops the request.
Submit the decision in the MCP form. A client can report a decline without showing a card.

[Conversation approval](observer.md#optional-conversation-approval) can cover multiple Linux plans
for one host for up to an hour. It requires an independent observer you operate separately.
Enrolling shared state affects every client using it and blocks changes to other platforms.
Review the [upgrade instructions](runbook.md#install-or-upgrade) before changing an existing setup.

## One hour in this chat

Use this checkout with a trusted client that gives each conversation its own stdio process
and supplies `_meta.threadId`. In the Codex server entry set `tool_timeout_sec = 3900`.
In its environment set `ASM_CHAT_APPROVALS = "1"` and `ASM_CHAT_SESSION_SECONDS = "3600"`.
Reconnect. Do not combine with an external approver or independent observation.

Check `status` and describe the scope once. When coverage is unclear, preview the play first.
The plan reports current coverage. The server checks again at execution.

| Task or plan result | Next step |
|---|---|
| Built-in read or preview only | Skip authorization. |
| Access changes or transfers allowed together | Request an [access hour](#access-hour) first. |
| Other sensitive work, uncertain risk or required fresh decision | Use a separate card for each change. Skip the hour for these steps. |
| Routine work with a matching saved approval or active hour | Proceed within scope. Skip `authorize`. |
| Several routine changes or reviewed checks without coverage | Request one hour before the series. |
| One uncovered operation | Use its single confirmation. |
| Unavailable hour, refusal or uncertain result | Stop and check status. Never switch chats to retry. |

1. To request an hour, call `job(action="authorize")`. This contacts no hosts. Choose **Allow for 1 hour**
   to allow new playbooks, one-off commands and privileged project checks across all registered
   hosts and platforms in this project. The hour starts when the server receives your answer.
2. Review each change, verification and rollback coverage. Guard behavior stays platform-specific.
   The server trusts the agent to stay within the task. Pass `fresh=true` to `apply` or `hands` for
   access changes outside an access hour, other sensitive operations or uncertain risk. In an ordinary hour `t2`, `never`, mandatory decisions,
   host enrollment and setup still need their own approval. Tags cannot classify arbitrary commands.
3. Check `status` for expiry. Repeating authorize during the hour keeps the same deadline.
   Say “Revoke access” in the same chat. The agent must call `job(action="revoke")`
   and verify `revoked=true`. The words alone do not revoke access. Active jobs continue.
   No session grant is written to disk. A disconnect ends the grant.

### Access hour

If policy permits a series of access changes or transfers, describe it before starting any hour.
Check that `job` advertises `authorize_access` (absent in v0.10.0), then request exact devices
with `job(action="authorize_access", hosts=["publisher", "web"])`. Verify `sessionMode=access`,
exact `sessionHosts` and a live `sessionExpires`. Stop on missing or different fields.

**Allow access changes for 1 hour** covers admin plays, one-offs, checks, explicit `t2` and
public transfers between listed devices. It limits inventory targets, not the effects of commands.
Changing scope requires revocation and a new card. Review and verify each run separately.
Keep both IDs and independent pins for transfers. Explicit `fresh=true`, `never`, mandatory
decisions and host trust remain separate. Revocation leaves running jobs under their own guards.

Custom clients must use the choices from the current form. The hour option changed
from `Approve session` to `Allow for 1 hour`. A stale response cannot grant access.

Cancellation before the server commits the approval leaves no new grant. Once the grant
is active, cancelling the tool call cannot withdraw it. If the reply is lost, check
`status` and revoke access before retrying. A different chat cannot use the grant.
Changed inventory or SSH pins block new runs. Restoring the original files can make
the same grant usable again until its original deadline. Revoke before changing them.

Skip the hour for built-in reads, preview alone, enrollment and setup. If every change
needs a fresh decision, go directly to the individual approval with `fresh=true` after
review. This works in a new chat or during an active hour. Stop if a project check is
unclear. It has no `fresh` option. Before the first hour request, ordinary approval
rules apply. Calling `apply` directly does not start an hour.

After a refused hour request, expiry or revocation, further launches require explicit reauthorization.
A declined one-off request leaves the hour available for other work. Never retry a declined operation.
If inventory or SSH pins change, revoke and review again. Other clients keep their existing permissions.
Before first use, verify refusal and two different operations without saved grants on disposable targets.

Clients with chat hours enabled write a separate Ansible configuration in the shared
state directory. Its name changes with the configuration, so starting another client
cannot redirect a running task to a different collection. Job history and host locks
remain shared. Keep older configurations while their clients are running.

## Test the client

Ask the client to run `approval_probe`. It submits a real MCP form and reports the result without contacting a host.
The form opens in the chat. Run the probe in the desktop client before enabling it for real operations.
Keep the client's approval settings manual. Ansible Safe trusts the MCP client's response, so a client with rules
or hooks that can answer forms automatically is unsuitable for this mode.

## Enable in Codex

These instructions describe the default per-operation mode.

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
