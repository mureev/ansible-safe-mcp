# In-chat approvals

Ansible Safe can ask an MCP client for a one-time approval using an MCP form. The tool call waits for the response
in the originating session. An explicit approval allows only that operation. Declining, dismissing, or timing out
closes the request before remote work. Chat messages do not answer the form. A client that can't return a form
response cannot run a job selected for in-chat approval.

## Test the client

Ask the client to run `approval_probe`. It submits a real MCP form and reports the result without contacting a host.
The form opens in the chat and requires no passkey or web page. Verify that each device you plan to use can display
the form and return a decision. Push delivery depends on the client and may be absent even when the form appears.
Keep the client's approval settings manual. Ansible Safe trusts the MCP client's response, so a client with rules
or hooks that can answer forms automatically is unsuitable for this mode.

## Enable reviewed operations

1. Create `chat-policy.json` in the private controller install directory with `{"digests": []}`. The file must have
   mode `0600` and be owned by the controller user. A missing or invalid file blocks eligible operations in clients
   that have opted in.
2. Set `ASM_CHAT_APPROVALS=1` for the verified MCP client and reconnect it. Each client is configured separately.
3. Run `plan` with the exact single-host Linux playbook, parameters, tags, checks, rollback paths, and window.
   It shows a Chat approval ID. Review the plan before selecting the ID.
4. Put the exact IDs in the `digests` array. This selects the approval channel. The card still asks each time.
5. Run `apply` with the same options. The client presents the host, staged version and run details. An explicit
   approval starts the existing dry run and rollback guard. Later runs require a fresh approval.

For a reviewed single-host Linux check, the ID is the same check fingerprint used in an owner grant. It covers the
actual host record, project, script and shared library. The card identifies the check, host, execution account and
version. The check is verified again immediately before dispatch. A group or pattern matching the selected host
must resolve to that host alone. Follow the returned job ID for the check result.

Keep access-affecting operations on the existing local approval path. Router changes, one-offs and multi-host
scopes are excluded. Before using an alternate approval method, the server inspects effective static task tags
in the captured playbook, including recovery blocks and handlers. A selected `t2` task, a `t2` handler, or an
unavailable inspection retains the local approval policy. The owner reviews untagged and dynamically included
behavior before adding an ID. Removing an ID invalidates a pending approval.
