# DeepSeek Harness approvals

Ansible Safe asks before it changes anything. Claude shows a native dialog and Codex shows an MCP form. DeepSeek
Harness (DSH) has neither: it has no MCP elicitation and no macOS dialog of its own. The server therefore exposes
`ASM_APPROVER`, a command that receives the request as JSON on stdin and approves by exiting 0. This folder is the
DSH adapter for that hook.

## How it works

1. The server decides it needs an approval and runs `ASM_APPROVER` with `{"title", "text"}` on stdin.
2. `dsh_approver.py` forwards the request to `~/.dsh/ansible-safe-approval.sock`.
3. The `@ansible-safe/dsh-approver` plugin (a DSH Host plugin) raises it through DSH's own approval service, so the
   card is the conversation's card and the decision is audited in the session.
4. The decision goes back over the socket. The command exits 0 to approve, 1 for an explicit decline, and 2 when
   the bridge itself is broken or absent, so a down channel is reported as a failure and never as a refusal.

The server still decides **when** to ask: a playbook version already approved in another client does not prompt, and
a DSH card covers one run. The plugin only carries that question to the person.

## Requirements

- macOS with DeepSeek Harness installed. The plugin needs a DSH build with the `tools/execute` event carrying
  `agent`, session and `callId` (0.2.2-rc.5 or newer); an older build fails closed with a clear startup error.
- Ansible Safe installed with `install.sh`: the server copy in `~/.config/claude-mcp/ansible-safe-mcp/app` and its
  venv next to it.
- An Ansible project folder to point `ASM_PROJECT` at.

## Install

```sh
ASM_PROJECT=~/infra/ansible bash clients/dsh/configure.sh
```

It installs two owner-controlled copies outside this workspace, under
`~/.config/claude-mcp/ansible-safe-mcp/`: the deciding bundle in `bundle/` (the JavaScript plugin and its generated
`cordis.patch.yml`) and the bridge command in `bridge/dsh_approver.py`. The checkout is only the source; DSH must
load the installed copy.

On upgrade, leaving `ASM_MASK_DOMAINS` unset keeps the installed patch's domain mask. Set it to a new list
to replace the mask or set `ASM_MASK_DOMAINS=''` to clear it. A new installation defaults to no domain mask.
The installer validates the new patch before replacing the old one atomically. If the previous patch is
unreadable, check its settings and provide the intended mask explicitly before retrying.

Then add the installed folder as a bundle in DSH: **Plugins → Add plugin**, choosing
`~/.config/claude-mcp/ansible-safe-mcp/bundle`. It inserts two rows: the MCP server (`@deepseek-ai/dsh-mcp-client`)
and the bridge (`@ansible-safe/dsh-approver`). If an older install added `clients/dsh` from the checkout, remove that
bundle first; `configure.sh` warns when a DSH profile still links the checkout.

The plugin checks that its own real path is the `installRoot` in the generated patch and refuses to start otherwise,
so a copy loaded from an agent-writable checkout cannot decide approvals. Re-run `configure.sh` after changing the
project path, moving the server copy, or updating this bundle, then restart/re-add it in DSH.

## Behaviour worth knowing

- **Enter approves.** The card's focused action is Allow and Enter activates it; the old macOS dialog defaulted to
  Deny. Read the card before pressing Enter.
- **The card belongs to the call that asked.** A socket request carries no identity, so the plugin binds it, at
  arrival, to the one `mcp__ansible-safe__*` tool call DSH is executing at that moment (its agent, session and
  callId come from DSH's own tool event, not from the request text). No call means the request is stale and is
  refused; two calls means it cannot be attributed and both are refused. A card is withdrawn when its turn ends or
  its call is cancelled. This replaces the old "one open chat" guess, which could show a late card in another chat.
  One limit remains: DSH's MCP client does not pass a tool-call id to the server, so a request whose call settles
  before the plugin's event loop reads it could join a later call. The card names the change; keep one ansible-safe
  change at a time in a DSH session.
- **A DSH yes covers this run.** The card's button says "Allow once", and the server now treats it that way: it does
  not save a version approval from `ASM_APPROVER`. An approval saved by another client still applies (the server asks
  no one when the version is already approved). Expect a card on each apply from DSH.
- **The call is open while the card is raised.** The server asks from inside `apply` and waits for the ask to run
  before returning the job (with a short minimum even for `wait_s=0`). If no decision arrives within its waiting
  limit, `apply` returns a job id while the card may still be open; answer it there. A request whose call has already
  gone is refused as stale and is never shown in another chat. If the turn ends before an answer, the plugin
  withdraws the card and the run is stopped.
- **Everything else denies.** A rejection, a timeout, a stopped bridge, a malformed request or an ended turn runs
  nothing. The command exits 1 only for an explicit rejection; anything else is reported as a broken channel. There is no fallback to the native dialog while `ASM_APPROVER` is set.
- **The whole gate runs outside the workspace.** The bridge lives in
  `~/.config/claude-mcp/ansible-safe-mcp/bridge/` and the deciding plugin in `.../bundle/`. An agent with write
  access to this repository can change the source but not the installed copies DSH loads; a checkout copy refuses to
  start. `sync.sh` refreshes the bridge, `configure.sh` refreshes both.
- **The DSH approval policy matters.** With DSH's Permissions preset on **Full access** the approval policy is
  `never`, so DSH refuses every new question; a playbook version approved in another client still applies without
  asking. Switch to **Workspace Write** or **Read Only** to be asked.

## Uninstall

Remove the `@ansible-safe/dsh-approver` bundle in DSH first (that drops the profile's `link:` dependency), then
delete `~/.config/claude-mcp/ansible-safe-mcp/bundle` and `.../bridge`. Approvals already recorded in the server's
state stay; they are shared with the other clients.

## Test

```sh
python3 tests/test_dsh_approver.py
node --test tests/test_dsh_plugin.mjs
```

The Python test runs the bridge against a stand-in socket: approve, decline, missing bridge, malformed input and the
log file's permissions. The Node test runs the plugin against a stand-in DSH context and a real Unix socket: binding a
card to one call, two sessions refusing an ambiguous request, a stale request, withdrawal when the turn ends or the
call is cancelled, and the installed-copy check. Neither contacts hosts or needs Ansible or a running DSH.
