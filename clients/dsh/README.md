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

The server still decides **when** to ask: an unchanged playbook version never prompts. The plugin only carries that
question to the person.

## Requirements

- macOS with DeepSeek Harness installed.
- Ansible Safe installed with `install.sh`: the server copy in `~/.config/claude-mcp/ansible-safe-mcp/app` and its
  venv next to it.
- An Ansible project folder to point `ASM_PROJECT` at.

## Install

```sh
ASM_PROJECT=~/infra/ansible bash clients/dsh/configure.sh
```

It writes `cordis.patch.yml` next to this file with this machine's paths (the file is not committed), installs the
bridge command to `~/.config/claude-mcp/ansible-safe-mcp/bridge/dsh_approver.py`, and prints the rest. Then add this
folder as a bundle in DSH: **Plugins → Add plugin**, choosing `clients/dsh`. It inserts two rows: the MCP server
(`@deepseek-ai/dsh-mcp-client`) and the bridge (`@ansible-safe/dsh-approver`).

Re-run `configure.sh` after changing the project path or moving the server copy.

## Behaviour worth knowing

- **Enter approves.** The card's focused action is Allow and Enter activates it; the old macOS dialog defaulted to
  Deny. Read the card before pressing Enter.
- **Only a direct call is asked.** The request carries no session identity, so the plugin asks only while exactly one
  session has an open turn, and denies otherwise. A delegated session is pinned to `never` by DSH, so it cannot be
  approved through a parent's card.
- **Keep the turn open after `apply`.** The server returns a job before the question is raised; follow it with
  `job`, or the ask has nowhere to appear.
- **Everything else denies.** A rejection, a timeout, a stopped bridge, a malformed request or an ended turn runs
  nothing. The command exits 1 only for an explicit rejection; anything else is reported as a broken channel. There is no fallback to the native dialog while `ASM_APPROVER` is set.
- **The gate runs outside the workspace.** The copy the server executes lives in
  `~/.config/claude-mcp/ansible-safe-mcp/bridge/`, so an agent with write access to this repository cannot rewrite
  its own approval path. `sync.sh` refreshes it from `dsh_approver.py`.
- **The DSH approval policy matters.** With DSH's Permissions preset on **Full access** the approval policy is
  `never`, so DSH refuses every new question; a playbook version already approved still applies without asking. Switch
  to **Workspace Write** or **Read Only** to be asked.

## Uninstall

Disable the bundle in DSH, then remove the bridge folder and the generated `cordis.patch.yml`. Approvals already
recorded in the server's state stay; they are shared with the other clients.

## Test

```sh
python3 tests/test_dsh_approver.py
```

The test runs the bridge against a stand-in socket: approve, decline, missing bridge, malformed input and the log
file's permissions. It contacts no hosts and needs no Ansible.
