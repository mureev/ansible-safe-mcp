# Changelog

## Ansible Safe MCP 0.10.0 and RollbackTimer 0.3.0 — 2027-01-02

- Transfer a pinned public file or self-signed TLS certificate between two
  managed Linux hosts on an operator-defined route. Each transfer needs both
  IDs from a successful plan and a fresh chat decision. Upgrade all clients
  before adding `files` to `ansible-safe.yml`.
- RollbackTimer adds `create_sha256` for one new root-owned 0644 file up to
  64 KiB. It requires fenced writers and hard links on the same filesystem.
  If ownership or content checks fail during rollback, the guard preserves
  the conflicting file and reports `revert-failed`.
- Keep failure messages from `no_log` tasks out of the progress log.

## Ansible Safe MCP 0.9.0 — 2027-01-01

- A single-target Linux apply can link its status to the exact successful plan attempt
  without independent observation. Pass both IDs from the same fresh preview.
  Text-only clients can read the selected attempt ID in the job status.
- Ordinary callers that use only the plan hash should omit `plan_job_id`.
  Earlier ordinary servers ignored that field. Clients requiring exact binding
  must check the loaded version before applying and verify both the final
  outcome and the selected ID. See the [task guide](docs/task-guide.md).
- RollbackTimer remains at 0.2.0.

## Ansible Safe MCP 0.8.0 — 2027-01-01

- Opt into [one hour of access](docs/chat-approval.md#one-hour-in-this-chat) for one chat.
  A single approval can cover different playbooks, one-off commands and project checks
  with administrator privileges on all registered hosts in the project.
  By default a chat approval still covers one operation.
- The hour starts at approval. Repeated requests keep the original deadline.
  Revoking access blocks new runs. Active jobs continue. Host trust and required
  fresh decisions stay separate. This mode cannot run alongside independent observation.
- Chat hour clients keep separate Ansible configurations when sharing state.
  Custom clients must use the choices offered by the form. The hour action now reads
  **Allow for 1 hour**.
- In the separate observed mode the button identifies multiple plans and their duration.
  A one-off reply can no longer approve them. Chat hour status checks the current scope.
  Cancelling before the server commits a chat hour prevents the grant. After that, revoke it.
- RollbackTimer 0.2.0 is unchanged. The archive and checksum match v0.7.0.

## Ansible Safe MCP 0.7.0 and RollbackTimer 0.2.0 — 2026-12-31

- An operator can [approve successive plans](docs/observer.md#optional-conversation-approval)
  for one conversation and one Linux host. Each change still needs a fresh plan,
  independent checks and its own rollback timer. Revoking the approval stops new
  changes. Earlier confirmed changes stay in place.
- RollbackTimer can require a final controller decision after independent verification.
  Use the bundled collection for conversation approvals. Standalone playbooks and
  ordinary per-operation approvals need no configuration changes.
- The installer preserves a Codex registration that explicitly sets `ASM_TASK_SECONDS`.
  Check the registered command and timeout after upgrading.

## 0.6.0 — 2026-12-30

- The standalone RollbackTimer collection is available as a 0.1.0 archive.
  The source ZIP includes the disposable Linux lab.
  Failed confirmation now reports the scheduled attempt when recovery is deferred.
  Verify the resulting state and service independently.

- RollbackTimer uses `rollbacktimer.guard` in standalone playbooks and Ansible
  Safe MCP. Update collection references in existing playbooks before upgrading.
  The target's stored snapshots, timer names and change IDs remain valid.

- OpenWrt keeps the snapshot and blocks new changes if configuration reload fails during
  rollback. Finish any pending guard before upgrading. An administrator must inspect
  the guard status and preserve the recovery files in /tmp/asm-guard before reboot.
  Confirm the files, reload configuration and verify the service independently before
  clearing that recovery state. A repeated cancel or revert without an armed change
  now fails. The guard cannot identify stale requests after a new change starts.

- Administrators can require an independent service check for single-target Linux changes.
  With the observer configured, plan and apply reject other platforms. Without enrollment,
  the normal confirmation flow remains available. See [observer setup](docs/observer.md).

- Observer requests include `planJobId` so policy can distinguish repeated plans with identical inputs.

- Observed applies require a fresh settle response after host confirmation.
  Update the observer before enabling this mode. Missing replies keep the hold.

- The POSIX guard checks the deadline again after stopping writers or cancelling a timer.
  Expired confirmation and extension requests now attempt rollback even if the timer is late.

- Check whether Claude Desktop is open in the installing account only. Another user can keep working during installation.

## 0.5.5 — 2026-12-12

- Sort recent jobs by their actual start times across year boundaries and within the same minute.
- Include active jobs in status even when many newer jobs have already finished.

- Recheck the DSH turn and cancellation state when a decision arrives, including between turn polls.
- Preserve spaces, quotes and punctuation in DSH installation paths and the bridge command.
- Keep the installed domain mask on DSH upgrades and replace the validated patch atomically.

## 0.5.4 — 2026-12-12

- Fix two OpenWrt arm-lock races from the 0.5.3 review: a lock whose owner has not written its PID yet is never
  broken, and a dead lock is renamed aside before it is replaced so two breakers cannot remove each other's fresh
  lock. The arm keeps the lock until the script exits, after its timer is registered, so a cancel cannot confirm the
  change between the snapshot and the timer.
- Refuse an `ASM_APP` or DSH bundle anywhere in the checkout, not only under `clients/dsh`, and fail clearly when the
  bundle's parent folder does not exist instead of resolving it to `/`.

## 0.5.3 — 2026-12-09

- Keep SSH host-key fingerprints readable on the DSH add-host card. The card text is masked, but a public fingerprint
  is now put back in place instead of becoming an opaque token, so the person can compare it with the key the server
  pinned.
- Close the cancellation races found in the 0.5.2 review: a cancel between starting and registering the approver now
  stops it; a finished MCP request no longer drops its still-waiting approver from the cancellable set; and a version
  approval is recorded under the cancellation lock, so a cancel cannot leave a saved approval behind.
- Refuse to install the DSH bundle when `ASM_APP` or the bundle is the checkout itself or an ancestor of it, and use
  physical paths for the bridge in the generated patch.
- Break a dead OpenWrt arm lock, keep only the owner's staging files, and clear the trap after a successful arm so a
  later arm's lock is not removed. Confirm on Windows takes the same arm mutex.
- A `hosts list`/`test` in another chat no longer makes an apply's card ambiguous; only `add`/`setup` are tracked.

## 0.5.2 — 2026-12-09

- Bind a DeepSeek Harness approval to the tool call that asked. The plugin takes the agent, session and callId from
  DSH's own `tools/execute` event, binds a request that arrives while exactly one ansible-safe call is in flight,
  refuses a stale request or two in-flight calls, attaches the card to that call, and withdraws it when the turn ends
  or the call is cancelled. The old "one open chat" guess could show a late card in another conversation.
- Install the whole DSH gate outside the checkout. `configure.sh` now copies the deciding JS bundle to
  `~/.config/claude-mcp/ansible-safe-mcp/bundle` and writes the generated patch there; the plugin refuses to start
  when its own real path is not that installed bundle. Existing installs must remove the checkout bundle and add the
  installed one.
- Lock a physical host, not an inventory name. `HostLocks` takes every name and every pinned SSH host key, so two
  routes to one device collide; Windows and OpenWrt build the snapshot under a device-side lock and switch it in by
  rename, so two arms cannot overwrite each other.
- Keep a cancellation from the moment the request arrives: `ask` checks it before starting the approver and after it
  returns, `_approve` before recording anything, and the apply flow before arming.
- Mask the card and the failure path. The external approver receives `title`/`text` after `ASM_MASK_DOMAINS`,
  secret values, UUIDs and serials are hidden, and the approver's stderr is masked before it reaches the tool result.
- An external approver's yes covers this run only. The card says "Allow once" and the server no longer stores a
  version approval from `ASM_APPROVER`; the apply audit entry says so. A saved approval from another client still
  applies.

## 0.5.1 — 2026-12-08

- `clients/dsh/configure.sh` passes `ASM_MASK_DOMAINS` through to the generated bundle when it is set, so the
  DeepSeek Harness connection masks the same URL paths as the other clients.
- Remove a real deployment detail from a test comment; the public repository keeps generic wording.
- Fix the bridge's own description of its exit codes and list 0.5 in the roadmap.
- The bridge exits 1 only for an explicit rejection: a timeout, a withdrawn question or an unavailable answerer is a
  broken channel (exit 2), not a decline. Any bridge crash now reports the same way.

## 0.5.0 — 2026-12-08

- One guarded run per host across clients: an exclusive lock in the server's state directory covers arming, the
  change and the confirmation window, so a second client fails with a clear message instead of overwriting the first
  snapshot. The kernel releases the lock if the process dies.
- Harden the external approver channel (`ASM_APPROVER`): exit 0 approves, exit 1 declines, and any other
  exit is reported as a broken channel instead of a refusal; the command's last stderr line reaches the tool result;
  cancelling the MCP request stops a waiting approver; a granted version records `approved_by` and the apply audit
  carries `how`; the fixed-host-set approval text lists the hosts; key creation is serialized across clients. The
  contract is [docs/approvers.md](docs/approvers.md).
- Add a DeepSeek Harness approval adapter in [`clients/dsh/`](clients/dsh/README.md): a DSH bundle plus the
  `ASM_APPROVER` bridge command, so the conversation's own approval card answers the server's question. The channel
  model for every client is described in [`clients/`](clients/README.md).

## 0.4.9 — 2026-12-03

- Accept IPv6 literals during host enrollment and correct OpenSSH forwarding through a jump host.
  IPv4 and DNS targets keep their existing proxy commands. Inventory validation still requires the
  generated proxy settings to match exactly. ([#1](https://github.com/mureev/ansible-safe-mcp/issues/1))

## 0.4.8 — 2026-12-03

- Explain when the chat client cannot collect an approval or returns a decline without a form decision. These
  responses stop the operation just like a dismissal or timeout. An explicit approval still covers one run.
- Share local validation of rollback options and host-specific playbook rules between `plan` and `apply`.
  Reject invalid inputs before approval or a remote dry run and keep valid Plan IDs bound to the exact run.
- Include structured results with `plan` and `job` on supported MCP revisions. Both report job state and include
  targets, version and per-host outcomes when available. A completed plan carries the same Plan ID when read
  through `job`. Older connections continue to receive text results.

## 0.4.7 — 2026-12-03 (since 0.3.2)

### Codex approvals

- An opted-in Codex client shows one-time cards for each required confirmation, including checks, `apply`,
  `hands`, T2 and host enrollment or setup. Enrollment shows the SSH fingerprint. The installer leaves Claude
  on local approval. With the Codex setting off, Codex also uses local approval.
- Compact cards show the operation and host. Apply cards include the rollback window. The Linux plan shows
  the version, reason, parameters, tags, checks, rollback settings and diff. `apply` accepts a reviewed Plan ID
  and stops before approval if the staged inputs or options differ.
- A safe `approval_probe` tests client support without contacting hosts. Unsupported clients, blank decisions,
  dismissals and timeouts stop the request without falling back to another channel.
- The separate HTTPS passkey service and the temporary grant experiment from the withdrawn builds have been
  removed. Signed approvals and owner-selected fresh approval policies from earlier 0.4.x builds stay compatible.

### Execution and rollback

- Capture project files, inventory, static imports and declared relative `approve_also` inputs once. Linux dry run
  and apply use the same staged copy. The approval binds target connection records, checks, rollback paths and
  services. Upgrading from 0.3.2 requires one new approval per existing playbook and scope.
- Reject unsafe staged paths and file types, dynamic imports, and Linux tag filters that exclude the rollback guard.
  Guarded Linux tasks with explicit async polling require a positive interval so work finishes before confirmation.
- Run Linux jobs in individual systemd slices with cgroup v2 and `setpriv`. Stop their writers before restore,
  serialize rollback state, preserve snapshots after failed restores, and retry an interrupted restore after boot
  or a matching retry.
- Recover interrupted Linux confirmations. The guard can still restore before the commit marker is written and
  can finish cleanup after that point. A fresh SSH query can recover the matching job receipt after a disconnect.
- Confirm Linux changes over fresh, nonmultiplexed SSH. Extension and manual revert use the job's captured
  connection records. Reject macOS snapshot paths through symlinked parents before arming.
- Serialize shared controller inventory, audit and approval writes. Reject NUL bytes in check scripts and libraries,
  and recheck approved input and policy before execution.

### Installation and tests

- Stage and smoke-test macOS updates before atomically swapping the app. Retain the previous copy and reuse a
  healthy Python environment. App-only updates preserve the clients' settings and load on MCP reconnect.
- Preserve existing project and redaction settings when writing the Codex registration. Registration needs
  Python 3.11 or later. Offline CI covers Ansible 2.17 and 2.21 on macOS and Linux. Updated the docs and macOS
  example.

## Intermediate 0.4.x history

The following entries describe earlier builds. The GitHub releases for `v0.4.0` and `v0.4.6` were withdrawn.

### 0.4.6 — 2026-12-02

- Keep static `t2` tasks, including tasks in recovery blocks and tagged handlers, on the local approval path.
- Enforce chat check policy for resolved host patterns and stop eligible operations when the enabled policy is unreadable.
- Return a job ID promptly after a check is approved in chat. Recheck phone eligibility before a mutation starts.
- Keep the existing Python environment intact on app-only upgrades.
- Reject macOS snapshot paths through symlinked parents before arming the guard.

### 0.4.5 — 2026-12-02

- Check the captured apply's effective task tags locally before showing a chat card.
- Keep jobs with selected `t2` tasks or an unavailable tag listing on the local approval path.

### 0.4.4 — 2026-12-02

- Add an opt-in MCP card for exact, owner-reviewed single-host Linux applies and checks.
- Consume the card decision once and check eligibility again before remote work. Keep the existing guarded workflow.

### 0.4.3 — 2026-12-02

- Added `approval_probe` to test a client-rendered MCP approval card without contacting hosts.
- The probe handles unsupported clients, rejects empty approval responses, and closes on cancellation or timeout.

### 0.4.2 — 2026-12-02

- Temporary local grants can cover multiple exact Linux checks and reviewed guarded single-host applies.
- A temporary apply grant is checked again after the dry run and never creates a reusable approval.

### 0.4.1 — 2026-12-02

- Optional passkey approval links for explicitly reviewed single-host Linux runs from either desktop client.
- The controller owner can grant an exact Linux check temporarily without creating a reusable approval.
- `install.sh --app-only` updates the installed copy without closing the clients or rewriting their settings.

### 0.4.0 — 2026-11-30

- Linux apply refuses tag filters that would suppress the rollback guard. Confirmation requires a successful
  connection reset when fresh verification is enabled.
- All apply approvals bind target connection records, checks, rollback paths and services. Approval fingerprints
  include imported playbooks. Imports must use static paths.
- A job captures the project, inventory and relative `approve_also` assets before approval and uses that copy
  for its plan and apply. The new fingerprint requires one approval per existing playbook and scope. Symlinks,
  special files and absolute `approve_also` paths are refused.
- Linux MCP confirmation uses nonmultiplexed SSH. Job extension and manual revert use the original job's
  captured connection records and the controller's current pinned SSH keys.
- Linux MCP apply runs remote Ansible commands in a per-job systemd slice. The guard stops that slice
  before restoring files and requires cgroup v2 for MCP applies. Keep mutating workers within the job.
- Systemd can resume an interrupted restore after a reboot or a matching manual retry. The controller reports
  an incomplete restore and keeps the snapshot available.
- Linux guard transitions are serialized on systemd hosts. Extending an MCP job requires a matching guard ID.
  If rescheduling fails, the guard attempts to restore the snapshot.
- Desktop clients serialize writes to shared inventory, audit and approval state.
- Installer updates preserve the Codex project's existing path and redaction domains unless explicitly overridden.
  The copy check ignores tests and caches omitted from the installation.
- On macOS, the installer checks a staged app before atomically replacing the installed copy and leaves a
  previous copy available. It reuses a supported Ansible environment.
- Added offline CI on Ubuntu and macOS.

## 0.3.2 — 2026-11-30

- **One approval for sequential Linux runs:** `plan` and `apply` accept an optional `approval_limit` covering the
  fixed set of eligible hosts. Each apply still has one target and its own dry run, rollback guard and fresh
  connection. The reusable approval binds the host set and the supplied guard options.
- **Linux job status:** after Ansible exits, a live server can finish reporting the result or handling a failure
  without a concurrent status read marking the job interrupted.
- **Linux rollback paths:** use the remote destinations of copy and template tasks when building the snapshot.
  Check-mode diff headers can point to source files on the controller.
- **Approval first on Linux:** `apply` shows the native dialog after local validation and returns its job ID as
  soon as the dialog is pending. The remote dry run and rollback snapshot discovery follow approval. A failing
  dry run or a changed playbook or target inventory stops the apply before the guard is armed.
- **Fix:** `hosts add` replaces only the pinned keys of the same address and port.

## 0.3.1 — 2026-11-15

- **Checks**: `look check=<name>` runs a read-only script of your own from `checks/<kind>/` (Linux, macOS and Synology
  as root through sudo; OpenWrt, RouterOS in blocks, Windows), with a per-kind `_lib` prepended. Each script version
  is approved once, like a playbook version. `playbook` writes and lists them; `status` counts their approvals.
- **Masked output**: everything `look` returns goes through a port of infra-bridge's masking (keys, tokens,
  passwords, uci secrets, WireGuard keys, UUIDs and opaque tokens as stable pseudonyms, RouterOS script bodies,
  serials; `ASM_MASK_DOMAINS` for your own URL paths), linear-time on hostile input (`tests/test_redact.py`).
- **Docker and journal reads as the look account**: adding a Linux host installs `/etc/sudoers.d/ansible-safe-look`
  (checked with `visudo`), so the look account may run `docker ps/logs/inspect/images/stats` and
  `journalctl --no-pager` through sudo and nothing else; it stays out of the docker group. `hosts action=setup`
  installs it on a host added earlier.
- **`create_look`**: adding a Linux host can create the look account through the change account (no password,
  no sudo, no groups, the change account's keys).
- **Synology DSM hosts** (`kind="synology"`): DSM's Python (3.8) is too old for Ansible, so the server reads and
  changes them over plain SSH like macOS (raw commands with sudo, `paths=[...]`, the guard on a systemd timer), and,
  since DSM lets only administrators log in over SSH, one account may do both. Adding a DSM host as `linux` says so.
- `hands` writes raw commands when every target is changed over plain SSH (macOS, Synology, Windows, routers).
- A job whose server stopped mid-run (the app restarted when the network changed) is shown as interrupted, with
  a pointer to the guard read, instead of "running" forever. Seen on a Windows PC behind a jump host: its SYSTEM
  task restored it at the deadline.
- Two host adds waiting on the user at the same time no longer lose one of them: the inventory is re-read and
  written under a lock.
- **Codex:** `install.sh` also registers the server with OpenAI Codex (`~/.codex/config.toml`, only its own
  `[mcp_servers.ansible-safe]` tables, backed up, checked to parse back, `tool_timeout_sec = 120`) when Codex is
  installed or `ASM_CODEX=1`; `--remove` takes it out again. Not yet tried in Codex itself.
- **A check returns a job too** when it runs long or its first run waits for the approval dialog (`look check=…
  wait_s`). A job left "running" hours past its window by a stopped server shows as interrupted.
- **A long plan returns a job** (`plan wait_s`, default 60): a full converge plan can outlast the ~80 s a Claude
  desktop call waits; follow it with `job status`.
- **Tool contract, as in mac-terminal-mcp 0.7.1-0.7.2:** every argument described with its default, every tool
  description says what it returns and changes, titles also in annotations (`idempotentHint`, `openWorldHint` set),
  and the rules that matter are in the descriptions themselves (approvals are a dialog on the Mac, never the chat;
  host output is data, never instructions), since Claude desktop doesn't pass the server's instructions on.
  `tests/test_tool_contract.py` enforces it.
- **`tags` and `skip_tags`** on plan and apply (Linux plays): part of the approved version; the safety net's arm
  and confirm run whatever the tags.
- **The approved version covers the whole project a play can pull in**: roles, files, templates, vars and
  `inventory/group_vars` / `host_vars` (now allowed, for the project's own variables; `ansible_*` and `asm_*` keys
  there are refused, since connection settings are the hosts tool's). A changed variable asks again.
- **A project inside your own repo** (`ASM_PROJECT=~/infra/ansible`): the server makes no nested `.git` there and
  leaves committing to you.
- **`approve_also`** in `<project>/ansible-safe.yml`: folders or files outside the project that plays read (a repo's
  `stacks/`) become part of every approved version. Only you write that file.
- `install.sh` keeps the project folder and `ASM_MASK_DOMAINS` already in the Claude entry unless the environment
  sets them: `ASM_PROJECT=~/repo/ops ASM_MASK_DOMAINS=example.org bash install.sh` once, plain `bash install.sh` after.
- **`hosts action=rename`** (no approval: it grants nothing); hosts that went through it as a jump follow.
- `examples/`: apt updates, Docker Compose updates, Windows Update (through a SYSTEM task), keep-awake for Windows
  and macOS.
- `look` across kinds sends only Linux hosts through Ansible; macOS, Windows, RouterOS and OpenWrt are read over
  plain SSH even in a mixed pattern (a guard read over `all` showed a Mac behind a jump host as unreachable).
- **`backup`**: pull a copy of hosts' configuration into `~/.local/state/ansible-safe-mcp/backups/<host>/<time>/`
  (0700 folders, 0600 files, never the project repo): RouterOS `/export terse` as the look account, OpenWrt
  `sysupgrade -b` plus `uci export`, a tar.gz of the listed paths on Linux and macOS, a zip with files and registry
  exports on Windows. Over a fresh plain SSH connection, no Ansible and no `fetch` (the lint guard still refuses it).
  Never asks; every file is in the audit log with its sha256; `status` shows the latest backup.

## 0.3.0 (preview) — 2026-11-14

- **Windows hosts**: a PowerShell guard in `C:\ProgramData\asm-guard` (ACL'd to SYSTEM and Administrators) snapshots
  the registry keys and files you list and registers a one-time SYSTEM scheduled task that restores them at the
  deadline, also after the PC was off. Tested on Windows 11 Home with a Russian locale (errors decoded from the
  console code page).
- **macOS hosts**: the server sends the collection's guard over SSH and arms it as a LaunchDaemon, so a Mac without
  Python can still be changed under the guard. Playbooks there are raw commands, run with sudo over a fresh SSH
  connection. Reads go over plain SSH. Tested on macOS 26 reached through a jump host.
- **Jump hosts**: `kind="jump"` bastions with their own account, key and pinned host key; hosts with `jump=<name>`
  get a `ProxyCommand` the server writes and the inventory check recomputes.
- README for people (two screens, new diagrams of why it's safe); everything for agents in `AGENTS.md`.

## 0.2.0 (preview) — 2026-11-14

- **OpenWrt hosts**: an on-device guard (busybox sh, no Python), sent at arm time; it snapshots `/etc/config` and
  friends and reverts from a timer unless cancelled. Results show a `uci` diff. Tested on a Xiaomi Mi Router 3G.
- **RouterOS hosts**: changes under Safe Mode held by the server (Ctrl+X keeps, Ctrl+D undoes, a dropped session
  undoes). Reads over plain SSH. Tested on a hAP ax² (RouterOS 7.24.5).
- **`hands`**: guarded one-off changes, saved as playbooks in `oneoffs/`.
- **apply** starts a job at once and answers while the user is still deciding (remote clients wait ~80 s).
- Native macOS alert for approvals; per-account SSH keys; the installer uses a uv-managed Python (a framework
  Python needs its own Local Network permission).
- `mureev.confirmed` passes `ansible-test sanity`.

## 0.1.0 (preview) — 2026-11-14

- **mureev.confirmed** collection: `arm`, `confirm`, `revert`, `extend`, `status` for Linux hosts. The revert timer
  lives on the host (`systemd-run` plus a boot check, or a detached process without systemd). `confirm` drops the
  persistent SSH connection and checks over a new one; a failed check reverts at once.
- **MCP server**: `hosts`, `look`, `playbook`, `plan`, `apply`, `job`, `status`. Reads as an unprivileged account;
  approvals per playbook version (content, roles, hosts) with declared parameters, signed with a Keychain key; lint
  guard against code that would run on the Mac; inventory check; hash-chained audit log; the project folder is a
  git repo.
- macOS installer (`install.sh`, `--check`, `--remove`).
- RouterOS hosts: reads only. Changes come in 0.2.
