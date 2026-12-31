# Operating Ansible Safe

## Install or upgrade

For [conversation approval](observer.md#optional-conversation-approval), use `bash install.sh --app-only`
on macOS to keep your client settings. A full install leaves a Codex entry with an explicit
`ASM_TASK_SECONDS` or `ASM_CHAT_SESSION_SECONDS` environment key unchanged, even when you supply overrides. It cannot
detect settings supplied only by a wrapper. After reconnecting, verify the actual command,
state directory, observer and timeout. Test two distinct plans under one approval and
a refusal from another conversation on a disposable target.

1. Ask other clients to stop dispatch. Use `status`, then `job` for every pending change.
   Resolve active timers and uncertain results before replacing any implementation.
2. Keep the prior reviewed source and protect the existing project and state directories.
   Follow [installation](task-guide.md#install) from the selected version. Reconnect each client.
3. On macOS check installed files with `bash install.sh --check`. Check the handshake.
   For chat approvals, run `approval_probe` and deliberately decline. Clients without MCP forms
   may report `unsupported`. Test other approval channels separately with a deliberate rejection
   on an isolated fixture. Verify a known read on that fixture.
   A successful handshake only checks the local server.
4. If the upgrade fails, stop new dispatch. Compare the old and new state and guard formats
   before reinstalling the previous compatible version. Never clear a pending record to
   make a downgrade work. Escalate unknown compatibility to the installation owner.

## Accounts

| Operation | Account and boundary |
|---|---|
| Enrollment and connection test | The configured accounts. Setup can change privileges. Verify the pinned identity independently. |
| Built-in reads | The configured look account. Its actual rights depend on the platform and enrollment. A shared administrator account can write. |
| Saved checks | See [checks](task-guide.md#checks). Read-only intent does not constrain a privileged script. |
| Plan, change and recovery | The change account may be used for dry runs as well as writes. A preview of raw commands does not execute them. |
| Backup | May use administrator credentials to export configuration or read protected files. Keep the output private. |

## Reconcile a missing result

Find the exact job, targets, version and time window. Inspect the per-host results and compare
them with the current guard state using a fresh connection. Use a separate management route if
the change can interrupt the original one. Keep the snapshot and old access path until recovery
is established. A completed worker can still report an unresolved host.

An `unverified` confirmation can mean the host already kept the change. The controller excludes
this outcome from manual retries. If the job reports no unconfirmed hosts, inspect the guard
for that exact ID through independent access. An active timer may still undo the change.
Check the service after the deadline before starting another job. A successful response for
another host cannot settle a partial failure.

- **Refused before dispatch.** Check approval, inputs and inventory. Obtain a fresh plan if they changed.
- **Unreachable after dispatch.** Avoid another write. Check the guard independently after its
  deadline. On a device using memory for recovery, reboot can destroy the only snapshot.
- **Restore incomplete.** Preserve recovery evidence. Verify which paths and services the snapshot
  covered. Reconcile package, data and external changes separately. Escalate to the host owner if
  identity, coverage or status is uncertain.
- **Confirmed.** Compare expected and actual output through the intended client, including one
  operation that should fail. If the service is broken, treat it as an incident even if SSH works.

## Platform recovery

**RouterOS.** During apply, `ssh` and its alias `ping` check a fresh login. To test connectivity,
use an explicit command such as `/ping example.org count=3`. All three replies must arrive.
A `:put` expression must return only `true`. Review nested commands before approving either
form. Both run with change privileges. Other command formats are rejected before approval.
These rules apply to the apply tool, separate from saved diagnostic scripts.

If the writer times out, the controller attempts to stop the local process group. Detached
processes and previously submitted remote work may continue. After undo, verify the live routes
and application from a separate client even if the configuration export matches.

**Windows.** A scheduled timeout attempts recovery and retains the snapshot. Another arm is
blocked. In local administrator PowerShell require both `state=reverting` and
`last=retry-required <time> <job-id>`. The last event alone may be stale. Compare the first field
of the reverting marker with both the original job ID and the last event. Stop any remaining writers and check for intervening edits before repeating recovery.
A repeat can overwrite those edits. For a matching `retry-required` record substitute the exact ID.

```powershell
$guard = "$env:ProgramData\asm-guard\guard.ps1"
& $guard -Action status
Get-Content -LiteralPath "$env:ProgramData\asm-guard\reverting"
# Only after the checks above
& $guard -Action revert -Id '<job-id>'
```

Expect `state=reverted` and the matching ID. Verify files, registry values and client behavior.
For ambiguous state or a missing snapshot preserve evidence and escalate to the host owner.

## Evidence and backups

Use the configured state directory's job records and audit log for diagnosis. Limit access.
Collect the job ID and outcome without copying raw commands, payloads or credentials into reports.
The server does not supply an external alerting service. Missing evidence leaves the result unknown.

For a backup, verify the expected set and hashes. Restore to a disposable, isolated target compatible
with the saved format, check ownership and permissions and read representative application data.
Record the tested version, time and result. A file backup cannot recover resources it never captured.
