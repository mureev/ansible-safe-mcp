# Operating Ansible Safe

## Install or upgrade

1. Ask other clients to stop dispatch. Use `status`, then `job` for every pending change.
   Resolve active timers and uncertain results before replacing any implementation.
2. Keep the prior reviewed source and protect the existing project and state directories.
   Follow [installation](../AGENTS.md#install) from the selected version. Reconnect each client.
3. On macOS check installed files with `bash install.sh --check`. Check the handshake,
   run `approval_probe` with a deliberate decline, then verify a known read on an authorized fixture.
   A successful handshake only checks the local server.
4. If the upgrade fails, stop new dispatch. Compare the old and new state and guard formats
   before reinstalling the previous compatible version. Never clear a pending record to
   make a downgrade work. Escalate unknown compatibility to the installation owner.

## Accounts

| Operation | Account and boundary |
|---|---|
| Enrollment and connection test | The configured accounts. Setup can change privileges. Verify the pinned identity independently. |
| Built-in reads | The configured look account. Its actual rights depend on the platform and enrollment. A shared administrator account can write. |
| Saved checks | See [checks](../AGENTS.md#checks). Read-only intent does not constrain a privileged script. |
| Plan, change and recovery | The change account may be used for dry runs as well as writes. A preview of raw commands does not execute them. |
| Backup | May use administrator credentials to export configuration or read protected files. Keep the output private. |

## Reconcile a missing result

Find the exact job, targets, version and time window. Inspect the per-host results and compare
them with the current guard state using a fresh connection. Use a separate management route if
the change can interrupt the original one. Keep the snapshot and old access path until recovery
is established. A completed worker can still report an unresolved host.

- **Refused before dispatch.** Check approval, inputs and inventory. Obtain a fresh plan if they changed.
- **Unreachable after dispatch.** Avoid another write. Check the guard independently after its
  deadline. On a device using memory for recovery, reboot can destroy the only snapshot.
- **Restore incomplete.** Preserve recovery evidence. Verify which paths and services the snapshot
  covered. Reconcile package, data and external changes separately. Escalate to the host owner if
  identity, coverage or status is uncertain.
- **Confirmed.** Compare expected and actual output through the intended client, including one
  operation that should fail. If the service is broken, treat it as an incident even if SSH works.

## Evidence and backups

Use the configured state directory's job records and audit log for diagnosis. Limit access.
Collect the job ID and outcome without copying raw commands, payloads or credentials into reports.
The server does not supply an external alerting service. Missing evidence leaves the result unknown.

For a backup, verify the expected set and hashes. Restore to a disposable, isolated target compatible
with the saved format, check ownership and permissions and read representative application data.
Record the tested version, time and result. A file backup cannot recover resources it never captured.
