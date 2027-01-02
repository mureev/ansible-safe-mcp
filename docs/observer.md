# Independent confirmation observer

An administrator can set `ASM_OBSERVER_SOCKET` in the MCP server launch environment to the absolute
path of a trusted Unix stream socket. Configure every client and restart the servers. Unset preserves
the usual confirmation flow only in a state directory that has never been enrolled. Empty, unreachable or refusing endpoints stop observed jobs. This option
covers single-target Linux apply, including saved approvals. With this mode enabled,
plan and apply refuse other platforms before approval or remote work. It does not govern standalone Ansible,
clients with separate state, or changes made outside MCP.

Pass `planId` and `jobId` from the same reviewed plan as `plan_id` and `plan_job_id` on every observed apply.
The controller checks that retained attempt before approval and again under lock. Linux requires successful
outcomes for every target. The apply record returns `planJobId`.
This identifies the selected attempt without proving who reviewed it or whether the service works.
Omission stops before staging, including for previously approved versions. The server
recomputes the ID before approval and again before observer preparation. A caller
can obtain a new plan with identical inputs. Independently pin both IDs before preparation.
Reject missing or different attempts in every phase, including after a restart.

An observed apply takes an exclusive lock across targets before the guarded run.
Ordinary applies take a shared lock, so they can still run on distinct hosts while
no observed run holds it. Conflicts stop before arming. This requires all participating
servers to run the updated code with the same protected state directory. The guarded
ansible-playbook process inherits the lock descriptors. Closing the server's copy
leaves the lock in place until the last inherited copy closes.

The POSIX guard checks expiry before confirming or extending and again after
potentially slow timer cancellation or writer shutdown. If an extension stops
on a detached or launchd backend, check for `state=extending`. Treat the timer
as unverified. Stop other writers, verify the job and request rollback by its
original ID. A live extension process or a reused process ID can prevent
recovery. Do not remove the marker or start another change. Verify the actual
service after restore. A host without boot integration cannot guarantee
automatic recovery of an interrupted timer replacement.

The first exclusive admission creates `locks/pending` under the state directory.
Reconcile all older work before enrollment. Keep this directory even when empty.
Under the exclusive lock, each observed apply checks retained job IDs before its
remote dry run. Missing or unreadable records, active or interrupted jobs and unknown
statuses stop admission across targets, including jobs outside the recent list.
No PID or age assumption clears a record. This check also includes plan and check jobs.
A completed apply needs exactly one confirmed result per requested target. Mixed,
missing or extra outcomes require review, including a reported rollback. A failed
apply needs the explicit pre-dispatch marker written by this version. Old failures
without that marker require review even when the displayed text suggests no change.
Wait for current work to finish. For abandoned jobs follow the reconciliation steps
below. Preserve the job directory until emergency revert and status are no longer
needed. Only then may the administrator archive that directory outside the jobs
tree. Keep the disposition and original evidence. Terminal status alone cannot
establish service health, worker exit or successful rollback.
After enrollment, updated clients without an observer cannot apply, plan, run hands,
edit project or inventory, or run custom look commands and checks. This includes
previously started clients on their next request. Stop all existing work before
enrollment. The controller checks again under the admission lock before guarded
execution. Observed jobs record the ID before dispatch and block every target.
Old pending records also hold all targets. Host confirmation and a fresh successful
settle response are both required before clearing the records. Even a launch error, a reported
rollback, or loss of the controller can leave a hold. There is no expiry or MCP
override. Job status and emergency revert remain available. Enrolled controllers refuse
window extensions, even without the socket. The reviewed plan fixes the deadline interval.

For manual reconciliation, stop new dispatch across clients. Check for surviving
workers, match the exact job to host guard and recovery evidence, verify the intended
or restored service independently and record the disposition. Only then may the
administrator archive the pending files for that exact ID outside the pending
directory. Preserve damaged records for investigation. Never clear the directory.
This assumes protected persistent state. Older clients, separate state directories,
other writers and failures after confirmation require separate controls.

When configured, the server disables hands and limits playbook to list, read and lint.
Stage and review changes separately, including one-offs, then use apply. Protect the
reviewed project from other writers. The server does not verify Git publication.

On Linux, use `look read=docker_lifecycle` for a fixed Docker snapshot with
full container and image IDs, name, state, start time, restart count and health.
It requires noninteractive sudo for Docker ps and inspect and GNU date.
Require both nanosecond timestamp lines and the entire expected inventory.
An empty or changing ID list, a command failure or truncated output makes
the snapshot unusable. Compare snapshots across the operation. Matching
processes alone cannot establish consumer health.

Use `look read=docker_health` for the same Linux snapshot with the recent
results of running container health checks. After the health status comes
the failing streak, configured interval and timeout in nanoseconds (zero for
omitted durations), then one `end_timestamp=exit_code` per retained check.
A dash replaces these fields for stopped containers and those without
checks. Probe output and commands are excluded. Compare overlapping samples
and reject incomplete responses. Retained history can miss events and
does not establish that a new check ran after a change. Neither read issues
an observer decision or releases a guard.

The server restricts look to shipped reads and hosts to list and test.
It rejects commands and project check scripts before host selection or approval, including
previously approved scripts. Check the required readings before enabling this mode. Preserve
an independent owner recovery path. The status tool reports whether observation is required,
without probing the socket. Read `enrolled`, `observerConfigured`, `pendingJobs` and `historyBlockers`
together. Status checks all retained job IDs without changing their recorded states.
The running list describes recorded activity, not process liveness. History blockers
include unreadable records and unresolved outcomes even outside the recent job list.
Admission checks the records again under lock. A status sample may race other jobs. Pending IDs are independent of job history and include active work.
An unknown record needs investigation. An empty list grants no authority to retry. Review the installed reads, trusted plan code, backup access and
credential isolation separately. These restrictions do not isolate the controller process.

The owner supplies the observer. Protect the launcher, installed server, collection, socket directory,
observer and policy against writes by the executor. Use an isolated account for observation, authenticate
the connecting local process and restrict who can use the change credentials. The digest below correlates
messages. It cannot authenticate either peer. An echo service offers no protection.
Only approve trusted code. An administrator on the managed device can interfere with the guard itself.
If the host kept a change but the observer result is missing, inspect both sides before retrying.
A host receipt alone cannot establish that the consumer passed.

## Protocol version 1

After approval, preflight and host locking, before arming, the controller sends one prepare request.
After the change, a fresh login and the ordinary checks, the controller sends a verify request before
confirmation. The matching Linux collection action plugin performs this check.
For observed Linux jobs only, the server runs arm and the change without the observer
environment. The arm task requires a live timer and matching ID before work. A clean
exit and a successful target task beyond fact gathering are required before the
server rechecks the approved version and launches a separate one-action confirmation
play. This process inherits the locks and receives the observation scope without
the change parameters or tag filters. A failed launch can leave the host timer armed.
Check host state and the consumer before retrying. Confirmation output is in confirm.log.
Separate interpreters do not isolate processes under the same account. Protect the
job directory and authenticate the specific verification worker independently.

Each request opens a new connection, sends a single JSON line and shuts down the write side.
Wait for request EOF before replying. Reject trailing data, oversized or incomplete requests.

- `protocol` is the integer 1. `phase` is `prepare`, `verify` or `settle`.
- `nonce` is a new random 256-bit hex string per request.
- `scope` contains `run` (random 256-bit hex for the operation), `job`, `host`, `kind`, `version` and
  `plan` (the Plan ID binding version, selected targets, parameters and window) plus
  `planJobId` (the 12-character lowercase hexadecimal job ID of the reviewed plan attempt).
- For a pass, reply with ASCII `PASS `, lowercase SHA-256 hex of the exact request bytes including
  the final LF, then one LF and EOF. Any other response, disconnect before the complete reply or
  timeout (five seconds per phase) fails. Budget for both verification and rollback.

Default deny. Match a previously reviewed Plan ID, host and version. During prepare check the
baseline and fallback, pin the policy and reserve a short-lived record for the exact scope. During
verify consume the reservation once, reject expired, changed or repeated requests, and test the
consumer independently with fresh positive and negative controls. Never execute commands supplied
in a request. A missing measurement must fail. Work that exceeds the budget requires a different
rollout strategy. No observer daemon or default allow policy is installed by this project.

A failed prepare stops before arming. A failed verify follows the ordinary failed-check path.
After host confirmation the MCP server sends settle under the admission lock.
Authenticate the server, require the same verified scope and independently
check the host receipt and consumer again before replying once. A missing or
refused reply records an unverified outcome and retains the hold. The change
may already be live with its timer cancelled. Do not rely on automatic rollback.
Upgrade two-phase observers before use. They will leave confirmed changes on hold.
Verify the actual rollback and external effects separately. Host confirmation alone does not establish
safe retirement of the old service or recovery of persistent data.

## Pending unit changes

On systemd hosts the POSIX guard checks loaded units before taking a new
snapshot and again before installing boot recovery. A manager reload can
pick up unrelated edits. A pending reload, incomplete records or an unreadable
manager stops arming. Reconcile the pending edits with their owner before
retrying. Do not reload the manager just to clear the check.

This applies with or without an observer. The checks cannot detect every
unloaded file or prevent concurrent edits after sampling. Coordinate other
writers through the entire change window. A pending edit never blocks an
already armed rollback, which may itself reload unrelated changes.

## Per-run rollback service on Linux with systemd

For a reviewed play that compensates an external write, declare literal
`vars: {asm_job_rollback: true}` in one standalone play and pass `services: ["@job"]`
to both plan and apply. Use one observed Linux host without tag filters or other restart
services. The plan binds the marker. After prepare, the controller replaces it with a fresh
`asm-job-<random>.service` in the guard and supplies the same name as
`asm_snapshot[inventory_hostname].rollback_unit` to the play. The prefix is reserved.
A failure before staging cannot select a previous run's compensator by that name.

Check mode must work without the unit. On real runs fail before writing if the field is absent
(including older controllers). The play must stage and verify a loaded, active unit with its own
per-run preimage and idempotent reload action before changing the external state. Keep both
available throughout recovery. The guard skips missing units and try-reload-or-restart may
skip inactive units. This feature isolates names only. Test early abort, actual compensation,
replay and loss of power independently before relying on recovery.

## Fixed Linux rollback services

In observer mode the server rejects fixed rollback units by default. When a service
must be reloaded, the administrator can set `ASM_ROLLBACK_ORDERS` in the protected
server launch environment. Use a JSON list of inventory name, project-relative playbook
and ordered service names, for example

```json
[["web","playbooks/example.yml",["second.service","first.service"]]]
```

For that pair the complete list is required in both plan and apply, in that order.
The server checks the explicit list and the effective list after adding services
inferred by the dry run. A mismatch stops the run before observer preparation or
arming. A configured order also excludes `@job` for that pair. Other pairs may use
no services or the isolated per-run mechanism above. Restart the server after changing
the policy. Use the exact playbook filename. Run configured playbooks directly, without importing them.
Check each inventory alias separately. The policy compares names only.
It cannot validate the loaded unit, its reload command or the recovery data. Review
those separately and keep the launcher outside the agent's write access.

### Optional final decision

The confirmation action also accepts a third item in the controller-generated
`ASM_OBSERVATION` array. It names a one-use Unix socket on the initiating
controller. After a successful independent verification, the action requests
`verify` there with the same scope and a new nonce. Both responses must pass
before dispatching host confirmation. A failed second decision follows the
existing verification failure path. The ordinary two-item format is unchanged.

## Optional conversation approval

This option requires MCP 0.7.0 or later and its matching bundled collection (RollbackTimer 0.3.0 for MCP 0.10.0).
If you override `ASM_COLLECTIONS`, point it at the same checkout’s `collections/`.
The 0.1.0 action plugin rejects the extra controller decision and requests
rollback by default, even when the service is healthy.

Use a dedicated trusted stdio process per conversation with a client that supplies
`_meta.threadId`. Never multiplex clients or take identity from tool arguments.
Keep controller code, state and observer policy outside agent write access.
Set `ASM_TASK_SECONDS=3600`, `ASM_CHAT_APPROVALS=1` and `ASM_OBSERVER_SOCKET` at
launch. Use matching server and collection code. Allow time for preparation, the
one-hour form and delivery of the job ID (for example `tool_timeout_sec = 3900`).
Test a delayed `approval_probe` with an isolated client before use.

The first apply asks once for this conversation, project and Linux destination.
In MCP 0.10.0, choose **Allow multiple plans for 60 min** with these settings. The button shows
the configured duration. Clients must use the exact choice from the current form.
An **Approve once** reply cannot open a multi-plan session.
Time starts on receipt of explicit acceptance. Expired forms have no effect.
Each run needs a fresh successful plan attempt, unchanged inventory and explicit
rollback paths covering every branch. Allow time for the guard within the budget.
The agent can change plans. The observer still needs independent policy and fresh
evidence for each plan. Saved grants cannot replace the card. Only a settled change
allows another write. Failed preparation before dispatch permits a new plan.

Use `job(action="revoke")` even between jobs. Revocation blocks new commands and
requests recovery during execution. Loss of the controller blocks new commands
and confirmation. In-flight work may continue until the host guard stops writers.
After confirmation dispatch a lost reply requires reconciliation. Earlier settled
changes remain. Test concurrent conversations, failure, expiry and recovery on
a disposable target before enabling this mode.
