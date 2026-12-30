# Use one canonical source for RollbackTimer and MCP

Status: Accepted

## Context

RollbackTimer needs an installable Ansible collection. Ansible Safe MCP
imports collection code directly and verifies exact action names. Target
timers and snapshots can still be active when the controller is upgraded.

## Considered options

- Use the `rollbacktimer.guard` source tree for both products.
- Generate the collection before building an archive or starting MCP.
- Rename target timers and state along with the collection.

## Decision

Use the canonical collection tree for both products. Build a Galaxy
archive directly from that tree. Switch MCP to the same action names
and preserve the target recovery protocol.

## Consequences

Update collection references in existing playbooks before upgrading
the controller. Preserve snapshot and timer identifiers on the target.
Test loading and dispatch from the checkout, the installed archive
and the MCP installer.
