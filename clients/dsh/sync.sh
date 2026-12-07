#!/bin/bash
# Install the approver command the server actually runs.
#
# The server executes ASM_APPROVER from its own process, so a script inside an agent-writable
# workspace would let an agent approve itself. Keep the running copy outside the workspace and
# refresh it with this script after editing dsh_approver.py.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="${ASM_APPROVER_DEST:-$HOME/.config/claude-mcp/ansible-safe-mcp/bridge}"
mkdir -p "$DEST"
chmod 700 "$DEST"
install -m 600 "$HERE/dsh_approver.py" "$DEST/dsh_approver.py"
shasum -a 256 "$DEST/dsh_approver.py" 2>/dev/null || sha256sum "$DEST/dsh_approver.py"
echo "installed $DEST/dsh_approver.py"
