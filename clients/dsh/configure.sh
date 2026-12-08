#!/bin/bash
# Write the DeepSeek Harness bundle patch for this machine.
#
#   ASM_PROJECT=~/infra/ansible bash clients/dsh/configure.sh
#
# It detects the installed server copy and the venv, installs the bridge command outside the
# agent-writable workspace, and writes cordis.patch.yml next to this script. Then add
# clients/dsh (this folder) as a bundle in DeepSeek Harness: Plugins > Add plugin.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APP="${ASM_APP:-$HOME/.config/claude-mcp/ansible-safe-mcp}"
VENV="${ASM_VENV:-$APP/venv}"
PROJECT="${ASM_PROJECT:?set ASM_PROJECT to your Ansible project folder, e.g. ASM_PROJECT=~/infra/ansible}"
PYTHON="${ASM_PYTHON:-$(command -v /usr/bin/python3 || command -v python3)}"
SOCK="${ASM_DSH_APPROVAL_SOCK:-${DSH_HOME:-$HOME/.dsh}/ansible-safe-approval.sock}"
MASK="${ASM_MASK_DOMAINS:-}"
BRIDGE="$APP/bridge/dsh_approver.py"

[ -d "$PROJECT" ] || { echo "no such project folder: $PROJECT" >&2; exit 1; }
[ -x "$VENV/bin/python" ] || { echo "no venv at $VENV; run the project's install.sh first" >&2; exit 1; }
[ -f "$APP/app/server/ansible_safe_mcp.py" ] || { echo "no installed server copy at $APP/app; run the project install.sh first" >&2; exit 1; }

ASM_APPROVER_DEST="$APP/bridge" bash "$HERE/sync.sh" >/dev/null

sed -e "s|__APP__|$APP|g" \
    -e "s|__VENV__|$VENV|g" \
    -e "s|__PROJECT__|$PROJECT|g" \
    -e "s|__PYTHON__|$PYTHON|g" \
    -e "s|__BRIDGE__|$BRIDGE|g" \
    -e "s|__SOCK__|$SOCK|g" \
    -e "s|__MASK__|$MASK|g" \
    "$HERE/cordis.patch.yml.in" > "$HERE/cordis.patch.yml"
if [ -z "$MASK" ]; then
  # An empty value is not a domain list; leave the row without the variable.
  grep -v '^ *ASM_MASK_DOMAINS: *$' "$HERE/cordis.patch.yml" > "$HERE/cordis.patch.yml.tmp"
  mv "$HERE/cordis.patch.yml.tmp" "$HERE/cordis.patch.yml"
fi
chmod 600 "$HERE/cordis.patch.yml"
echo "wrote $HERE/cordis.patch.yml"
echo "bridge: $BRIDGE"
echo "next: add $HERE as a DeepSeek Harness bundle (Plugins > Add plugin)"
