#!/bin/bash
# Write the DeepSeek Harness bundle patch for this machine and install the bundle it names.
#
#   ASM_PROJECT=~/infra/ansible bash clients/dsh/configure.sh
#
# The deciding JavaScript plugin must not live in an agent-writable checkout: DSH loads whatever
# folder was added as a bundle, including its cordis.patch.yml. This copies the bundle and the
# bridge command into the owner-controlled app folder, generates the patch there, and leaves the
# checkout out of the trust path. Add the installed folder in DeepSeek Harness: Plugins > Add plugin.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd -P)"
APP="${ASM_APP:-$HOME/.config/claude-mcp/ansible-safe-mcp}"
VENV="${ASM_VENV:-$APP/venv}"
PROJECT="${ASM_PROJECT:?set ASM_PROJECT to your Ansible project folder, e.g. ASM_PROJECT=~/infra/ansible}"
PYTHON="${ASM_PYTHON:-$(command -v /usr/bin/python3 || command -v python3)}"
SOCK="${ASM_DSH_APPROVAL_SOCK:-${DSH_HOME:-$HOME/.dsh}/ansible-safe-approval.sock}"
BRIDGE="$APP/bridge/dsh_approver.py"
BUNDLE="${ASM_DSH_BUNDLE:-$APP/bundle}"
DSH_HOME="${DSH_HOME:-$HOME/.dsh}"

[ -d "$PROJECT" ] || { echo "no such project folder: $PROJECT" >&2; exit 1; }
[ -x "$VENV/bin/python" ] || { echo "no venv at $VENV; run the project's install.sh first" >&2; exit 1; }
[ -f "$APP/app/server/ansible_safe_mcp.py" ] || { echo "no installed server copy at $APP/app; run the project install.sh first" >&2; exit 1; }
# DSH resolves these from its own cwd, not from wherever configure.sh ran.
APP="$(cd "$APP" && pwd -P)"
PROJECT="$(cd "$PROJECT" && pwd -P)"
VENV="$(cd "$VENV" && pwd -P)"
BRIDGE="$APP/bridge/dsh_approver.py"
case "$BUNDLE" in /*) ;; *) BUNDLE="$(pwd -P)/$BUNDLE" ;; esac

# Both directions matter: a bundle inside the checkout is writable by the agent, and so is the
# checkout inside a bundle folder (or the checkout itself).
overlaps() {
  case "$1/" in "$2/"*) return 0 ;; esac
  case "$2/" in "$1/"*) return 0 ;; esac
  return 1
}
CHECKOUT="$(cd "$HERE/../.." && pwd -P)"
if overlaps "$APP" "$CHECKOUT" || overlaps "$APP" "$PROJECT"; then
  echo "refusing to install the gate inside a writable tree: $APP" >&2; exit 1
fi
if [ -d "$BUNDLE" ]; then
  BUNDLE="$(cd "$BUNDLE" && pwd -P)"
else
  parent="$(cd "$(dirname "$BUNDLE")" 2>/dev/null && pwd -P)" || {
    echo "no such folder: $(dirname "$BUNDLE")" >&2; exit 1
  }
  BUNDLE="$parent/$(basename "$BUNDLE")"
fi
if overlaps "$BUNDLE" "$CHECKOUT" || overlaps "$BUNDLE" "$PROJECT"; then
  echo "refusing to install the deciding plugin inside a writable tree: $BUNDLE" >&2; exit 1
fi

install -d -m 700 "$BUNDLE" "$BUNDLE/locale"
BUNDLE="$(cd "$BUNDLE" && pwd -P)"
patch="$BUNDLE/cordis.patch.yml"
if [ -L "$patch" ] || { [ -e "$patch" ] && [ ! -f "$patch" ]; }; then
  echo "expected a regular patch file in the bundle" >&2; exit 1
fi
patch_tmp="$(mktemp "$BUNDLE/.cordis.patch.XXXXXX")"
trap 'rm -f "$patch_tmp"' EXIT

# Render each placeholder once as a complete YAML string. ASM_APPROVER is also
# parsed by shlex.split on the server, so quote its two executable paths first.
"$VENV/bin/python" -I -B - "$HERE/cordis.patch.yml.in" "$APP" "$VENV" "$PROJECT" "$PYTHON" "$BRIDGE" \
  "$SOCK" "$BUNDLE" > "$patch_tmp" <<'PYTHON'
import json
import os
from pathlib import Path
import re
import shlex
import sys

import yaml  # already installed with ansible-core

template, app, venv, project, python, bridge, sock, bundle = sys.argv[1:]


def read_mask(text):
    try:
        rows, = yaml.safe_load(text)
        client, = [row for row in rows['insert'] if row['id'] == 'mcp-ansible-safe']
        mask = client['config']['env'].get('ASM_MASK_DOMAINS', '')
        if not isinstance(mask, str):
            raise ValueError
        return mask
    except (yaml.YAMLError, KeyError, TypeError, ValueError, AttributeError):
        raise SystemExit('Cannot read the DSH patch safely. Check its MCP environment and masking settings.') from None


previous = Path(bundle) / 'cordis.patch.yml'
mask = os.environ.get('ASM_MASK_DOMAINS')
if mask is None:
    try:
        mask = read_mask(previous.read_text(encoding='utf-8'))
    except FileNotFoundError:
        mask = ''

values = {
    'COMMAND': venv + '/bin/python',
    'SERVER': app + '/app/server/ansible_safe_mcp.py',
    'PROJECT': project,
    'COLLECTIONS': app + '/app/collections',
    'BIN': venv + '/bin',
    'MASK': mask,
    'APPROVER': shlex.join([python, '-I', '-B', bridge]),
    'SOCK': sock,
    'BUNDLE': bundle,
}
lines = []
with open(template, encoding='utf-8') as source:
    for line in source:
        if not mask and '__MASK__' in line:
            continue
        lines.append(re.sub(r'__([A-Z]+)__', lambda m: json.dumps(values[m[1]], ensure_ascii=False), line))
patch = ''.join(lines)
if read_mask(patch) != mask:
    raise SystemExit('The generated DSH patch lost its masking settings.')
sys.stdout.buffer.write(patch.encode('utf-8'))
PYTHON
test -s "$patch_tmp"
ASM_APPROVER_DEST="$APP/bridge" bash "$HERE/sync.sh" >/dev/null

install -m 600 "$HERE/index.js" "$BUNDLE/index.js"
install -m 600 "$HERE/package.json" "$BUNDLE/package.json"
install -m 600 "$HERE/icon.svg" "$BUNDLE/icon.svg"
for locale in "$HERE"/locale/*.json; do
  [ -e "$locale" ] && install -m 600 "$locale" "$BUNDLE/locale/$(basename "$locale")"
done

mv -f "$patch_tmp" "$patch"
trap - EXIT

echo "wrote $BUNDLE/cordis.patch.yml"
echo "bridge: $BRIDGE"
echo "bundle: $BUNDLE"
if [ -f "$HERE/cordis.patch.yml" ]; then
  echo "note: $HERE/cordis.patch.yml is an older generated file; remove it so a checkout copy cannot pose as the bundle" >&2
fi
for profile in "$DSH_HOME"/profiles/*/package.json; do
  [ -f "$profile" ] || continue
  if grep -Fq "$HERE" "$profile"; then
    echo "warning: $profile still links this checkout;" >&2
    echo "  remove the @ansible-safe/dsh-approver bundle in DSH, then add $BUNDLE" >&2
  fi
done
echo "next: in DeepSeek Harness remove any bundle added from this checkout, then add $BUNDLE (Plugins > Add plugin)"
