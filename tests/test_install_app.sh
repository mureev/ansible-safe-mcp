#!/usr/bin/env bash
set -euo pipefail
[ "$(uname)" = Darwin ] || exit 0
here="$(cd "$(dirname "$0")/.." && pwd)"
fixture="$(mktemp -d)"
trap 'chmod -R u+w "$fixture"; rm -rf "$fixture"' EXIT
# Detect the application only in the account whose configuration we edit.
sed -n '/^claude_running() /p' "$here/install.sh" > "$fixture/process.sh"
(
  unset SKIP_APP_CONTROL
  source "$fixture/process.sh"
  pgrep() { [[ "$*" == "-u $EUID -x Claude" ]]; }
  claude_running || { echo "expected account-scoped process lookup"; exit 1; }
  SKIP_APP_CONTROL=1
  if claude_running; then exit 1; fi
)

export ANSIBLE_LOCAL_TEMP="$fixture/ansible-local"
mkdir -p "$fixture/source/server" "$fixture/source/collections" "$fixture/target/app" "$fixture/runtime/bin"
mkdir -p "$fixture/source/collections/ansible_collections/"{rollbacktimer/guard,mureev/confirmed}
touch "$fixture/source/collections/ansible_collections/rollbacktimer/guard/galaxy.yml"
touch "$fixture/source/collections/ansible_collections/mureev/confirmed/galaxy.yml"
export ASM_FIXTURE_PYTHON="$(command -v python3)"
cat > "$fixture/runtime/bin/python" <<'SH'
#!/usr/bin/env bash
if [[ "$*" == *PYTHONFRAMEWORK* ]]; then exit 0; fi
exec "$ASM_FIXTURE_PYTHON" "$@"
SH
chmod +x "$fixture/runtime/bin/python"
ln -s "$(command -v ansible-playbook)" "$fixture/runtime/bin/ansible-playbook"
printf 'dependency\n' > "$fixture/runtime/optional-dependency"
printf 'old\n' > "$fixture/target/app/version"
chmod -R a-w "$fixture/target/app"
touch "$fixture/source/LICENSE"
sed -n '/^stage=\$(mktemp/,/^quit_claude$/{ /^quit_claude$/d; p; }' "$here/install.sh" > "$fixture/promote.sh"
test -s "$fixture/promote.sh"
sed -n '/^framework() /,/^stage=\$(mktemp/{ /^stage=\$(mktemp/d; p; }' "$here/install.sh" > "$fixture/runtime.sh"
test -s "$fixture/runtime.sh"

app_only_runtime() (
  VENV="$1"
  DEST="$fixture/runtime-target"
  MODE=app-only
  ok() { :; }
  warn() { :; }
  die() { printf '%s\n' "$*"; exit 1; }
  source "$fixture/runtime.sh"
)

app_only_runtime "$fixture/runtime"
test "$(cat "$fixture/runtime/optional-dependency")" = dependency
test ! -e "$fixture/runtime-target"
if app_only_runtime "$fixture/unavailable"; then
  echo "expected app-only to refuse a missing runtime" >&2
  exit 1
fi
test ! -e "$fixture/unavailable"
test ! -e "$fixture/runtime-target"

sed -n '/^edit_cfg() /,/^# OpenAI Codex/{ /^# OpenAI Codex/d; p; }' "$here/install.sh" > "$fixture/claude.sh"
(
  unset ASM_PHONE_APPROVALS ASM_CHAT_APPROVALS
  CFG="$fixture/claude.json" NAME=ansible-safe APP="$fixture/target/app" VENV="$fixture/runtime" PROJECT=/fixture
  printf '%s\n' '{"mcpServers":{"ansible-safe":{"env":{"ASM_OBSERVER_SOCKET":"/fixture/socket","ASM_ROLLBACK_ORDERS":"[]","ASM_PHONE_APPROVALS":"1","ASM_CHAT_APPROVALS":"1"}},"fixture":{"command":"unchanged"}}}' > "$CFG"
  source "$fixture/claude.sh"
  ASM_CHAT_APPROVALS=1 edit_cfg set >/dev/null
  python3 - "$CFG" <<'PY'
import json, sys

current = json.load(open(sys.argv[1]))["mcpServers"]
assert current["ansible-safe"]["env"]["ASM_OBSERVER_SOCKET"] == "/fixture/socket"
assert current["ansible-safe"]["env"]["ASM_ROLLBACK_ORDERS"] == "[]"
assert current["fixture"] == {"command": "unchanged"}
assert "ASM_CHAT_APPROVALS" not in current["ansible-safe"]["env"]
assert "ASM_PHONE_APPROVALS" not in current["ansible-safe"]["env"]
PY
)

install_fixture() (
  dest="$1"
  HERE="$fixture/source"
  DEST="$dest"
  APP="$dest/app"
  VENV="$fixture/runtime"
  MODE=app-only
  ok() { :; }
  die() { printf '%s\n' "$*" >&2; exit 1; }
  source "$fixture/promote.sh"
)

cat > "$fixture/source/server/ansible_safe_mcp.py" <<'PY'
print('{"serverInfo":{"name":"ansible-safe-mcp"}}')
PY
if install_fixture "$fixture/target"; then
  echo "expected smoke check to refuse the copy" >&2
  exit 1
fi
test "$(cat "$fixture/target/app/version")" = old
cat > "$fixture/source/server/ansible_safe_mcp.py" <<'PY'
import json

print(json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': {
    'protocolVersion': '2025-06-18', 'serverInfo': {'name': 'ansible-safe-mcp', 'version': '1.0-fixture'}}}))
PY
install_fixture "$fixture/target"
test -f "$fixture/target/app/server/ansible_safe_mcp.py"
test -f "$fixture/target/app/collections/ansible_collections/rollbacktimer/guard/galaxy.yml"
test ! -e "$fixture/target/app/collections/ansible_collections/mureev"
test "$(cat "$fixture/target"/app.previous.*/version)" = old
mkdir "$fixture/fresh"
install_fixture "$fixture/fresh"
test -f "$fixture/fresh/app/server/ansible_safe_mcp.py"
echo "install app: smoke failure, atomic update and first install passed"
