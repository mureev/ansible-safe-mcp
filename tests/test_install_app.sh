#!/usr/bin/env bash
set -euo pipefail
[ "$(uname)" = Darwin ] || exit 0
here="$(cd "$(dirname "$0")/.." && pwd)"
fixture="$(mktemp -d)"
trap 'chmod -R u+w "$fixture"; rm -rf "$fixture"' EXIT
mkdir -p "$fixture/source/server" "$fixture/source/collections" "$fixture/target/app" "$fixture/runtime/bin"
ln -s "$(command -v python3)" "$fixture/runtime/bin/python"
printf 'old\n' > "$fixture/target/app/version"
chmod -R a-w "$fixture/target/app"
touch "$fixture/source/LICENSE"
sed -n '/^stage=\$(mktemp/,/^quit_claude$/{ /^quit_claude$/d; p; }' "$here/install.sh" > "$fixture/promote.sh"
test -s "$fixture/promote.sh"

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

echo 'print("failed smoke")' > "$fixture/source/server/ansible_safe_mcp.py"
if install_fixture "$fixture/target"; then
  echo "expected smoke check to refuse the copy" >&2
  exit 1
fi
test "$(cat "$fixture/target/app/version")" = old
cat > "$fixture/source/server/ansible_safe_mcp.py" <<'PY'
print('{"serverInfo":{"name":"ansible-safe-mcp"}}')
PY
install_fixture "$fixture/target"
test -f "$fixture/target/app/server/ansible_safe_mcp.py"
test "$(cat "$fixture/target"/app.previous.*/version)" = old
mkdir "$fixture/fresh"
install_fixture "$fixture/fresh"
test -f "$fixture/fresh/app/server/ansible_safe_mcp.py"
echo "install app: smoke failure, atomic update and first install passed"
