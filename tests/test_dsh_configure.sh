#!/bin/bash
# configure.sh must install the deciding bundle outside the checkout and point DSH at that copy.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
APP="$TMP/app & tools | #1's"
DSH="$TMP/dsh"

mkdir -p "$APP/app/server" "$APP/venv/bin" "$TMP/project"
: > "$APP/app/server/ansible_safe_mcp.py"
printf '#!/bin/sh\nexec python3 "$@"\n' > "$APP/venv/bin/python"
chmod +x "$APP/venv/bin/python"

checkout_patch="$ROOT/clients/dsh/cordis.patch.yml"
if [ -f "$checkout_patch" ]; then before="$(shasum -a 256 "$checkout_patch")"; else before=""; fi
ASM_APP="$APP" ASM_VENV="$APP/venv" ASM_PROJECT="$TMP/project" DSH_HOME="$DSH" \
  ASM_MASK_DOMAINS=example.org bash "$ROOT/clients/dsh/configure.sh" >/dev/null 2>"$TMP/err"
if [ -f "$checkout_patch" ]; then after="$(shasum -a 256 "$checkout_patch")"; else after=""; fi
[ "$before" = "$after" ] || { echo "configure.sh wrote into the checkout" >&2; exit 1; }

for file in index.js package.json cordis.patch.yml locale/en.json locale/ru.json icon.svg; do
  test -f "$APP/bundle/$file" || { echo "missing installed bundle file: $file" >&2; exit 1; }
done
test -f "$APP/bridge/dsh_approver.py" || { echo "bridge not installed" >&2; exit 1; }
APP_REAL="$(cd "$APP" && pwd -P)"
python3 - "$APP_REAL" "$DSH" <<'PYTHON'
import shlex
import sys
import yaml

app, dsh = sys.argv[1:]
with open(app + '/bundle/cordis.patch.yml') as source:
    client, plugin = yaml.safe_load(source)[0]['insert']
assert plugin['config']['installRoot'] == app + '/bundle'
assert client['config']['command'] == app + '/venv/bin/python'
assert client['config']['args'][-1] == app + '/app/server/ansible_safe_mcp.py'
env = client['config']['env']
assert shlex.split(env['ASM_APPROVER'])[1:] == ['-I', '-B', app + '/bridge/dsh_approver.py']
assert env['ASM_DSH_APPROVAL_SOCK'] == dsh + '/ansible-safe-approval.sock'
assert env['ASM_MASK_DOMAINS'] == 'example.org'
PYTHON
if grep -q '__[A-Z]*__' "$APP/bundle/cordis.patch.yml"; then
  echo "the generated patch still has a placeholder" >&2; exit 1
fi

configure_again() {
  ASM_APP="$APP" ASM_VENV="$APP/venv" ASM_PROJECT="$TMP/project" DSH_HOME="$DSH" \
    bash "$ROOT/clients/dsh/configure.sh" >/dev/null
}
patch="$APP/bundle/cordis.patch.yml"
unset ASM_MASK_DOMAINS
cp "$patch" "$TMP/original"
configure_again
cmp "$TMP/original" "$patch"

# Older installations used a plain YAML scalar for this setting.
sed 's/"example.org"/example.org/' "$TMP/original" > "$patch"
configure_again
cmp "$TMP/original" "$patch"
# Existing readers must retain the previous file while the new patch takes its place.
ln "$patch" "$TMP/open-copy"
ASM_MASK_DOMAINS=example.net configure_again
cmp "$TMP/original" "$TMP/open-copy"
grep -q 'ASM_MASK_DOMAINS: "example.net"' "$patch"
ASM_MASK_DOMAINS='' configure_again
if grep -q 'ASM_MASK_DOMAINS' "$patch"; then
  echo "explicitly empty mask was ignored" >&2; exit 1
fi

printf 'invalid: [\n' > "$patch"
cp "$patch" "$TMP/broken"
if configure_again 2>"$TMP/err"; then
  echo "replaced an unreadable patch without knowing its mask" >&2; exit 1
fi
cmp "$TMP/broken" "$patch"
test -z "$(find "$APP/bundle" -name '.cordis.patch.*' -print)"
ASM_MASK_DOMAINS=example.org configure_again
cmp "$TMP/original" "$patch"

if ASM_APP="$APP" ASM_VENV="$APP/venv" ASM_PROJECT="$TMP/project" DSH_HOME="$DSH" \
     ASM_DSH_BUNDLE="$ROOT/clients/dsh" bash "$ROOT/clients/dsh/configure.sh" >/dev/null 2>&1; then
  echo "configure.sh accepted a bundle inside the checkout" >&2; exit 1
fi
if ASM_APP="$APP" ASM_VENV="$APP/venv" ASM_PROJECT="$TMP/project" DSH_HOME="$DSH" \
     ASM_DSH_BUNDLE="$ROOT" bash "$ROOT/clients/dsh/configure.sh" >/dev/null 2>&1; then
  echo "configure.sh accepted a bundle above the checkout" >&2; exit 1
fi
if ASM_APP="$APP" ASM_VENV="$APP/venv" ASM_PROJECT="$TMP/project" DSH_HOME="$DSH" \
     ASM_DSH_BUNDLE="$ROOT/bundle" bash "$ROOT/clients/dsh/configure.sh" >/dev/null 2>&1; then
  echo "configure.sh accepted a bundle inside the checkout root" >&2; exit 1
fi
if ASM_APP="$APP" ASM_VENV="$APP/venv" ASM_PROJECT="$TMP/project" DSH_HOME="$DSH" \
     ASM_DSH_BUNDLE="$TMP/missing/parent/bundle" bash "$ROOT/clients/dsh/configure.sh" >/dev/null 2>&1; then
  echo "configure.sh accepted a missing parent" >&2; exit 1
fi

echo "dsh configure: all passed"
