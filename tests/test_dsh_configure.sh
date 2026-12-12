#!/bin/bash
# configure.sh must install the deciding bundle outside the checkout and point DSH at that copy.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
APP="$TMP/app"
DSH="$TMP/dsh"

mkdir -p "$APP/app/server" "$APP/venv/bin" "$TMP/project"
: > "$APP/app/server/ansible_safe_mcp.py"
printf '#!/bin/sh\nexit 0\n' > "$APP/venv/bin/python"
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
grep -q "installRoot: $APP_REAL/bundle" "$APP/bundle/cordis.patch.yml" || {
  echo "the plugin is not bound to the installed bundle" >&2; exit 1
}
grep -q "ASM_APPROVER: .*$APP_REAL/bridge/dsh_approver.py" "$APP/bundle/cordis.patch.yml" || {
  echo "the patch does not run the installed bridge" >&2; exit 1
}
grep -q "ASM_DSH_APPROVAL_SOCK: $DSH/ansible-safe-approval.sock" "$APP/bundle/cordis.patch.yml" || {
  echo "the patch has the wrong socket" >&2; exit 1
}
grep -q "ASM_MASK_DOMAINS: example.org" "$APP/bundle/cordis.patch.yml" || {
  echo "the patch lost ASM_MASK_DOMAINS" >&2; exit 1
}
if grep -q '__[A-Z]*__' "$APP/bundle/cordis.patch.yml"; then
  echo "the generated patch still has a placeholder" >&2; exit 1
fi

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
