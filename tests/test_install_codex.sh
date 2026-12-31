#!/usr/bin/env bash
# install.sh's Codex step: writes only its own [mcp_servers.ansible-safe] tables, keeps everything else, removes them
# again. Needs Python 3.11+ (tomllib) as "python3".
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"; t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
mkdir -p "$t/venv/bin"; ln -s "$(command -v python3)" "$t/venv/bin/python"
cat > "$t/config.toml" <<'TOML'
model = "gpt-5-codex"

[mcp_servers.github]
command = "gh-mcp"

# ansible-safe-mcp (written by its install.sh)
[mcp_servers.ansible-safe]
command = "/old/python"

[mcp_servers.ansible-safe.env]
ASM_PROJECT = "/old"
ASM_MASK_DOMAINS = "old.example"
ASM_OBSERVER_SOCKET = ""
ASM_ROLLBACK_ORDERS = '''[
  ["web","playbooks/example.yml",["second.service","first.service"]]
]'''
ASM_PHONE_APPROVALS = "1"
ASM_CHAT_APPROVALS = "1"

[profiles.fast]
model = "o4"
TOML
ok() { echo "PASS $*"; }; bad() { echo "FAIL $*"; exit 1; }
eval "$(sed -n '/^CODEX_CFG=/,/^backup_cfg() {/p' "$here/install.sh" | sed '$d')"
CODEX_CFG="$t/config.toml" APP=/app VENV="$t/venv" PROJECT='/Users/x/my "repo"/ansible'
PROJECT_OVERRIDE=""
unset ASM_MASK_DOMAINS ASM_PHONE_APPROVALS ASM_CHAT_APPROVALS
edit_codex set >/dev/null
python3 - "$t/config.toml" <<'PY' || bad "set: existing settings"
import sys, tomllib
d = tomllib.load(open(sys.argv[1], "rb"))
env = d["mcp_servers"]["ansible-safe"]["env"]
assert env["ASM_OBSERVER_SOCKET"] == ""
assert env["ASM_ROLLBACK_ORDERS"] == '[\n  ["web","playbooks/example.yml",["second.service","first.service"]]\n]'
assert env["ASM_PROJECT"] == "/old" and env["ASM_MASK_DOMAINS"] == "old.example", env
assert env["ASM_CHAT_APPROVALS"] == "1" and "ASM_PHONE_APPROVALS" not in env, env
PY
ok "update without overrides keeps the Codex project and mask"

PROJECT_OVERRIDE="$PROJECT"
export ASM_MASK_DOMAINS=example.org
export ASM_CHAT_APPROVALS=0
edit_codex set >/dev/null
python3 - "$t/config.toml" <<'PY' || bad "set: content"
import sys, tomllib
d = tomllib.load(open(sys.argv[1], "rb"))
e = d["mcp_servers"]["ansible-safe"]
assert e["command"].endswith("/venv/bin/python") and e["args"][-1] == "/app/server/ansible_safe_mcp.py", e
assert e["env"]["ASM_PROJECT"] == '/Users/x/my "repo"/ansible' and e["env"]["ASM_MASK_DOMAINS"] == "example.org"
assert e["tool_timeout_sec"] == 120
assert "ASM_PHONE_APPROVALS" not in e["env"] and "ASM_CHAT_APPROVALS" not in e["env"]
assert d["model"] == "gpt-5-codex" and d["mcp_servers"]["github"]["command"] == "gh-mcp" and d["profiles"]["fast"]
PY
ok "set: our entry written, the rest kept"
[ "$(grep -c '^\[mcp_servers.ansible-safe\]' "$t/config.toml")" = 1 ] && ok "set: one entry, the old one replaced" || bad "duplicate entry"
edit_codex remove >/dev/null
grep -q 'ansible-safe' "$t/config.toml" && bad "remove left something" || ok "remove: our tables gone"
grep -q 'gh-mcp' "$t/config.toml" && grep -q 'profiles.fast' "$t/config.toml" && ok "remove: the rest kept" || bad "remove lost other tables"
PROJECT_OVERRIDE=""
unset ASM_MASK_DOMAINS
edit_codex set >/dev/null
python3 - "$t/config.toml" <<'PY' || bad "set: defaults"
import sys, tomllib
d = tomllib.load(open(sys.argv[1], "rb"))
env = d["mcp_servers"]["ansible-safe"]["env"]
assert "ASM_OBSERVER_SOCKET" not in env and "ASM_ROLLBACK_ORDERS" not in env
assert env["ASM_PROJECT"] == '/Users/x/my "repo"/ansible' and "ASM_MASK_DOMAINS" not in env, env
PY
ok "new entry uses the installer fallback project"

for session_key in ASM_TASK_SECONDS ASM_CHAT_SESSION_SECONDS; do
for seconds in 3600 ""; do
    cat > "$CODEX_CFG" <<TOML
[mcp_servers."ansible-safe"]
command = "/opt/trusted-launcher"
tool_timeout_sec = 3900
[mcp_servers."ansible-safe".env]
$session_key = "$seconds"
ASM_STATE = "/protected/state"
ASM_PROJECT = "/reviewed/project"
ASM_OBSERVER_SOCKET = "/protected/observer.sock"
ASM_CHAT_APPROVALS = "1"
[mcp_servers.other]
command = "other"
TOML
    cp "$CODEX_CFG" "$t/session.toml"
    edit_codex status | grep -q 'Codex entry present' || bad "missed quoted Codex entry"
    PROJECT_OVERRIDE=/changed ASM_CHAT_APPROVALS=0 edit_codex set > "$t/message"
    grep -q 'overrides were skipped' "$t/message" || bad "silent session skip"
    cmp "$CODEX_CFG" "$t/session.toml" || bad "rewrote manual session"
    edit_codex remove >/dev/null
    edit_codex status | grep -q 'no Codex entry' || bad "session removal failed"
    grep -q 'mcp_servers.other' "$CODEX_CFG" || bad "removed unrelated entry"
done
done
ok "manual sessions survive updates and support explicit removal"

printf '%s\n' 'model = "fixture"' > "$CODEX_CFG"
edit_codex set >/dev/null
cp "$CODEX_CFG" "$t/sole.toml"
edit_codex remove --check >/dev/null
cmp "$CODEX_CFG" "$t/sole.toml" || bad "preflight changed the configuration"
edit_codex remove >/dev/null
edit_codex remove >/dev/null
python3 - "$CODEX_CFG" <<'CHECK' || bad "remove: only server"
import sys, tomllib
with open(sys.argv[1], "rb") as config:
    assert tomllib.load(config) == {"model": "fixture"}
CHECK
ok "removing the only server twice preserves unrelated settings"

printf '%s\n' "[mcp_servers.'ansible-safe']" 'command = "fixture"' > "$CODEX_CFG"
edit_codex remove >/dev/null
grep -q 'ansible-safe' "$CODEX_CFG" && bad "literal quoted server remains" || ok "literal quoted server removed"

printf '%s\n' 'mcp_servers = { ansible-safe = { command = "fixture" } }' > "$CODEX_CFG"
cp "$CODEX_CFG" "$t/inline.toml"
if edit_codex remove --check >/dev/null 2>&1; then bad "unsupported preflight passed"; fi
if edit_codex remove >/dev/null 2>&1; then bad "false success removing inline server"; fi
cmp "$CODEX_CFG" "$t/inline.toml" || bad "unsupported inline configuration changed"

eval "$(sed -n '/^matches_install_copy() {/,/^}/p' "$here/install.sh")"
HERE="$t/source" APP="$t/installed"
mkdir -p "$HERE/server/__pycache__" "$HERE/collections/ansible_collections/rollbacktimer/guard/tests" "$APP/server" "$APP/collections/ansible_collections/rollbacktimer/guard"
printf 'test license\n' > "$HERE/LICENSE"
printf 'test entry point\n' > "$HERE/server/main.py"
printf 'test collection module\n' > "$HERE/collections/ansible_collections/rollbacktimer/guard/module.py"
touch "$HERE/server/__pycache__/main.pyc" "$HERE/collections/ansible_collections/rollbacktimer/guard/tests/test_module.py"
cp "$HERE/LICENSE" "$APP/LICENSE"
cp "$HERE/server/main.py" "$APP/server/main.py"
cp "$HERE/collections/ansible_collections/rollbacktimer/guard/module.py" "$APP/collections/ansible_collections/rollbacktimer/guard/module.py"
matches_install_copy || bad "check: omitted cache and tests reported as drift"
ok "check ignores the excluded cache and collection tests"
mkdir -p "$APP/collections/ansible_collections/mureev/confirmed"
matches_install_copy && bad "check: old collection reported as a matching install"
rmdir "$APP/collections/ansible_collections/mureev/confirmed"
ok "check detects an obsolete installed collection"
printf 'changed collection module\n' > "$APP/collections/ansible_collections/rollbacktimer/guard/module.py"
matches_install_copy && bad "check: changed collection module not detected"
ok "check detects changed installed content"
echo "install codex: all passed"
