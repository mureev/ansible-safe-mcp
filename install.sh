#!/bin/bash
# ansible-safe-mcp installer for macOS and the Claude desktop app.
#   bash install.sh            install or update
#   bash install.sh --app-only update the app copy without editing client configs or closing Claude
#   bash install.sh --check    show what is installed; changes nothing
#   bash install.sh --remove   take out the Claude entry and the installed copy (keeps state, project and venv)
# What it does:
#   1. Makes a venv with ansible-core on a uv-managed Python 3.12 (installing uv with Homebrew if needed). Not
#      Homebrew's or python.org's Python: those are framework builds that run as their own app ("Python.app"), and
#      macOS then wants a separate Local Network permission for it before the server can reach hosts on your LAN.
#      A plain (non-bundle) Python inherits the Claude app's permission, as Node-based servers do.
#   2. Copies server/ and collections/ to ~/.config/claude-mcp/ansible-safe-mcp/app, read-only. Claude runs that
#      copy, never this folder, so nothing that can write here can change what runs.
#   3. Checks the copy answers the MCP handshake.
#   4. Backs up claude_desktop_config.json, then adds or replaces ONLY the ansible-safe entry.
set -euo pipefail
NAME=ansible-safe
HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/.config/claude-mcp/ansible-safe-mcp"
APP="$DEST/app"
VENV="$DEST/venv"
# For each client, explicit settings take precedence over that client's existing settings.
PROJECT_OVERRIDE="${ASM_PROJECT:-}"
PROJECT="$PROJECT_OVERRIDE"
CFG="${CLAUDE_CONFIG:-$HOME/Library/Application Support/Claude/claude_desktop_config.json}"
if [ -z "$PROJECT" ]; then
  PROJECT=$(CFG="$CFG" /usr/bin/python3 -I -c 'import json,os
try: print(json.load(open(os.environ["CFG"]))["mcpServers"]["ansible-safe"]["env"]["ASM_PROJECT"])
except Exception: pass' 2>/dev/null || true)
  PROJECT="${PROJECT:-$HOME/ansible-safe}"
fi
export ASM_MASK_DOMAINS="${ASM_MASK_DOMAINS:-}"
MODE="${1:-install}"; MODE="${MODE#--}"

say() { printf '\033[1m%s\033[0m\n' "$*"; }
ok() { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
die() { printf '\033[31mSTOPPED:\033[0m %s\n' "$*"; exit 1; }

[ "$(uname)" = Darwin ] || die "this installer is for macOS (the server itself runs anywhere: see AGENTS.md)."
if [ -n "${MAC_TERMINAL:-}" ] && [ "$MODE" != check ]; then
  die "install.sh runs from your own Terminal, not through Claude's tools. --check is fine from anywhere."
fi

find_python() {
  for c in /opt/homebrew/bin/python3.13 /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 \
           /opt/homebrew/bin/python3.10 /usr/local/bin/python3.13 /usr/local/bin/python3.12 /usr/local/bin/python3.11 \
           "$(command -v python3 || true)"; do
    [ -n "$c" ] && [ -x "$c" ] && "$c" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
      2>/dev/null && { echo "$c"; return 0; }
  done
  if command -v uv >/dev/null 2>&1; then uv python find '>=3.10' 2>/dev/null && return 0; fi
  return 1
}

claude_running() { [ -z "${SKIP_APP_CONTROL:-}" ] && pgrep -u "$EUID" -x Claude >/dev/null 2>&1; }
quit_claude() {
  claude_running || return 0
  say "Claude is open. It has to be closed while its config is edited."
  read -r -p "  Quit Claude now? It reopens at the end. [Y/n] " a
  [[ "$a" =~ ^[Nn]$ ]] && die "Quit Claude (Cmd+Q) and run this again."
  osascript -e 'quit app "Claude"' >/dev/null 2>&1 || true
  for _ in $(seq 1 90); do claude_running || break; sleep 1; done
  claude_running && die "Claude didn't quit. Quit it with Cmd+Q and run this again."
  ok "Claude closed"
  trap 'open -a Claude >/dev/null 2>&1 && printf "  Claude reopened\n"' EXIT
}
edit_cfg() {  # edit_cfg set|remove: changes ONLY our entry; the file is replaced only after it parses back
  CFG="$CFG" ACTION="$1" NAME="$NAME" APP="$APP" VENV="$VENV" PROJECT="$PROJECT" /usr/bin/python3 -I - <<'PY'
import json, os, tempfile
p, action, name = os.environ["CFG"], os.environ["ACTION"], os.environ["NAME"]
try:
    cfg = json.load(open(p))
except FileNotFoundError:
    cfg = {}
except json.JSONDecodeError as e:
    raise SystemExit(f"  The Claude config isn't valid JSON ({e}); not touching it.")
servers = cfg.setdefault("mcpServers", {})
before = sorted(servers)
if action == "set":
    app, venv = os.environ["APP"], os.environ["VENV"]
    old_env = (servers.get(name) or {}).get("env") or {}
    env = {"ASM_PROJECT": os.environ.get("PROJECT") or old_env.get("ASM_PROJECT")
           or os.path.expanduser("~/ansible-safe"),
           "ASM_COLLECTIONS": f"{app}/collections", "ASM_ANSIBLE_BIN": f"{venv}/bin"}
    for key in ("ASM_OBSERVER_SOCKET", "ASM_ROLLBACK_ORDERS"):
        if key in old_env:
            env[key] = old_env[key]
    masks = os.environ.get("ASM_MASK_DOMAINS") or old_env.get("ASM_MASK_DOMAINS", "")
    if masks:
        env["ASM_MASK_DOMAINS"] = masks
    entry = {"command": f"{venv}/bin/python", "args": ["-I", "-B", f"{app}/server/ansible_safe_mcp.py"], "env": env}
    what = "unchanged" if servers.get(name) == entry else ("replaced" if name in servers else "added")
    servers[name] = entry
else:
    what = "removed" if servers.pop(name, None) is not None else "was not there"
os.makedirs(os.path.dirname(p), exist_ok=True)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix=".cfg-")
with os.fdopen(fd, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
json.load(open(tmp))
os.replace(tmp, p)
after = sorted(json.load(open(p))["mcpServers"])
lost = set(before) - set(after) - {name}
if lost:
    raise SystemExit(f"  Lost entries {sorted(lost)}?! Restore the backup.")
print(f"  \033[32m✓\033[0m {name} entry {what}; servers now: {', '.join(after)}")
PY
}
# OpenAI Codex (CLI and app) reads MCP servers from ~/.codex/config.toml. Added when Codex is there (or ASM_CODEX=1);
# only our own [mcp_servers.ansible-safe] tables are touched, and the file is replaced only after it parses back.
CODEX_CFG="${CODEX_HOME:-$HOME/.codex}/config.toml"
codex_wanted() { [ "${ASM_CODEX:-}" = 1 ] || [ -d "${CODEX_HOME:-$HOME/.codex}" ] || command -v codex >/dev/null 2>&1; }
edit_codex() {  # edit_codex set|remove|status [--check]
  [ "$1" = remove ] && [ ! -f "$CODEX_CFG" ] && return 0
  [ "$1" != set ] || mkdir -p "$(dirname "$CODEX_CFG")"
  CODEX_CFG="$CODEX_CFG" ACTION="$1" CHECK_ONLY="${2:-}" APP="$APP" VENV="$VENV" PROJECT="$PROJECT" \
    PROJECT_OVERRIDE="${PROJECT_OVERRIDE:-}" "$VENV/bin/python" -I - <<'PY'
import json, os, tomllib
p, act = os.environ["CODEX_CFG"], os.environ["ACTION"]
old = open(p).read() if os.path.exists(p) else ""
before = tomllib.loads(old)
if act == "status":
    print("  Codex entry present" if "ansible-safe" in before.get("mcp_servers", {}) else "  no Codex entry")
    raise SystemExit(0)
# A session registration can depend on a trusted launcher, shared state and a longer timeout.
previous = before.get("mcp_servers", {}).get("ansible-safe", {}).get("env", {})
if act == "set" and {"ASM_TASK_SECONDS", "ASM_CHAT_SESSION_SECONDS"}.intersection(previous):
    print("  Codex session configuration unchanged. Installer overrides were skipped for Codex.")
    print("  Manage this entry manually. Use --app-only for app updates and verify the launcher after reconnecting.")
    raise SystemExit(0)
# drop our tables: [mcp_servers.ansible-safe] and [mcp_servers.ansible-safe.<sub>], up to the next other header
out, skip, block = [], False, []
for line in old.splitlines(keepends=True):
    header_line = line.lstrip().startswith("[")
    if header_line:
        # A header-shaped line can be part of a multiline value, including JSON orders.
        try:
            tomllib.loads("".join(block))
        except tomllib.TOMLDecodeError:
            header_line = False
    if header_line:
        block.clear()
        # Parse quoted keys without confusing a literal dot with a nested table.
        header = tomllib.loads(line).get("mcp_servers", {})
        skip = isinstance(header, dict) and "ansible-safe" in header
    block.append(line)
    if not skip and line.strip() != "# ansible-safe-mcp (written by its install.sh)":
        out.append(line)
text = "".join(out).rstrip() + "\n"
if act == "set":
    def q(v):
        return json.dumps(v, ensure_ascii=False).replace(chr(127), r"\u007f")
    project = os.environ.get("PROJECT_OVERRIDE") or previous.get("ASM_PROJECT") or os.environ["PROJECT"]
    env = {"ASM_PROJECT": project, "ASM_COLLECTIONS": os.environ["APP"] + "/collections",
           "ASM_ANSIBLE_BIN": os.environ["VENV"] + "/bin"}
    for key in ("ASM_OBSERVER_SOCKET", "ASM_ROLLBACK_ORDERS"):
        if key in previous:
            env[key] = previous[key]
    masks = os.environ.get("ASM_MASK_DOMAINS") or previous.get("ASM_MASK_DOMAINS")
    if masks:
        env["ASM_MASK_DOMAINS"] = masks
    if os.environ.get("ASM_CHAT_APPROVALS", previous.get("ASM_CHAT_APPROVALS")) == "1":
        env["ASM_CHAT_APPROVALS"] = "1"
    text += ("\n# ansible-safe-mcp (written by its install.sh)\n[mcp_servers.ansible-safe]\n"
             "command = %s\nargs = [\"-I\", \"-B\", %s]\n"
             "startup_timeout_sec = 30\ntool_timeout_sec = 120\n\n[mcp_servers.ansible-safe.env]\n"
             % (q(os.environ["VENV"] + "/bin/python"), q(os.environ["APP"] + "/server/ansible_safe_mcp.py"))
             + "".join("%s = %s\n" % (k, q(v)) for k, v in env.items()))
after = tomllib.loads(text)
if act == "remove" and "ansible-safe" in after.get("mcp_servers", {}):
    raise SystemExit("  Codex config: cannot remove this server layout safely; not written")
lost = set(before) - set(after)
# TOML creates the parent implicitly when the first server is registered.
if act == "remove" and set(before.get("mcp_servers", {})) == {"ansible-safe"}:
    lost.discard("mcp_servers")
lost |= set(before.get("mcp_servers", {})) - set(after.get("mcp_servers", {})) - {"ansible-safe"}
if lost:
    raise SystemExit("  Codex config: would lose %s; not written" % sorted(lost))
if os.environ["CHECK_ONLY"] == "--check":
    raise SystemExit(0)
tmp = p + ".asm-tmp"
with open(tmp, "w") as f:
    f.write(text)
os.chmod(tmp, 0o600)
os.replace(tmp, p)
print("  \033[32m✓\033[0m Codex: ansible-safe entry %s in %s" % ("written" if act == "set" else "removed", p))
PY
}
backup_cfg() {
  mkdir -p "$HOME/.config/claude-mcp/backups"; chmod 700 "$HOME/.config/claude-mcp/backups"
  if [ -f "$CFG" ]; then
    BK="$HOME/.config/claude-mcp/backups/claude_desktop_config.$(date +%Y%m%d-%H%M%S).json"
    cp -p "$CFG" "$BK"; chmod 600 "$BK"; ok "Backed up the Claude config to $BK"
  fi
}

matches_install_copy() {
  test ! -e "$APP/collections/ansible_collections/mureev/confirmed" &&
    cmp -s "$HERE/LICENSE" "$APP/LICENSE" &&
    diff -rq -x '__pycache__' "$HERE/server" "$APP/server" >/dev/null 2>&1 &&
    diff -rq -x '__pycache__' -x tests \
      "$HERE/collections/ansible_collections/rollbacktimer/guard" \
      "$APP/collections/ansible_collections/rollbacktimer/guard" >/dev/null 2>&1
}

if [ "$MODE" = check ]; then
  say "ansible-safe-mcp: what is installed"
  PY="$(find_python || true)"; [ -n "$PY" ] && ok "Python 3.10+: $PY" || warn "no Python 3.10+ (brew install python@3.12)"
  [ -x "$VENV/bin/ansible-playbook" ] && ok "venv: $("$VENV/bin/ansible-playbook" --version | head -1)" \
    || warn "no venv yet at $VENV"
  if [ -d "$APP" ]; then
    if matches_install_copy; then ok "installed copy matches this folder"; else warn "installed copy differs from this folder"; fi
  else warn "not installed ($APP missing)"; fi
  /usr/bin/python3 -I -c 'import json,sys; s=json.load(open(sys.argv[1])).get("mcpServers",{}); print("  \033[32m✓\033[0m Claude entry present" if "ansible-safe" in s else "  \033[33m!\033[0m no Claude entry")' "$CFG" 2>/dev/null || warn "no Claude config"
  if [ -f "$CODEX_CFG" ]; then
    edit_codex status 2>/dev/null || warn "Could not verify the Codex entry"
  else
    ok "no Codex config"
  fi
  ok "project folder: $PROJECT"
  exit 0
fi

if [ "$MODE" = remove ]; then
  if [ -f "$CODEX_CFG" ]; then
    [ -x "$VENV/bin/python" ] || die "Cannot check Codex configuration without the installer runtime."
    edit_codex remove --check
  fi
  quit_claude
  backup_cfg
  edit_cfg remove
  [ -x "$VENV/bin/python" ] && edit_codex remove
  [ -d "$APP" ] && { chmod -R u+w "$APP"; rm -rf "$APP"; ok "removed $APP"; }
  ok "kept: the venv ($VENV), your project ($PROJECT) and the state and audit log (~/.local/state/ansible-safe-mcp)"
  exit 0
fi

[ "$MODE" = install ] || [ "$MODE" = app-only ] || die "usage: bash install.sh [--check|--app-only|--remove]"
say "ansible-safe-mcp: install"
framework() { "$1" -I -c 'import sysconfig,sys; sys.exit(0 if sysconfig.get_config_var("PYTHONFRAMEWORK") else 1)' 2>/dev/null; }
runtime_ok() {
  [ -x "$VENV/bin/python" ] && [ -x "$VENV/bin/ansible-playbook" ] &&
    "$VENV/bin/python" -I -c 'from ansible.release import __version__ as v
import sys
sys.exit(0 if sys.version_info >= (3,10) and (2,17) <= tuple(map(int, v.split(".")[:2])) < (2,24) else 1)' 2>/dev/null
}
if [ "$MODE" = app-only ]; then
  runtime_ok || die "--app-only requires an existing supported Ansible runtime; run a full install to repair it"
else
  mkdir -p "$DEST"; chmod 700 "$DEST"
  UV="$(command -v uv || true)"
  for c in /opt/homebrew/bin/uv /usr/local/bin/uv "$HOME/.local/bin/uv" "$HOME/.cargo/bin/uv"; do
    [ -z "$UV" ] && [ -x "$c" ] && UV="$c"
  done
  if [ -z "$UV" ] && command -v brew >/dev/null 2>&1; then
    say "Installing uv (a Python manager) with Homebrew"; brew install uv >/dev/null && UV="$(command -v uv)"
  fi
  if [ -x "$VENV/bin/python" ] && framework "$VENV/bin/python" && [ -n "$UV" ]; then
    warn "the old venv runs on a framework Python (Python.app); replacing it"
    rm -rf "$VENV"
  fi
  if [ ! -x "$VENV/bin/python" ]; then
    if [ -n "$UV" ]; then
      "$UV" python install 3.12 >/dev/null 2>&1 || true
      "$UV" venv -q --python 3.12 --python-preference only-managed "$VENV" || die "uv could not make the venv"
    else
      PY="$(find_python)" || die "needs uv (brew install uv) or Python 3.10+."
      "$PY" -m venv "$VENV"
    fi
    ok "venv created at $VENV"
  fi
  if ! runtime_ok; then
    if [ -n "$UV" ]; then "$UV" pip install -q --python "$VENV/bin/python" "ansible-core>=2.17,<2.24"
    else "$VENV/bin/python" -m pip install -q "ansible-core>=2.17,<2.24"; fi
    runtime_ok || die "could not prepare a supported Ansible runtime"
  fi
  if codex_wanted && ! "$VENV/bin/python" -I -c 'import tomllib' 2>/dev/null; then
    die "Codex configuration requires Python 3.11 or newer; use a supported runtime and retry"
  fi
fi
framework "$VENV/bin/python" && warn "this Python is a framework build: allow \"Python\" in System Settings > Privacy & Security > Local Network"
ok "Python: $("$VENV/bin/python" -c 'import platform,sys; print(platform.python_version(), sys.base_prefix)')"
ansible_version=$("$VENV/bin/ansible-playbook" --version) || die "ansible-playbook failed its version check"
ok "${ansible_version%%$'\n'*}"

stage=$(mktemp -d "$DEST/.app-stage.XXXXXXXX")
new_app="$DEST/.app-new.${stage##*.}"
trap 'chmod -R u+w "$new_app" 2>/dev/null || true; rm -rf "$new_app" "$stage"' EXIT
mkdir "$new_app"
cp -R "$HERE/server" "$HERE/LICENSE" "$new_app/"
mkdir -p "$new_app/collections/ansible_collections/rollbacktimer"
cp -R "$HERE/collections/ansible_collections/rollbacktimer/guard" \
  "$new_app/collections/ansible_collections/rollbacktimer/"
find "$new_app" -name '__pycache__' -prune -exec rm -rf {} +
rm -rf "$new_app/collections/ansible_collections/rollbacktimer/guard/tests"
chmod -R a-w "$new_app"

reply="$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"install"}}}' \
  | ASM_PROJECT="$stage/project" ASM_STATE="$stage/state" ASM_COLLECTIONS="$new_app/collections" \
    ASM_ANSIBLE_BIN="$VENV/bin" "$VENV/bin/python" -I -B "$new_app/server/ansible_safe_mcp.py" 2>&1 | head -1)"
if ! "$VENV/bin/python" -I -c '
import json, sys

response = json.loads(sys.argv[1])
result = response["result"]
info = result["serverInfo"]
assert response["jsonrpc"] == "2.0" and response["id"] == 1
assert result["protocolVersion"] == "2025-06-18"
assert info["name"] == "ansible-safe-mcp" and isinstance(info["version"], str) and info["version"]
' "$reply" 2>/dev/null; then
  die "the server did not return a valid MCP handshake: $reply"
fi
ok "the server answers the MCP handshake"

previous="$DEST/app.previous.${stage##*.}"
"$VENV/bin/python" -I - "$new_app" "$APP" "$previous" <<'PY'
import ctypes
import os
import sys

staged, active, previous = sys.argv[1:]
if not os.path.lexists(active):
    os.rename(staged, active)
    sys.exit(0)

rename_swap = ctypes.CDLL(None, use_errno=True).renamex_np
rename_swap.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
rename_swap.restype = ctypes.c_int

def exchange():
    if rename_swap(os.fsencode(staged), os.fsencode(active), 2) != 0:  # Darwin RENAME_SWAP
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))

exchange()
try:
    os.rename(staged, previous)
except OSError:
    exchange()
    raise
PY
ok "installed a read-only copy at $APP"
[ ! -d "$previous" ] || ok "previous app retained at $previous"
rm -rf "$stage"
trap - EXIT

if [ "$MODE" = app-only ]; then
  ok "client configs are unchanged; reconnect the MCP server to load this copy"
  exit 0
fi

quit_claude
backup_cfg
edit_cfg set
if codex_wanted; then
  [ -f "$CODEX_CFG" ] && { cp -p "$CODEX_CFG" "$HOME/.config/claude-mcp/backups/codex-config.$(date +%Y%m%d-%H%M%S).toml"; }
  edit_codex set || warn "Codex config not changed (see above)"
fi
cat <<EOF

$(say "Next:")
  - Each host needs two accounts with your SSH key (from your ssh-agent): one that can only read (no sudo, not in
    the docker group), one with passwordless sudo. Then ask Claude to add the host: it shows you the host key first.
  - macOS asks before a new program may reach your local network: the first time the server connects to a host on
    your LAN, allow "Python" (or turn it on in System Settings > Privacy & Security > Local Network). Until then
    LAN hosts fail with "No route to host".
  - Your playbooks live in $PROJECT (a git repo; every change Claude writes is a commit).
  - If you use mac-terminal-mcp, add ~/.local/state/ansible-safe-mcp to its deny_paths (policy.local.json) and
    reinstall it, so a sandboxed shell can't touch this server's state.
  - Everything is logged to ~/.local/state/ansible-safe-mcp/audit.jsonl.
EOF
