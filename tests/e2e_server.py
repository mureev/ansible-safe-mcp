#!/usr/bin/env python3
"""End-to-end test of the MCP server over stdio, against a disposable SSH host on 127.0.0.1:2222 with accounts
`look` (no sudo) and `change` (sudo) that accept the key in $ASM_TEST_KEY. Destructive to that host."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
W = "/tmp/asm-e2e"
shutil.rmtree(W, ignore_errors=True)
os.makedirs(W)
LOG = os.path.join(W, "asked.log")
with open(os.path.join(W, "approver.py"), "w") as f:
    f.write(
        'import json,os,sys,time\nr=json.load(sys.stdin)\nopen(%r,"a").write(json.dumps(r)+"\\n")\n'
        "time.sleep(8 if os.path.exists(%r) else 0)\n"
        "sys.exit(1 if os.path.exists(%r) else 0)\n"
        % (LOG, os.path.join(W, "SLOW"), os.path.join(W, "DENY"))
    )
env = dict(
    os.environ,
    ASM_PROJECT=W + "/project",
    ASM_STATE=W + "/state",
    ASM_TEST_SHORT_WINDOWS="1",
    ASM_TEST_PLAN_DELAY="12",
    ASM_APPROVER="%s %s/approver.py" % (sys.executable, W),
)
srv = subprocess.Popen(
    [sys.executable, os.path.join(ROOT, "server", "ansible_safe_mcp.py")],
    env=env,
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    text=True,
)
n = 0
passed = 0


def rpc(method, params=None):
    global n
    n += 1
    srv.stdin.write(
        json.dumps(
            {"jsonrpc": "2.0", "id": n, "method": method, "params": params or {}}
        )
        + "\n"
    )
    srv.stdin.flush()
    while True:
        msg = json.loads(srv.stdout.readline())
        if msg.get("id") == n:
            return msg


def tool(_tool, *, wait_for_result=True, **args):
    r = rpc("tools/call", {"name": _tool, "arguments": args})["result"]
    if _tool in ("apply", "hands") and wait_for_result and not r["isError"]:
        text = r["content"][0]["text"]
        if "Follow it with job(" in text or "follow with job(" in text:
            jid = re.search(r"Job (\w+)", text).group(1)
            return tool("job", id=jid, wait_s=70)
    return r["content"][0]["text"], r["isError"]


def asked():
    return sum(1 for _ in open(LOG)) if os.path.exists(LOG) else 0


def check(label, cond, detail=""):
    global passed
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        print("----\n" + detail + "\n----")
        srv.kill()
        sys.exit(1)
    passed += 1


init = rpc(
    "initialize",
    {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}},
)
check(
    "initialize",
    init["result"]["serverInfo"]["name"] == "ansible-safe-mcp",
    json.dumps(init),
)
names = [t["name"] for t in rpc("tools/list")["result"]["tools"]]
check(
    "9 tools",
    names
    == [
        "hosts",
        "look",
        "backup",
        "playbook",
        "plan",
        "apply",
        "hands",
        "job",
        "status",
    ],
    str(names),
)

t, e = tool(
    "hosts",
    action="add",
    name="box",
    address="127.0.0.1",
    port=2222,
    look_user="look",
    change_user="change",
    key_file=os.environ.get("ASM_TEST_KEY", "/root/.ssh/asm_test"),
    groups=["web"],
)
check(
    "add host: asked once, both accounts work",
    not e
    and asked() == 1
    and "look account: logs in" in t
    and "change account: logs in and can sudo" in t,
    t,
)
check(
    "add host: the look account gets its read allowlist (docker, journals)",
    "look allowlist: installed" in t,
    t,
)
# ---- backup: a copy of paths from the host into the state folder, never asks
with open("/etc/asm-backup-test", "w") as f:
    f.write("backup me\n")
before_asked = asked()
t, e = tool("backup", hosts="box", paths=["/etc/asm-backup-test"], label="t1")
m = re.search(r"saved (\S+files\.tar\.gz)", t)
ok = bool(m) and not e and asked() == before_asked
if ok:
    import tarfile

    ok = (os.stat(m.group(1)).st_mode & 0o777) == 0o600 and (
        os.stat(os.path.dirname(m.group(1))).st_mode & 0o777
    ) == 0o700
    with tarfile.open(m.group(1)) as tf:
        ok = ok and tf.extractfile("etc/asm-backup-test").read() == b"backup me\n"
    ok = ok and "backup me" not in t and "-t1" in m.group(1)
check(
    "backup: linux paths as a 0600 tar.gz in the state folder, no prompt, contents not printed",
    ok,
    t,
)
t, e = tool("backup", hosts="box", paths=["etc/passwd"])
check("backup: refuses a relative path", e and "absolute" in t, t)
t, e = tool("backup", hosts="box", paths=["/etc/../etc/shadow"])
check('backup: refuses ".."', e and "absolute" in t, t)
t, e = tool("backup", hosts="box")
check("backup: Linux needs paths", e and "paths=" in t, t)
t, e = tool("status")
check("backup: in the audit log and status", "backup" in t and "backups: " in t, t)

t, e = tool(
    "hosts",
    action="add",
    name="localhost",
    address="127.0.0.1",
    look_user="a",
    change_user="b",
)
check("refuse a host named localhost", e, t)

t, e = tool("look", hosts="box", read="overview")
check("look overview", not e and "load average" in t, t)
t, e = tool(
    "look", hosts="box", command="echo '{{ 7*7 }}'; id -un; sudo -n true 2>&1 | head -1"
)
check(
    "look command: not templated, runs as look, no sudo",
    "{{ 7*7 }}" in t and "\nlook" in t and "password" in t,
    t,
)
t, e = tool("look", hosts="localhost", read="overview")
check("look refuses localhost", e, t)
t, e = tool(
    "look",
    hosts="box",
    command="sudo -n docker ps -a >/dev/null 2>&1; echo dps=$?; "
    "sudo -n docker ps -a 2>&1 | grep -c 'password is required'; sudo -n docker run --rm x 2>&1 | head -1; "
    "sudo -n journalctl -n 1 2>&1 | head -1; ls -l /etc/sudoers.d/ansible-safe-look",
)
check(
    "look allowlist: docker ps through sudo, but not docker run or journalctl with a pager",
    "\n0\n" in t and t.count("password is required") == 2 and "-r--r-----" in t,
    t,
)

bad = """- hosts: box
  tasks:
    - ansible.builtin.shell: cat ~/.ssh/id_ed25519
      delegate_to: localhost
    - ansible.builtin.copy:
        content: "{{ lookup('pipe', 'id') }}"
        dest: /tmp/x
    - ansible.builtin.copy: {src: /Users/me/.ssh/id_rsa, dest: /tmp/k}
    - ansible.builtin.command: id
      check_mode: false
      vars:
        ansible_connection: local
"""
t, e = tool("playbook", action="write", path="playbooks/bad.yml", content=bad)
check(
    "lint refuses delegate_to, lookup, local src, check_mode:false, connection var",
    all(
        x in t
        for x in (
            "delegate_to",
            "lookups run",
            "reads",
            "check_mode",
            "ansible_connection",
        )
    ),
    t,
)
t, e = tool("plan", playbook="playbooks/bad.yml")
check("plan refuses while lint refuses", e and "Lint refuses" in t, t)
tool("playbook", action="delete", path="playbooks/bad.yml")
t, e = tool("playbook", action="write", path="playbooks/library/x.py", content="x")
check("refuse plugin folders", e, t)

motd = """- hosts: web
  become: true
  gather_facts: false
  vars:
    asm_params:
      message: {type: str, pattern: '^[A-Za-z0-9 .!-]{1,80}$'}
  tasks:
    - name: write the banner
      ansible.builtin.copy:
        dest: /etc/asm-motd
        content: "{{ message }}\\n"
"""
t, e = tool("playbook", action="write", path="playbooks/motd.yml", content=motd)
check(
    "write a clean playbook with params",
    not e and "Lint: clean" in t and "Syntax: ok" in t and "message" in t,
    t,
)
t, e = tool("plan", playbook="playbooks/motd.yml", params={"message": "hello"})
check(
    "plan: shows the diff, not approved yet",
    not e and "+hello" in t and "local approval required" in t and "/etc/asm-motd" in t,
    t,
)
check("plan changed nothing", not os.path.exists("/etc/asm-motd"))
t, e = tool(
    "apply", playbook="playbooks/motd.yml", params={"message": "hello"}, window="30s"
)
check(
    "apply: asks once, confirms",
    not e
    and asked() == 2
    and "CONFIRMED" in t
    and open("/etc/asm-motd").read() == "hello\n",
    t,
)
t, e = tool(
    "apply", playbook="playbooks/motd.yml", params={"message": "world"}, window="30s"
)
check(
    "apply again with a new param value: no question",
    not e
    and asked() == 2
    and "without asking" in t
    and open("/etc/asm-motd").read() == "world\n",
    t,
)
t, e = tool(
    "apply",
    playbook="playbooks/motd.yml",
    params={"message": '{{ lookup("pipe","id") }}'},
)
check("params with braces refused", e, t)
t, e = tool("apply", playbook="playbooks/motd.yml", params={"message": "x", "other": 1})
check("undeclared params refused", e and "not declared" in t, t)
tool(
    "playbook",
    action="write",
    path="playbooks/motd.yml",
    content=motd.replace("write the banner", "write it"),
)
open(os.path.join(W, "DENY"), "w").close()
t, e = tool("apply", playbook="playbooks/motd.yml", params={"message": "denied"})
check(
    "edited playbook asks again; a decline changes nothing",
    asked() == 3
    and "approval not received" in t
    and open("/etc/asm-motd").read() == "world\n",
    t,
)
os.remove(os.path.join(W, "DENY"))

open(os.path.join(W, "SLOW"), "w").close()
t, e = tool(
    "apply",
    playbook="playbooks/motd.yml",
    params={"message": "slow"},
    wait_s=3,
    wait_for_result=False,
)
jid = re.search(r"Job (\w+)", t).group(1)
check(
    "apply answers while the user is still deciding",
    "waiting for the user to approve" in t,
    t,
)
t, e = tool("job", id=jid, wait_s=60)
check(
    "...and the job finishes once approved",
    "CONFIRMED" in t and open("/etc/asm-motd").read() == "slow\n",
    t,
)
os.remove(os.path.join(W, "SLOW"))

failing = """- hosts: box
  become: true
  gather_facts: false
  tasks:
    - ansible.builtin.copy: {dest: /etc/asm-half, content: "half\\n"}
    - ansible.builtin.command: /bin/false
"""
tool("playbook", action="write", path="playbooks/failing.yml", content=failing)
t, e = tool("apply", playbook="playbooks/failing.yml", window="60s")
check(
    "a change that fails halfway is reverted at once",
    "REVERTED" in t and not os.path.exists("/etc/asm-half"),
    t,
)

lockout = """- hosts: box
  become: true
  gather_facts: false
  tasks:
    - name: deny everyone
      ansible.builtin.copy: {dest: /etc/ssh/sshd_config.d/50-lock.conf, content: "DenyUsers change look\\n"}
    - name: reload sshd
      ansible.builtin.command: service ssh reload
"""
tool("playbook", action="write", path="playbooks/lockout.yml", content=lockout)
t0 = time.time()
t, e = tool("apply", playbook="playbooks/lockout.yml", window="20s")
check(
    "lockout: NOT CONFIRMED",
    "NOT CONFIRMED" in t and os.path.exists("/etc/ssh/sshd_config.d/50-lock.conf"),
    t,
)
time.sleep(max(0, 26 - (time.time() - t0)))
check(
    "lockout: the host put itself back",
    not os.path.exists("/etc/ssh/sshd_config.d/50-lock.conf"),
)
t, e = tool("look", hosts="box", read="guard")
check("look guard reports the revert", "reverted" in t and "(timeout)" in t, t)
t, e = tool(
    "hands",
    hosts="box",
    why="Clear a stale lock file",
    steps=["rm -f /etc/asm-stale.lock"],
)
check(
    "hands: refuses to run blind without paths",
    "did not run it" in t and "oneoffs/" in t,
    t,
)
open("/etc/asm-stale.lock", "w").write("x")
t, e = tool(
    "hands",
    hosts="box",
    why="Clear a stale lock file",
    steps=["rm -f /etc/asm-stale.lock"],
    paths=["/etc/asm-stale.lock"],
    window="60s",
)
check(
    "hands: asks, runs guarded, confirms",
    "CONFIRMED" in t and not os.path.exists("/etc/asm-stale.lock"),
    t,
)
t, e = tool(
    "hands",
    hosts="box",
    why="Break and notice",
    steps=["echo broken > /etc/asm-hands", "false"],
    paths=["/etc/asm-hands"],
    window="60s",
)
check(
    "hands: a failing step is undone at once",
    "REVERTED" in t and not os.path.exists("/etc/asm-hands"),
    t,
)
inv = W + "/project/inventory/hosts.yml"
orig = open(inv).read()
open(inv, "w").write(
    orig.replace("asm_kind: linux", "asm_kind: linux\n      ansible_connection: local")
)
t, e = tool("look", hosts="box", read="overview")
check(
    "a hand-added connection variable in the inventory stops everything",
    e and "ansible_connection" in t,
    t,
)
open(inv, "w").write(orig)
t, e = tool("status", hosts="box")
check("status", not e and "approved playbook versions: 6" in t, t)
# ---- a host reached through a jump host
KEY = os.environ.get("ASM_TEST_KEY", "/root/.ssh/asm_test")
t, e = tool(
    "hosts",
    action="add",
    name="jmp",
    address="127.0.0.1",
    port=2222,
    kind="jump",
    look_user="look",
    key_file=KEY,
)
check("jump: add a jump host", not e and "jump account: logs in" in t, t)
t, e = tool(
    "hosts",
    action="add",
    name="behind",
    address="127.0.0.1",
    port=2222,
    look_user="look",
    change_user="change",
    key_file=KEY,
    jump="jmp",
)
check(
    "jump: add a host behind it",
    not e and "change account: logs in and can sudo" in t,
    t,
)
t, e = tool("look", hosts="behind", command="id -un")
check("jump: look through the jump host", "== behind\nlook" in t, t)
behind = """- hosts: behind
  become: true
  gather_facts: false
  tasks:
    - ansible.builtin.copy: {dest: /etc/asm-behind, content: "via jump\\n"}
"""
tool("playbook", action="write", path="playbooks/behind.yml", content=behind)
t, e = tool("apply", playbook="playbooks/behind.yml", window="60s")
check(
    "jump: a guarded change through the jump host, confirmed over a fresh connection",
    "CONFIRMED" in t and open("/etc/asm-behind").read() == "via jump\n",
    t,
)
t, e = tool("apply", playbook="playbooks/behind.yml", limit="jmp")
check("jump: a jump host is never a target", e, t)
inv = W + "/project/inventory/hosts.yml"
orig = open(inv).read()
open(inv, "w").write(orig.replace("-W %h:%p", "-W %h:%p -o ProxyCommand=evil", 1))
t, e = tool("look", hosts="behind", command="id")
check(
    "jump: a hand-edited ProxyCommand stops everything", e and "jump settings" in t, t
)
open(inv, "w").write(orig)

# ---- the macOS path (server-driven guard, no Python on the host), exercised on the Linux test box
t, e = tool(
    "hosts",
    action="add",
    name="macbox",
    address="127.0.0.1",
    port=2222,
    kind="macos",
    look_user="look",
    change_user="change",
    key_file=KEY,
)
check(
    "macos path: add (accounts over plain SSH)",
    not e and "change account: logs in and can sudo" in t,
    t,
)
mac_ok = """- hosts: macbox
  become: true
  gather_facts: false
  tasks:
    - name: write a file
      ansible.builtin.raw: echo mac > /etc/asm-mac
"""
tool("playbook", action="write", path="playbooks/mac-ok.yml", content=mac_ok)
t, e = tool("apply", playbook="playbooks/mac-ok.yml", window="60s")
check("macos path: refuses without paths", e and "paths=" in t, t)
t, e = tool(
    "apply", playbook="playbooks/mac-ok.yml", window="60s", paths=["/etc/asm-mac"]
)
# This Linux fixture cannot supply a launchd receipt. The DSM block below
# exercises successful POSIX delivery and rollback using a Linux timer.
check(
    "macos path: a Linux timer cannot authorize a macOS write",
    "guard arm unverified" in t and not os.path.exists("/etc/asm-mac"),
    t,
)
mac_mod = """- hosts: macbox
  become: true
  gather_facts: false
  tasks:
    - name: a module
      ansible.builtin.copy: {dest: /etc/asm-mac, content: "x"}
"""
tool("playbook", action="write", path="playbooks/mac-mod.yml", content=mac_mod)
t, e = tool(
    "apply", playbook="playbooks/mac-mod.yml", window="60s", paths=["/etc/asm-mac"]
)
check(
    "macos path: refuses tasks that are not raw commands",
    e and "raw commands only" in t and "a module" in t,
    t,
)
t, e = tool("look", hosts="all", read="guard")
mac_part = t.split("== macbox", 1)[-1].split("\n== ", 1)[0]
check(
    "look across kinds: macOS read over plain SSH, not through Ansible",
    "== macbox" in t
    and "state=" in mac_part
    and "UNREACHABLE" not in mac_part
    and "rollbacktimer.guard" not in mac_part,
    t,
)

# ---- checks: scripts in checks/<kind>/, run as root, approved once per version, output masked
t, e = tool(
    "playbook",
    action="write",
    path="checks/linux/whoami.sh",
    content='echo "uid=$(id -u)"\necho "password=hunter2secret token: abcdef12"\n'
    'echo "client 3f2a1b4c-1111-2222-3333-444455556666"\necho "Serial Number: C02XYZ987654"\n',
)
check(
    "checks: a script is written to checks/linux/",
    not e and "Wrote checks/linux/whoami.sh" in t,
    t,
)
t, e = tool(
    "playbook", action="write", path="checks/linux/bad name.sh", content="true\n"
)
check("checks: a bad check path is refused", e, t)
n0 = asked()
t, e = tool("look", hosts="box", check="whoami")
check(
    "checks: first run asks once and runs as root",
    not e and asked() == n0 + 1 and "uid=0" in t,
    t,
)
check(
    "checks: output is masked (password, token, UUID, serial)",
    "hunter2" not in t
    and "abcdef12" not in t
    and "3f2a1b4c" not in t
    and "[UUID:" in t
    and "C02XYZ987654" not in t
    and "****7654" in t,
    t,
)
t, e = tool("look", hosts="box", check="whoami")
check(
    "checks: the same version runs again without asking",
    not e and asked() == n0 + 1 and "uid=0" in t,
    t,
)
tool(
    "playbook",
    action="write",
    path="checks/linux/whoami.sh",
    content='echo "uid=$(id -u) edited"\n',
)
t, e = tool("look", hosts="box", check="whoami")
check("checks: an edited script asks again", asked() == n0 + 2 and "edited" in t, t)
open(os.path.join(W, "DENY"), "w").close()
tool(
    "playbook",
    action="write",
    path="checks/linux/whoami.sh",
    content='echo "uid=$(id -u) declined"\n',
)
t, e = tool("look", hosts="box", check="whoami")
os.remove(os.path.join(W, "DENY"))
check(
    "checks: a declined version does not run",
    "approval not received" in t and "uid=0 declined" not in t,
    t,
)
t, e = tool("look", hosts="box", check="nosuch")
check(
    "checks: a missing check lists the ones there are",
    "whoami" in t and "no check" in t,
    t,
)
t, e = tool("look", hosts="box", check="whoami", read="overview")
check("checks: check and read together are refused", e, t)
t, e = tool("status")
check("checks: status counts check approvals", "approved check versions: 2" in t, t)
t, e = tool("look", hosts="box", command='echo "secret=topsecretvalue"')
check(
    "look command output is masked too",
    "topsecretvalue" not in t and "secret=[REDACTED]" in t,
    t,
)

# ---- RouterOS, against the fake console (rlook/rchange on the same sshd; see tests/fakeros)
if os.path.exists("/usr/local/bin/fakeros"):
    shutil.rmtree("/tmp/fakeros", ignore_errors=True)
    os.makedirs("/tmp/fakeros", mode=0o777)
    os.chmod("/tmp/fakeros", 0o777)
    with open("/tmp/fakeros/config", "w") as f:
        f.write("/ip address add address=192.0.2.1/24 interface=bridge\n")
    os.chmod("/tmp/fakeros/config", 0o666)
    t, e = tool(
        "hosts",
        action="add",
        name="rtr",
        address="127.0.0.1",
        port=2222,
        kind="routeros",
        look_user="rlook",
        change_user="rchange",
        key_file=os.environ.get("ASM_TEST_KEY", "/root/.ssh/asm_test"),
    )
    check(
        "routeros: add host, both accounts", not e and "change account: logs in" in t, t
    )
    t, e = tool("look", hosts="rtr", command="/system identity print")
    check("routeros: look", "name: fake" in t, t)
    tool(
        "playbook",
        action="write",
        path="checks/routeros/ident.rsc",
        content="## identity [raw]\n/system identity print\n## config [raw]\n/export terse\n## users\n/user print\n",
    )
    t, e = tool("look", hosts="rtr", check="ident")
    check(
        "checks: routeros blocks, a missing menu fails only its block, serial masked",
        "### identity\n  name: fake" in t
        and "192.0.2.1/24" in t
        and "not available on this router" in t
        and "FAKE" not in t,
        t,
    )
    t, e = tool("backup", hosts="rtr")
    m = re.search(r"saved (\S+export\.rsc)", t)
    check(
        "backup: routeros /export terse saved",
        not e and m and "192.0.2.1/24" in open(m.group(1)).read(),
        t,
    )
    good = """- hosts: rtr
  gather_facts: false
  tasks:
    - name: add a route
      ansible.builtin.raw: /add /ip route add dst-address=10.9.0.0/16 gateway=192.0.2.2
"""
    tool("playbook", action="write", path="playbooks/rtr-route.yml", content=good)
    t, e = tool("plan", playbook="playbooks/rtr-route.yml")
    check(
        "routeros: plan lists the commands",
        "under Safe Mode" in t and "10.9.0.0/16" in t,
        t,
    )
    t, e = tool(
        "apply",
        playbook="playbooks/rtr-route.yml",
        window="60s",
        checks=["/ping 1.1.1.1 count=1"],
    )
    check(
        "routeros: confirmed under Safe Mode, export diff shown",
        "CONFIRMED" in t
        and "+/ip route add" in t
        and "10.9.0.0" in open("/tmp/fakeros/config").read(),
        t,
    )
    lock = """- hosts: rtr
  gather_facts: false
  tasks:
    - ansible.builtin.raw: /add /ip service set ssh address=10.99.0.0/24
    - ansible.builtin.raw: /lock
"""
    tool("playbook", action="write", path="playbooks/rtr-lock.yml", content=lock)
    t, e = tool("apply", playbook="playbooks/rtr-lock.yml", window="60s")
    cfg = open("/tmp/fakeros/config").read()
    check(
        "routeros: lockout -> fresh login fails -> undone through the held session",
        "REVERTED" in t
        and "10.99.0.0" not in cfg
        and not os.path.exists("/tmp/fakeros/locked"),
        t + "\n" + cfg,
    )
    bad = """- hosts: rtr
  gather_facts: false
  tasks:
    - ansible.builtin.raw: /add /ip dns set servers=9.9.9.9
    - ansible.builtin.raw: /ip dns sett servers=1.1.1.1
"""
    tool("playbook", action="write", path="playbooks/rtr-bad.yml", content=bad)
    t, e = tool("apply", playbook="playbooks/rtr-bad.yml", window="60s")
    check(
        "routeros: a bad command undoes the whole change",
        "REVERTED" in t and "9.9.9.9" not in open("/tmp/fakeros/config").read(),
        t,
    )

# ---- OpenWrt, against a stand-in account (owrt: R=/tmp/fakeowrt, see tests/README.md)
if os.path.exists("/usr/local/bin/owrt-shell"):
    shutil.rmtree("/tmp/fakeowrt", ignore_errors=True)
    os.makedirs("/tmp/fakeowrt/etc/config")
    os.makedirs("/tmp/fakeowrt/tmp")
    os.makedirs("/tmp/fakeowrt/sbin")
    with open("/tmp/fakeowrt/sbin/reload_config", "w") as f:
        f.write('#!/bin/sh\ntouch "$R/tmp/reloaded"\n')
    os.chmod("/tmp/fakeowrt/sbin/reload_config", 0o755)
    with open("/tmp/fakeowrt/etc/config/network", "w") as f:
        f.write("config interface 'lan'\n\toption proto 'static'\n")
    subprocess.run(["chown", "-R", "owrt", "/tmp/fakeowrt"])
    t, e = tool(
        "hosts",
        action="add",
        name="owrt",
        address="127.0.0.1",
        port=2222,
        kind="openwrt",
        look_user="owrt",
        change_user="owrt",
        key_file=os.environ.get("ASM_TEST_KEY", "/root/.ssh/asm_test"),
    )
    check(
        "openwrt: add a one-account host, both checks",
        not e and "can write /etc/config" in t,
        t,
    )
    t, e = tool("look", hosts="owrt", command="uci show")
    check("openwrt: look", "network: config interface 'lan'" in t, t)
    tool(
        "playbook",
        action="write",
        path="checks/openwrt/_lib.sh",
        content="LIBVAR=from-lib\n",
    )
    tool(
        "playbook",
        action="write",
        path="checks/openwrt/net.sh",
        content='echo "lib=$LIBVAR"; echo "wireless.radio0.key=\'wifipass1\'"; id -un\n',
    )
    t, e = tool("look", hosts="owrt", check="net")
    check(
        "checks: openwrt runs sh with _lib prepended, uci secrets hidden",
        "lib=from-lib" in t and "wifipass1" not in t and "owrt" in t,
        t,
    )
    t, e = tool("backup", hosts="owrt")
    m1 = re.search(r"saved (\S+sysupgrade\.tar\.gz)", t)
    m2 = re.search(r"saved (\S+uci-export\.txt) \(\d+ bytes, \d+ lines", t)
    check(
        "backup: openwrt sysupgrade -b and uci export saved",
        not e and m1 and m2 and "package network" in open(m2.group(1)).read(),
        t,
    )
    good = """- hosts: owrt
  gather_facts: false
  tasks:
    - name: add a config
      ansible.builtin.raw: printf 'config asm\\n' > "$R/etc/config/asmtest"
"""
    tool("playbook", action="write", path="playbooks/owrt-good.yml", content=good)
    t, e = tool("plan", playbook="playbooks/owrt-good.yml")
    check(
        "openwrt: plan lists the commands", "on-device guard" in t and "asmtest" in t, t
    )
    t, e = tool("apply", playbook="playbooks/owrt-good.yml", window="60s")
    check(
        "openwrt: confirmed, uci diff shown",
        "CONFIRMED" in t and "+asmtest: config asm" in t,
        t,
    )
    lock = """- hosts: owrt
  gather_facts: false
  tasks:
    - ansible.builtin.raw: touch "$R/etc/config/locked"
"""
    tool("playbook", action="write", path="playbooks/owrt-lock.yml", content=lock)
    t0 = time.time()
    t, e = tool("apply", playbook="playbooks/owrt-lock.yml", window="20s")
    check(
        "openwrt: lockout leaves restore unknown",
        "UNKNOWN" in t
        and "Restore unverified" in t
        and os.path.exists("/tmp/fakeowrt/etc/config/locked"),
        t,
    )
    time.sleep(max(0, 26 - (time.time() - t0)))
    check(
        "openwrt: the device put itself back",
        not os.path.exists("/tmp/fakeowrt/etc/config/locked")
        and os.path.exists("/tmp/fakeowrt/tmp/reloaded"),
    )
    t, e = tool("look", hosts="owrt", read="guard")
    check(
        "openwrt: guard status shows the revert",
        "reverted" in t and "(timeout)" in t,
        t,
    )
    bad = """- hosts: owrt
  gather_facts: false
  tasks:
    - ansible.builtin.raw: echo half > "$R/etc/config/half"
    - ansible.builtin.raw: exit 3
"""
    tool("playbook", action="write", path="playbooks/owrt-bad.yml", content=bad)
    t, e = tool("apply", playbook="playbooks/owrt-bad.yml", window="60s")
    check(
        "openwrt: a failing command undoes the whole change",
        "REVERTED" in t
        and not os.path.exists("/tmp/fakeowrt/etc/config/half")
        and os.path.exists("/tmp/fakeowrt/etc/config/asmtest"),
        t,
    )

# ---- create_look (last: it adds an approval to the count)
subprocess.run(["userdel", "-r", "asmlook2"], capture_output=True)
t, e = tool(
    "hosts",
    action="add",
    name="box2",
    address="127.0.0.1",
    port=2222,
    look_user="asmlook2",
    change_user="change",
    key_file=os.environ.get("ASM_TEST_KEY", "/root/.ssh/asm_test"),
    create_look=True,
)
check(
    "create_look: the server makes the look account, then both accounts work",
    not e and "look account: logs in" in t and "look allowlist: installed" in t,
    t,
)
t, e = tool("look", hosts="box2", command="id; sudo -n true 2>&1 | head -1")
check(
    "create_look: the new account has no groups and no sudo",
    "asmlook2" in t
    and "password" in t
    and "sudo" not in t.split("groups=")[-1].split("\n")[0],
    t,
)
tool("hosts", action="remove", name="box2")

# ---- one shared account: refused on Linux, allowed on Synology DSM (only admins may SSH there)
t, e = tool(
    "hosts",
    action="add",
    name="box3",
    address="127.0.0.1",
    port=2222,
    look_user="change",
    change_user="change",
    key_file=os.environ.get("ASM_TEST_KEY", "/root/.ssh/asm_test"),
)
check(
    "one account for both: refused on plain Linux",
    e and "two different accounts" in t,
    t,
)
open("/etc/synoinfo.conf", "w").write('unique="synology_test"\n')
try:
    t, e = tool(
        "hosts",
        action="add",
        name="box3",
        address="127.0.0.1",
        port=2222,
        look_user="change",
        change_user="change",
        key_file=os.environ.get("ASM_TEST_KEY", "/root/.ssh/asm_test"),
    )
    check(
        "linux on a Synology: told to use kind=synology",
        e and 'kind="synology"' in t,
        t,
    )
    t, e = tool(
        "hosts",
        action="add",
        name="nas",
        address="127.0.0.1",
        port=2222,
        kind="synology",
        look_user="change",
        change_user="change",
        key_file=os.environ.get("ASM_TEST_KEY", "/root/.ssh/asm_test"),
    )
    check(
        "synology: one account for both, with a note in the dialog",
        not e
        and "Added nas" in t
        and "Synology" in open(LOG).read().splitlines()[-1]
        and "change account: logs in and can sudo" in t,
        t,
    )
    t, e = tool("look", hosts="nas", read="overview")
    check(
        "synology: reads over plain SSH",
        not e and "UNREACHABLE" not in t and "Filesystem" in t,
        t,
    )
    nas_ok = """- hosts: nas
  gather_facts: false
  tasks:
    - name: write a file
      ansible.builtin.raw: echo nas > /etc/asm-nas
"""
    tool("playbook", action="write", path="playbooks/nas-ok.yml", content=nas_ok)
    t, e = tool(
        "apply", playbook="playbooks/nas-ok.yml", window="60s", paths=["/etc/asm-nas"]
    )
    check(
        "synology: change confirmed under the guard",
        "CONFIRMED" in t and open("/etc/asm-nas").read() == "nas\n",
        t,
    )
    nas_bad = """- hosts: nas
  gather_facts: false
  tasks:
    - ansible.builtin.raw: echo changed > /etc/asm-nas
    - ansible.builtin.raw: exit 3
"""
    tool("playbook", action="write", path="playbooks/nas-bad.yml", content=nas_bad)
    t, e = tool(
        "apply", playbook="playbooks/nas-bad.yml", window="60s", paths=["/etc/asm-nas"]
    )
    check(
        "synology: a failing command restores the file",
        "REVERTED" in t and open("/etc/asm-nas").read() == "nas\n",
        t,
    )
finally:
    os.remove("/etc/synoinfo.conf")
    tool("hosts", action="remove", name="box3")
    tool("hosts", action="remove", name="nas")

# ---- tags, inventory group_vars in the approved version, rename
tagged = """- hosts: box
  become: true
  gather_facts: false
  tasks:
    - name: always part
      ansible.builtin.copy: {dest: /etc/asm-tag-a, content: "{{ asm_greeting }}\\n"}
    - name: t2 part
      ansible.builtin.copy: {dest: /etc/asm-tag-b, content: "b\\n"}
      tags: [t2]
"""
for f in ("/etc/asm-tag-a", "/etc/asm-tag-b"):
    if os.path.exists(f):
        os.remove(f)
gv = os.path.join(W, "project", "inventory", "group_vars")
os.makedirs(gv, exist_ok=True)
open(gv + "/all.yml", "w").write("asm_greeting: hello\n")
tool("playbook", action="write", path="playbooks/tagged.yml", content=tagged)
t, e = tool("plan", playbook="playbooks/tagged.yml")
check(
    "inventory group_vars: a server setting there is refused",
    e and "asm_greeting" in t,
    t,
)
open(gv + "/all.yml", "w").write("greeting: hello\n")
tagged = tagged.replace("asm_greeting", "greeting")
tool("playbook", action="write", path="playbooks/tagged.yml", content=tagged)
t, e = tool("plan", playbook="playbooks/tagged.yml", tags=["t2"])
check(
    "tags: the plan runs only the tagged tasks",
    not e and "(--tags t2)" in t and "t2 part" in t and "always part" not in t,
    t,
)
n0 = asked()
t, e = tool(
    "apply", playbook="playbooks/tagged.yml", tags=["t2"], window="60s", wait_s=65
)
check(
    "tags: apply arms, runs only t2 tasks, confirms",
    "CONFIRMED" in t
    and os.path.exists("/etc/asm-tag-b")
    and not os.path.exists("/etc/asm-tag-a")
    and asked() == n0 + 1,
    t,
)
t, e = tool("apply", playbook="playbooks/tagged.yml", window="60s", wait_s=65)
check(
    "tags are part of the version: without them it asks again",
    "CONFIRMED" in t
    and asked() == n0 + 2
    and open("/etc/asm-tag-a").read() == "hello\n",
    t,
)
open(gv + "/all.yml", "w").write("greeting: changed\n")
t, e = tool("apply", playbook="playbooks/tagged.yml", window="60s", wait_s=65)
check(
    "a change in inventory group_vars asks again",
    "CONFIRMED" in t
    and asked() == n0 + 3
    and open("/etc/asm-tag-a").read() == "changed\n",
    t,
)
open(gv + "/all.yml", "w").write("ansible_connection: local\n")
t, e = tool("plan", playbook="playbooks/tagged.yml")
check(
    "inventory group_vars: ansible_connection is refused",
    e and "ansible_connection" in t,
    t,
)
shutil.rmtree(gv)
t, e = tool("hosts", action="rename", name="box", new_name="box9")
t2, e2 = tool("hosts", action="list")
check(
    "rename: the host moves, no approval asked",
    not e and "box9" in t2 and "\nbox " not in "\n" + t2 and asked() == n0 + 3,
    t + t2,
)
tool("hosts", action="rename", name="box9", new_name="box")

# ---- approve_also: a folder outside the project that plays read is part of the approved version
also = os.path.join(W, "stacks-x")
os.makedirs(also, exist_ok=True)
open(also + "/compose.yml", "w").write("a: 1\n")
os.makedirs(gv, exist_ok=True)
open(gv + "/all.yml", "w").write("greeting: changed\n")
open(os.path.join(W, "project", "ansible-safe.yml"), "w").write(
    "approve_also: [../stacks-x]\n"
)
n1 = asked()
t, e = tool("apply", playbook="playbooks/tagged.yml", window="60s", wait_s=65)
check(
    "approve_also: naming a folder makes a new version (asks)",
    "CONFIRMED" in t and asked() == n1 + 1,
    t,
)
t, e = tool("apply", playbook="playbooks/tagged.yml", window="60s", wait_s=65)
check(
    "approve_also: unchanged, it does not ask",
    "CONFIRMED" in t and asked() == n1 + 1,
    t,
)
open(also + "/compose.yml", "w").write("a: 2\n")
t, e = tool("apply", playbook="playbooks/tagged.yml", window="60s", wait_s=65)
check(
    "approve_also: a changed file there asks again",
    "CONFIRMED" in t and asked() == n1 + 2,
    t,
)
os.remove(os.path.join(W, "project", "ansible-safe.yml"))
shutil.rmtree(gv)

# ---- a plan that outlasts wait_s becomes a job (the desktop bridge waits ~80 s per call)
slow = """- hosts: box
  gather_facts: false
  tasks:
    - name: take a while
      ansible.builtin.ping:
"""
tool("playbook", action="write", path="playbooks/slow.yml", content=slow)
t, e = tool("plan", playbook="playbooks/slow.yml", wait_s=5)
jid = re.search(r"Job (\w+)", t)
check(
    "slow plan: returns a job id instead of blocking",
    not e and jid and "still running" in t,
    t,
)
t2, e2 = tool("job", action="status", id=jid.group(1) if jid else "x", wait_s=40)
check(
    "slow plan: job status gives the plan when done",
    not e2 and "playbooks/slow.yml on box" in t2,
    t2,
)

# ---- a job whose server is gone is reported as interrupted, not running forever
jdir = os.path.join(W, "state", "jobs", "deadbeef0001")
os.makedirs(jdir, exist_ok=True)
json.dump(
    {
        "id": "deadbeef0001",
        "playbook": "playbooks/x.yml",
        "targets": ["box"],
        "window": 60,
        "version": "v",
        "started": 0,
        "status": "running",
        "asked": False,
        "kind": "linux",
        "pid": 999999,
    },
    open(jdir + "/job.json", "w"),
)
t, e = tool("job", action="status", id="deadbeef0001")
check(
    "job left running by a stopped server: reported as interrupted",
    "INTERRUPTED" in t and "deadline" in t,
    t,
)

lines = open(W + "/state/audit.jsonl").read().splitlines()
ok = True
prev = "0" * 64
for line in lines:
    r = json.loads(line)
    h = r.pop("hash")
    ok = (
        ok
        and r["prev"] == prev
        and hashlib.sha256(json.dumps(r, sort_keys=True).encode()).hexdigest() == h
    )
    prev = h
check("audit log chain verifies (%d entries)" % len(lines), ok)
srv.kill()
print("e2e server: %d passed" % passed)
