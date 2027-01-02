# -*- coding: utf-8 -*-
# Copyright (c) 2026 Constantine Mureev
# MIT License (see LICENSE)
"""Shared code for the rollbacktimer.guard modules.

The real work happens in GUARD_SH, a POSIX sh script installed on the host. For ordinary snapshots the
revert runs from a timer long after Ansible has gone, possibly after a reboot, and must need nothing but the host.
"""

from __future__ import annotations

import fcntl
import os
import re
import tempfile

DEFAULT_DIR = (
    "/var/db/ansible-confirmed"
    if os.uname().sysname == "Darwin"
    else "/var/lib/ansible-confirmed"
)
MIN_WINDOW = 5
MAX_WINDOW = 24 * 3600

GUARD_SH = r"""#!/bin/sh
# ansible-confirmed guard (rollbacktimer.guard collection). Commit-confirmed for Linux hosts:
#   guard.sh arm ID SECONDS REQDIR   snapshot what REQDIR lists, start a revert timer ON THIS HOST
#   guard.sh confirm [ID]            keep the change: stop the timer, drop the snapshot
#   guard.sh revert WHY [ID]         put the snapshot back now (the timer runs: revert timeout)
#   guard.sh extend SECONDS [ID]     move the matching change's deadline to SECONDS from now
#   guard.sh boot                    after a reboot: finish a revert or recover the active deadline
#   guard.sh status
# Output is key=value lines. State lives in $D; the files a non-root reader may see are 0644.
# shellcheck disable=SC2046  # "set -- $(cat armed)" splits "ID DEADLINE" on purpose; ids are [A-Za-z0-9_.-]
D=${ANSIBLE_CONFIRMED_DIR:-/var/lib/ansible-confirmed}
UNIT=ansible-confirmed-revert
PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH
umask 077

now() { date +%s; }
iso() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$1" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "$1"; }
stamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }
log() { echo "$(stamp) $*" >> "$D/guard.log"; logger -t ansible-confirmed "$*" 2>/dev/null; }
note() { echo "$*" > "$D/last"; chmod 644 "$D/last"; }
last_out() { [ -f "$D/last" ] && echo "last=$(cat "$D/last")"; return 0; }
has_systemd() { [ -d /run/systemd/system ] && command -v systemd-run >/dev/null 2>&1; }
is_darwin() { [ "$(uname)" = Darwin ]; }
LABEL=io.github.mureev.confirmed
PLIST=/Library/LaunchDaemons/$LABEL.plist
key() { echo "$1" | sed 's|/|_|g'; }
backend() { cat "$D/backend" 2>/dev/null; }

lock_state() {
  if ! command -v flock >/dev/null 2>&1; then
    echo "error=flock is required for state changes on systemd hosts"
    return 8
  fi
  (umask 077; : >> "$D/.lock") && chmod 600 "$D/.lock" || return 8
  exec 9>> "$D/.lock"
  flock -x 9 || { echo "error=could not lock the guard state"; return 8; }
}

write_plist() {
  cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>/bin/sh</string><string>$D/guard.sh</string><string>watch</string></array>
  <key>EnvironmentVariables</key><dict><key>ANSIBLE_CONFIRMED_DIR</key><string>$D</string></dict>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
  chown root:wheel "$PLIST" 2>/dev/null; chmod 644 "$PLIST"
}

# launchd: a daemon that sleeps until the deadline in $D/armed (rereading it, so extend works) and then reverts.
# RunAtLoad also starts it at boot, so a reboot inside the window still reverts.
watch() {
  while :; do
    # A replacement watcher can start before extend publishes its deadline.
    if pending=$(pending_extension); then
      if ! kill -0 "${pending##*.}" 2>/dev/null; then
        read -r watch_id watch_deadline < "$pending" || continue
        revert timeout "$watch_id"; break
      fi
      sleep 1; continue
    fi
    [ -e "$D/armed" ] || break
    read -r watch_id watch_deadline < "$D/armed" || continue
    left=$(( watch_deadline - $(now) ))
    if [ "$left" -le 0 ]; then revert timeout "$watch_id"; break; fi
    [ "$left" -gt 5 ] && left=5
    sleep "$left"
  done
  rm -f "$PLIST"
}

schedule() {
  secs=$1
  timer_id=$2
  if [ "$(backend)" = launchd ]; then
    launchctl bootout "system/$LABEL" 2>/dev/null
    write_plist
    launchctl bootstrap system "$PLIST" 2>/dev/null || launchctl load -w "$PLIST" 2>/dev/null || return 1
    sleep 1
    launchctl print "system/$LABEL" >/dev/null 2>&1 || launchctl list "$LABEL" >/dev/null 2>&1
  elif [ "$(backend)" = systemd ]; then
    systemctl stop "$UNIT.timer" "$UNIT.service" 2>/dev/null
    systemctl reset-failed "$UNIT.timer" "$UNIT.service" 2>/dev/null
    # Avoid inheriting a coalescing interval longer than the rollback window.
    systemd-run --quiet --unit="$UNIT" --timer-property=AccuracySec=1s --on-active="$secs" \
      --description="ansible-confirmed: revert an unconfirmed change" /bin/sh "$D/guard.sh" revert timeout "$timer_id" 9>&- || return 1
    systemctl is-active --quiet "$UNIT.timer"
  else
    # Detached from the SSH session: own session, no inherited descriptors, HUP ignored.
    rm -f "${D:?}/timer.pid"
    nohup setsid /bin/sh -c 'trap "" HUP; echo $$ > "$1/timer.pid"; sleep "$2"; exec /bin/sh "$1/guard.sh" revert timeout "$3"' \
      sh "$D" "$secs" "$timer_id" </dev/null >/dev/null 2>&1 &
    i=0
    while [ ! -s "$D/timer.pid" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
    [ -s "$D/timer.pid" ] || return 1
    chmod 644 "$D/timer.pid"
    [ -d "/proc/$(cat "$D/timer.pid")" ]
  fi
}

unschedule() {
  if [ "$(backend)" = launchd ]; then
    rm -f "$PLIST"
    launchctl bootout "system/$LABEL" 2>/dev/null || launchctl remove "$LABEL" 2>/dev/null
  elif [ "$(backend)" = systemd ]; then
    systemctl stop "$UNIT.timer" 2>/dev/null
    systemctl reset-failed "$UNIT.timer" "$UNIT.service" 2>/dev/null
  elif [ -s "$D/timer.pid" ]; then
    p=$(cat "$D/timer.pid")
    kill -TERM -- "-$p" 2>/dev/null || kill -TERM "$p" 2>/dev/null
  fi
  rm -f "${D:?}/timer.pid"
}

timer_alive() {
  if [ "$(backend)" = launchd ]; then
    launchctl print "system/$LABEL" >/dev/null 2>&1 && echo yes || echo no
  elif [ "$(backend)" = systemd ]; then systemctl is-active --quiet "$UNIT.timer" && echo yes || echo no
  elif [ -s "$D/timer.pid" ] && [ -d "/proc/$(cat "$D/timer.pid")" ]; then echo yes
  else echo no; fi
}

write_slice() { printf 'ansibleconfirmed-%s.slice\n' "$1"; }
write_cgroup() { printf '/sys/fs/cgroup/ansibleconfirmed.slice/%s\n' "$(write_slice "$1")"; }
fenced() { [ -f "$D/snap/req/fence" ] && [ "$(cat "$D/snap/req/fence")" = 1 ]; }

# Commands join the job slice before checking its phase under the state lock.
# A scope started while a restore is draining the slice can never start a write.
run_scoped() {
  worker_id=$1; shift
  case "$worker_id" in ''|*[!A-Za-z0-9]*) return 2;; esac
  exec systemd-run --quiet --scope --slice="$(write_slice "$worker_id")" --property=TimeoutStopSec=15s \
    /bin/sh "$D/guard.sh" run-armed "$worker_id" "$@"
}

run_armed() {
  worker_id=$1; shift
  case "$worker_id" in ''|*[!A-Za-z0-9]*) return 2;; esac
  if ! grep -qF "0::/ansibleconfirmed.slice/$(write_slice "$worker_id")/" /proc/self/cgroup; then
    echo "guarded command did not enter the expected slice" >&2; return 8
  fi
  if [ ! -f "$D/armed" ] || ! fenced; then
    echo "guarded command requires a matching armed job" >&2; return 8
  fi
  read -r active_id active_deadline < "$D/armed"
  if [ "$active_id" != "$worker_id" ] || [ "$(now)" -ge "$active_deadline" ]; then
    echo "the guarded job is unavailable or its deadline has passed" >&2; return 8
  fi
  flock -u 9 || return 8
  exec 9>&-
  exec setpriv --reuid="${SUDO_UID:-0}" --regid="${SUDO_GID:-0}" --init-groups --reset-env -- /bin/sh -c "$1"
}

stop_writers() {
  fenced || return 0
  worker_group=$(write_cgroup "$1")
  [ -d "$worker_group" ] || return 0
  systemctl stop "$(write_slice "$1")" || return 1
  [ ! -d "$worker_group" ] || grep -qx 'populated 0' "$worker_group/cgroup.events"
}

# Boot recovery setup and rollback reload the whole manager. Do not pick up
# another operator's pending unit edits while preparing a new change.
manager_clean() {
  (
    export LC_ALL=C
    loaded() {
      systemctl list-units --all --plain --full --no-legend --no-pager 2>&1
    }
    before=$(loaded) || exit 1
    units=$(systemctl show --no-pager --all --property=Id,NeedDaemonReload '*' 2>&1) || exit 1
    after=$(loaded) || exit 1
    # Compare identities rather than counts or descriptions. Keep the lists
    # on stdin so a large manager cannot exceed the argument length limit.
    printf '%s\n\n%s\n\n%s\n' "$before" "$units" "$after" | awk '
      BEGIN { RS=""; FS="\n" }
      function listing(    i, name) {
        for (i=1; i<=NF; i++) {
          name=$i
          sub(/[[:space:]].*$/, "", name)
          if (name !~ /[.][a-z]+$/ || listed[name]++) exit 1
        }
      }
      NR == 1 { listing(); next }
      $1 ~ /^Id=/ || $1 ~ /^NeedDaemonReload=/ {
        if (done || NF != 2) exit 1
        if ($1 == "NeedDaemonReload=no") id=$2
        else if ($2 == "NeedDaemonReload=no") id=$1
        else exit 1
        if (id !~ /^Id=.+/ || seen[substr(id,4)]++) exit 1
        next
      }
      {
        if (done++) exit 1
        for (name in seen) if (!(name in listed)) exit 1
        for (name in listed) {
          if (!(name in seen)) exit 1
          delete listed[name]
        }
        listing()
      }
      END {
        if (!done || !("init.scope" in seen) || !("system.slice" in seen) || !("-.mount" in seen)) exit 1
        for (name in listed) if (!(name in seen)) exit 1
        for (name in seen) if (!(name in listed)) exit 1
      }
    '
  )
}

install_boot_unit() {
  boot_unit=/etc/systemd/system/ansible-confirmed-boot.service
  boot_tmp=$(mktemp "$boot_unit.XXXXXX") || return 1
  if ! cat > "$boot_tmp" <<EOF
[Unit]
Description=ansible-confirmed: revert a change a reboot left unconfirmed
ConditionPathExists=|$D/armed
ConditionPathExists=|$D/confirming
ConditionPathExists=|$D/committed
ConditionPathExists=|$D/reverting
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/bin/sh $D/guard.sh boot

[Install]
WantedBy=multi-user.target
EOF
  then
    rm -f "$boot_tmp"; return 1
  fi
  if ! cmp -s "$boot_tmp" "$boot_unit" && ! { chmod 644 "$boot_tmp" && mv -f "$boot_tmp" "$boot_unit"; }; then
    rm -f "$boot_tmp"; return 1
  fi
  rm -f "$boot_tmp"
  systemctl daemon-reload || return 1
  if [ "$(systemctl is-enabled ansible-confirmed-boot.service)" != enabled ]; then
    systemctl enable --quiet ansible-confirmed-boot.service || return 1
  fi
  [ "$(systemctl is-enabled ansible-confirmed-boot.service)" = enabled ]
}

# BSD tar refuses extraction through symbolic links, including macOS's /var and /tmp aliases.
# A symlink at the final path is safe to archive as a link.
darwin_snapshot_path_supported() {
  ancestor=$1
  while [ "${ancestor%/}" != "$ancestor" ]; do ancestor=${ancestor%/}; done
  if [ "$ancestor" != "$1" ] && [ -L "$ancestor" ]; then return 1; fi
  while [ "${ancestor%/*}" != "$ancestor" ]; do
    ancestor=${ancestor%/*}
    [ ! -L "${ancestor:-/}" ] || return 1
  done
  return 0
}

pending_extension() {
  for transition in "$D"/extending.*; do
    if [ -f "$transition" ]; then echo "$transition"; return 0; fi
  done
  return 1
}

# Keep the witness private until link(2) publishes the file. The writer is
# already inside the job slice, so a stalled stdin never holds the state lock.
create_file() {
  /usr/bin/python3 -I -S -c '
import hashlib, os, stat, sys, time
from pathlib import Path

state, phase, job = sys.argv[1:]
snap = Path(state) / "snap"
witness = snap / "witness"
limit = 65536

def require(ok):
    if not ok:
        raise ValueError("invalid creation evidence")

def verify(data):
    require(0 < len(data) <= limit and hashlib.sha256(data).hexdigest() == pin)

def trusted_directory(directory):
    fd = os.open("/", os.O_DIRECTORY)
    for part in directory.parts[1:]:
        require(part != "..")
        child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        os.close(fd)
        fd = child
        info = os.fstat(fd)
        require(info.st_uid == 0 and not info.st_mode & 0o022)
    return fd

def active():
    current, deadline = (Path(state) / "armed").read_text().split()
    require(job == current and time.time() < int(deadline))

def transition():
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        info = None
    if phase == "prepare":
        require(info is None and os.fstat(parent).st_dev == snap.stat().st_dev)
        require(hashlib.sha256((Path(state) / "guard.sh").read_bytes()).hexdigest() == script)
    elif phase == "create":
        active()
        data = sys.stdin.buffer.read(limit + 1)
        verify(data)
        with witness.open("xb") as out:
            out.write(data)
            out.flush()
            os.fchown(out.fileno(), 0, 0)
            os.fchmod(out.fileno(), 0o644)
            os.fsync(out.fileno())
        os.fsync(snapshot)
        active()
        os.link(witness, name, dst_dir_fd=parent, follow_symlinks=False)
        os.fsync(parent)
    elif phase == "revert" and info is None:
        os.fsync(parent)
    else:
        require(info is not None and stat.S_ISREG(info.st_mode))
        require(os.path.samestat(info, witness.lstat()) and info.st_nlink == 2)
        require(info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o644)
        with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent), "rb") as src:
            require(os.path.samestat(info, os.fstat(src.fileno())))
            verify(src.read(limit + 1))
        if phase == "revert":
            os.unlink(name, dir_fd=parent)
            os.fsync(parent)

try:
    snapshot = trusted_directory(snap)
    script, pin, path = (snap / "req/create").read_text().split(" ", 2)
    require(path.startswith("/") and not path.startswith("//") and path == str(Path(path)))
    parent = trusted_directory(Path(path).parent)
    name = Path(path).name
    transition()
except (OSError, ValueError) as exc:
    sys.exit("create guard failed: " + type(exc).__name__)
' "$D" "$1" "$2"
}

create() {
  case "$1" in ""|*[!A-Za-z0-9]*) return 2;; esac
  fenced && grep -qF "0::/ansibleconfirmed.slice/$(write_slice "$1")/" /proc/self/cgroup || return 8
  [ -f "$D/snap/req/create" ] && sync -f "$D" && create_file create "$1" || return 7
  echo "state=created"; echo "id=$1"
}

arm() {
  id=$1; secs=$2; req=$3
  case "$secs" in ''|*[!0-9]*) echo "error=arm needs a number of seconds"; return 2;; esac
  case "$id" in ''|*[!A-Za-z0-9_.-]*) echo "error=bad id"; return 2;; esac
  if [ -e "$D/committed" ] && ! finish_confirmation; then
    rm -rf "$req"; return 7
  fi
  if [ -e "$D/armed" ] || [ -e "$D/reverting" ] || [ -e "$D/confirming" ] || pending_extension >/dev/null; then
    echo "error=another change is armed or completing here ($(cat "$D/armed" "$D/reverting" "$D/confirming" 2>/dev/null)); resolve it first"
    rm -rf "$req"; return 3
  fi
  if has_systemd && ! manager_clean; then
    echo "error=pending or unreadable systemd unit changes, nothing armed"
    rm -rf "$req"; return 5
  fi
  rm -rf "${D:?}/snap"; mkdir -p "${D:?}/snap"
  mv "$req" "$D/snap/req" || { echo "error=request missing"; return 2; }
  paths_file="$D/snap/req/paths"
  if [ -f "$D/snap/req/create" ]; then
    if [ -e "$paths_file" ] || ! fenced || ! create_file prepare "$id"; then
      echo "error=cannot prepare a guarded file creation"; rm -rf "${D:?}/snap"; return 4
    fi
    paths_file=/dev/null
  elif [ ! -f "$paths_file" ]; then
    echo "error=missing path request"; return 4
  fi
  : > "$D/snap/present"; : > "$D/snap/absent"
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    if is_darwin && ! darwin_snapshot_path_supported "$p"; then
      echo "error=snapshot path has a symbolic-link parent: $p; use its physical path"
      rm -rf "${D:?}/snap"; return 4
    fi
    if [ -e "$p" ] || [ -L "$p" ]; then
      echo "${p#/}" >> "$D/snap/present"
      if [ -d "$p" ] && [ ! -L "$p" ]; then find "$p" > "$D/snap/tree.$(key "$p")"; fi
    else
      echo "$p" >> "$D/snap/absent"
    fi
  done < "$paths_file"
  if [ -s "$D/snap/present" ]; then
    if ! tar -C / -cpf "$D/snap/files.tar" -T "$D/snap/present" 2> "$D/snap/tar.err"; then
      echo "error=snapshot failed: $(head -c 300 "$D/snap/tar.err" | tr '\n' ' ')"; rm -rf "${D:?}/snap"; return 4
    fi
  fi
  if [ "$(cat "$D/snap/req/firewall" 2>/dev/null)" = 1 ] && ! is_darwin; then
    if command -v nft >/dev/null 2>&1 && nft list ruleset > "$D/snap/fw.nft" 2>/dev/null; then :
    elif command -v iptables-save >/dev/null 2>&1 && iptables-save > "$D/snap/fw.v4" 2>/dev/null; then
      command -v ip6tables-save >/dev/null 2>&1 && ip6tables-save > "$D/snap/fw.v6" 2>/dev/null
    else
      echo "error=firewall snapshot requested but neither nft nor iptables-save works here"; rm -rf "${D:?}/snap"; return 4
    fi
  fi
  if fenced; then
    case "$id" in ''|*[!A-Za-z0-9]*) rm -rf "${D:?}/snap"; echo "error=fenced jobs need an alphanumeric id"; return 5;; esac
    if ! has_systemd || [ ! -f /sys/fs/cgroup/cgroup.controllers ] || ! command -v setpriv >/dev/null; then
      rm -rf "${D:?}/snap"
      echo "error=fenced jobs require systemd, cgroup v2 and setpriv"; return 5
    fi
  fi
  if is_darwin; then echo launchd > "$D/backend"
  elif has_systemd; then echo systemd > "$D/backend"; else echo detached > "$D/backend"; fi
  chmod 644 "$D/backend"
  if [ "$(backend)" = systemd ] && ! { manager_clean && install_boot_unit; }; then
    rm -rf "${D:?}/snap"
    echo "error=could not enable boot recovery, nothing armed"; return 5
  fi
  deadline=$(( $(now) + secs ))
  echo "$id $deadline" > "$D/armed"; chmod 644 "$D/armed"
  if ! schedule "$secs" "$id"; then
    rm -f "${D:?}/armed"; rm -rf "${D:?}/snap"; echo "error=could not start the revert timer, nothing armed"; return 5
  fi
  log "armed $id for ${secs}s"
  echo "state=armed"; echo "id=$id"; echo "deadline=$deadline"; echo "deadline_iso=$(iso "$deadline")"
  echo "backend=$(backend)"; echo "timer_alive=$(timer_alive)"
}

# A systemd job is committed once the locked transition renames its marker. Flush the marker and
# receipt before removing anything that would otherwise be needed to recover an interrupted confirm.
finish_confirmation() {
  if ! read -r committed_id _ < "$D/committed" || [ -z "$committed_id" ]; then
    echo "error=the committed change marker could not be read"; return 7
  fi
  receipt=$(mktemp "$D/.last.XXXXXX") || { echo "error=could not create the confirmation receipt"; return 7; }
  if ! { printf 'confirmed %s %s \n' "$(stamp)" "$committed_id" > "$receipt" &&
         chmod 644 "$receipt" && mv -f "$receipt" "$D/last"; }; then
    rm -f "$receipt"; echo "error=could not write the confirmation receipt"; return 7
  fi
  if ! { sync -f "$D" 2>/dev/null || sync; }; then
    echo "error=could not flush the confirmation state"; return 7
  fi
  unschedule
  if ! { rm -rf "${D:?}/snap" && rm -f "${D:?}/committed"; }; then
    echo "error=could not finish cleaning up the committed change"; return 7
  fi
  log "confirmed $committed_id"
  return 0
}

expired_transition() {
  expired_id=$1
  # A delayed timer may race us. An idle reply alone is not a restore receipt.
  if revert "$2" "$expired_id" && read -r outcome _ restored_id reason < "$D/last" &&
     [ "$outcome" = reverted ] && [ "$restored_id" = "$expired_id" ] && [ "$reason" = "($2)" ]; then
    echo "error=change $expired_id was already reverted after the deadline"; return 6
  fi
  echo "error=the deadline passed and the restore could not be verified"; return 7
}

confirm() {
  want=$1
  if [ -e "$D/committed" ]; then
    read -r id _ < "$D/committed" || return 7
    if [ -n "$want" ] && [ "$want" != "$id" ]; then
      echo "error=the committed change is $id, not $want"; return 3
    fi
    finish_confirmation || return $?
    echo "state=confirmed"; echo "id=$id"; last_out; return 0
  fi
  if ! mv "$D/armed" "$D/confirming" 2>/dev/null; then
    if pending_extension >/dev/null; then
      echo "error=an extension is active or interrupted; check the host"; return 5
    fi
    if [ -e "$D/reverting" ]; then echo "error=too late: the host is reverting this change"; return 5; fi
    if [ -e "$D/confirming" ]; then
      echo "error=confirmation in progress or interrupted; inspect the host before recovery"; return 5
    fi
    if [ -n "$want" ] && grep -q "^reverted .* $want " "$D/last" 2>/dev/null; then
      echo "error=change $want was already reverted: $(cat "$D/last")"; return 6
    fi
    echo "state=idle"; last_out; return 0
  fi
  set -- $(cat "$D/confirming"); id=$1; confirm_deadline=$2
  if [ -n "$want" ] && [ "$want" != "$id" ]; then
    mv "$D/confirming" "$D/armed"; echo "error=the armed change is $id, not $want"; return 3
  fi
  if ! [ "$(now)" -lt "$confirm_deadline" ]; then
    mv "$D/confirming" "$D/armed" || return 7
    expired_transition "$id" expired-confirmation; return $?
  fi
  if ! stop_writers "$id"; then
    mv "$D/confirming" "$D/armed"
    echo "error=guarded writers could not be stopped for confirmation"; return 7
  fi
  if [ ! -f "$D/snap/req/paths" ] && ! create_file confirm "$id"; then
    mv "$D/confirming" "$D/armed" || return 7
    echo "error=missing or conflicting file evidence"; return 7
  fi
  # Stopping the writer slice can consume the rest of the window while the timer waits.
  confirm_backend=$(backend)
  if ! [ "$(now)" -lt "$confirm_deadline" ]; then
    mv "$D/confirming" "$D/armed" || return 7
    expired_transition "$id" expired-confirmation; return $?
  fi
  if [ "$confirm_backend" = systemd ]; then
    if ! mv "$D/confirming" "$D/committed"; then
      echo "error=could not commit change $id; the snapshot is still recoverable"; return 7
    fi
    finish_confirmation || return $?
  else
    unschedule
    if ! [ "$(now)" -lt "$confirm_deadline" ]; then
      mv "$D/confirming" "$D/armed" || return 7
      expired_transition "$id" expired-confirmation; return $?
    fi
    rm -rf "${D:?}/snap" "${D:?}/confirming"
    log "confirmed $id"; note "confirmed $(stamp) $id "
  fi
  echo "state=confirmed"; echo "id=$id"; last_out
}

revert() {
  why=${1:-manual}; want=$2
  if [ -e "$D/committed" ]; then
    finish_confirmation || return $?
    echo "state=idle"; last_out; return 0
  fi
  if [ -e "$D/armed" ]; then
    current="$D/armed"
  elif current=$(pending_extension); then
    owner=${current##*.}
    case "$owner" in ''|*[!0-9]*) echo "error=invalid extension owner"; return 7;; esac
    if kill -0 "$owner" 2>/dev/null; then
      echo "error=extension still in progress"; return 7
    fi
  elif [ -e "$D/confirming" ]; then
    # Only systemd transitions share a lock. Never steal a live confirmation.
    if [ "$(backend)" != systemd ]; then
      echo "error=confirmation unresolved; inspect the guard and snapshot on the host"; return 7
    fi
    current="$D/confirming"
  elif [ "$(backend)" = systemd ] && [ -e "$D/reverting" ]; then
    current="$D/reverting"
  else
    echo "state=idle"; last_out; return 0
  fi
  id=$(cut -d' ' -f1 "$current")
  if [ -n "$want" ] && [ "$id" != "$want" ]; then
    echo "error=the pending change is $id, not $want"; return 3
  fi
  if [ "$current" != "$D/reverting" ] && ! mv "$current" "$D/reverting"; then
    echo "error=could not begin restore of $id"; return 7
  fi
  [ "$why" = timeout ] || unschedule
  if ! stop_writers "$id"; then
    note "revert-failed $(stamp) $id ($why): guarded writers have not stopped "
    echo "state=revert-failed"; echo "id=$id"; last_out; return 7
  fi
  if [ ! -f "$D/snap/present" ] || [ ! -f "$D/snap/absent" ] || [ ! -f "$D/snap/req/services" ]; then
    note "revert-failed $(stamp) $id ($why): snapshot metadata missing "
    echo "state=revert-failed"; echo "id=$id"; last_out; return 7
  fi
  if [ -s "$D/snap/present" ] && [ ! -f "$D/snap/files.tar" ]; then
    note "revert-failed $(stamp) $id ($why): snapshot archive missing "
    echo "state=revert-failed"; echo "id=$id"; last_out; return 7
  fi
  if [ ! -f "$D/snap/req/paths" ] && ! create_file revert "$id"; then
    note "revert-failed $(stamp) $id ($why): file conflict, snapshot retained "
    echo "state=revert-failed"; echo "id=$id"; last_out; return 7
  fi
  fail=0
  while IFS= read -r p; do
    if [ -n "$p" ]; then rm -rf -- "$p" || fail=1; fi
  done < "${D:?}/snap/absent"
  for t in "$D"/snap/tree.*; do
    [ -e "$t" ] || continue
    root=$(head -n 1 "$t")
    [ -e "$root" ] || [ -L "$root" ] || continue
    if ! find "$root" -depth > "$D/snap/current-tree"; then fail=1; continue; fi
    while IFS= read -r f; do
      grep -qxF -- "$f" "$t" || rm -rf -- "$f" || fail=1
    done < "$D/snap/current-tree"
  done
  if [ -s "$D/snap/present" ]; then tar -C / -xpf "$D/snap/files.tar" || fail=1; fi
  if is_darwin && [ "$(cat "$D/snap/req/firewall" 2>/dev/null)" = 1 ]; then pfctl -f /etc/pf.conf >/dev/null 2>&1 || fail=1; fi
  if [ -f "$D/snap/fw.nft" ]; then { echo "flush ruleset"; cat "$D/snap/fw.nft"; } | nft -f - || fail=1; fi
  if [ -f "$D/snap/fw.v4" ]; then iptables-restore < "$D/snap/fw.v4" || fail=1; fi
  if [ -f "$D/snap/fw.v6" ]; then ip6tables-restore < "$D/snap/fw.v6" || fail=1; fi
  if has_systemd; then systemctl daemon-reload || fail=1; fi
  while IFS= read -r s; do
    [ -n "$s" ] || continue
    # a service named "just in case" (ssh vs sshd) may not exist here: skip it, don't fail the revert
    if is_darwin; then
      launchctl print "system/$s" >/dev/null 2>&1 || continue
      launchctl kickstart -k "system/$s" || fail=1
    elif has_systemd; then
      systemctl cat "$s" >/dev/null 2>&1 || continue
      systemctl try-reload-or-restart "$s" || fail=1
    elif [ ! -x "/etc/init.d/$s" ] && ! { command -v rc-service >/dev/null 2>&1 && rc-service -e "$s"; }; then continue
    elif command -v service >/dev/null 2>&1; then
      service "$s" reload >/dev/null 2>&1 || service "$s" restart >/dev/null 2>&1 || fail=1
    elif [ -x "/etc/init.d/$s" ]; then "/etc/init.d/$s" reload || "/etc/init.d/$s" restart || fail=1
    else fail=1; fi
  done < "$D/snap/req/services"
  if [ "$fail" = 1 ]; then
    log "revert of $id ($why) had errors; snapshot kept in $D/snap"
    note "revert-failed $(stamp) $id ($why): snapshot kept in $D/snap "
    echo "state=revert-failed"; echo "id=$id"; last_out; return 7
  fi
  if ! rm -f "${D:?}/reverting"; then
    echo "state=revert-failed"; echo "id=$id"; echo "error=could not clear the restore marker"; return 7
  fi
  rm -rf "${D:?}/snap" "${D:?}/timer.pid"
  if [ "$why" = timeout ] && is_darwin; then rm -f "$PLIST"; fi
  log "reverted $id ($why)"; note "reverted $(stamp) $id ($why) "
  echo "state=reverted"; echo "id=$id"; last_out
}

extend() {
  secs=$1; want=$2
  case "$secs" in ''|*[!0-9]*) echo "error=extend needs a number of seconds"; return 2;; esac
  [ -e "$D/armed" ] || { echo "error=nothing is armed"; return 3; }
  set -- $(cat "$D/armed"); id=$1
  if [ -n "$want" ] && [ "$want" != "$id" ]; then
    echo "error=the armed change is $id, not $want"; return 3
  fi
  started=$(now)
  if ! [ "$started" -lt "$2" ]; then
    expired_transition "$id" expired-extension; return $?
  fi
  # With no state lock, identify the process holding the transition so
  # recovery can distinguish a stopped extension from a live one.
  claim="$D/confirming"
  if [ "$(backend)" != systemd ]; then claim="$D/extending.$$"; fi
  # Never recreate armed from a stale read after a timeout won the rename.
  if ! mv "$D/armed" "$claim" 2>/dev/null; then
    echo "error=the armed change moved during extension; check the host"; return 7
  fi
  if ! read -r active_id active_deadline < "$claim" ||
     [ "$active_id" != "$id" ] || [ "$active_deadline" != "$2" ]; then
    mv "$claim" "$D/armed" || return 7
    echo "error=the armed change moved during extension; check the host"; return 7
  fi
  unschedule
  started=$(now)
  if ! [ "$started" -lt "$active_deadline" ]; then
    mv "$claim" "$D/armed" || return 7
    expired_transition "$id" expired-extension; return $?
  fi
  deadline=$(( started + secs ))
  if ! (echo "$id $deadline" > "$D/extension" && chmod 644 "$D/extension" &&
        mv "$D/extension" "$claim"); then
    mv "$claim" "$D/armed" || return 7
    revert extend-write-failed "$id"; return 7
  fi
  if ! schedule "$secs" "$id"; then
    mv "$claim" "$D/armed" || return 7
    if revert extend-no-timer "$id"; then
      echo "error=could not restart the timer; restored the rollback snapshot"
    else
      echo "error=could not restart the timer or restore the snapshot; check the host"
    fi
    return 5
  fi
  # Publish only once the scheduler has acknowledged the new timer.
  mv "$claim" "$D/armed" || return 7
  if ! [ "$(now)" -lt "$deadline" ]; then
    expired_transition "$id" expired-extension; return $?
  fi
  log "extended $id to ${secs}s"
  echo "state=armed"; echo "id=$id"; echo "deadline=$deadline"; echo "deadline_iso=$(iso "$deadline")"
}

boot() {
  if [ -e "$D/committed" ]; then finish_confirmation; return $?; fi
  if [ -e "$D/reverting" ] || pending_extension >/dev/null || { [ "$(backend)" = systemd ] && [ -e "$D/confirming" ]; }; then
    revert reboot-resume; return $?
  fi
  [ -e "$D/armed" ] || return 0
  set -- $(cat "$D/armed"); left=$(( $2 - $(now) ))
  if [ "$left" -le 0 ]; then revert reboot
  else schedule "$left" "$1" && log "timer restarted after a reboot: ${left}s left" || revert reboot-no-timer; fi
}

status() {
  if [ -e "$D/armed" ]; then
    set -- $(cat "$D/armed")
    echo "state=armed"; echo "id=$1"; echo "deadline=$2"; echo "deadline_iso=$(iso "$2")"
    echo "remaining=$(( $2 - $(now) ))"; echo "backend=$(backend)"; echo "timer_alive=$(timer_alive)"
  elif [ -e "$D/reverting" ]; then
    echo "state=reverting"; echo "id=$(cut -d' ' -f1 "$D/reverting")"
  elif [ -e "$D/committed" ]; then
    echo "state=confirmed"; echo "id=$(cut -d' ' -f1 "$D/committed")"
  elif pending=$(pending_extension); then
    echo "state=extending"; echo "id=$(cut -d' ' -f1 "$pending")"
  elif [ -e "$D/confirming" ]; then
    echo "state=confirming"; echo "id=$(cut -d' ' -f1 "$D/confirming")"
  else echo "state=idle"; fi
  last_out
}

mkdir -p "$D"; chmod 755 "$D"
cmd=$1; shift 2>/dev/null
# systemd timer callbacks and concurrent SSH sessions share the same snapshot.
# Holding the host-local lock for the transition keeps that snapshot and its timer together.
case "$cmd" in
  arm|confirm|revert|extend|boot) if has_systemd; then lock_state || exit $?; fi ;;
  run-armed) has_systemd && lock_state || exit 8 ;;
esac
case "$cmd" in
  create) create "$1" ;;
  arm) arm "$1" "$2" "$3" ;;
  confirm) confirm "$1" ;;
  revert) revert "$1" "$2" ;;
  extend) extend "$1" "$2" ;;
  boot) boot ;;
  watch) watch ;;
  status) status ;;
  run-scoped) run_scoped "$@" ;;
  run-armed) run_armed "$@" ;;
  *) echo "error=usage: arm ID SECONDS REQDIR | confirm [ID] | revert WHY [ID] | extend SECONDS [ID] | boot | status"; exit 2 ;;
esac
"""

_WINDOW_RE = re.compile(r"^\s*(\d+)\s*([smh]?)\s*$")


def parse_window(value):
    """'10m', '90s', '1h', 600 -> seconds."""
    if isinstance(value, int):
        secs = value
    else:
        m = _WINDOW_RE.match(str(value))
        if not m:
            raise ValueError("window must look like 600, 90s, 10m or 1h")
        secs = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]
    if not MIN_WINDOW <= secs <= MAX_WINDOW:
        raise ValueError(
            "window must be between %ds and %ds" % (MIN_WINDOW, MAX_WINDOW)
        )
    return secs


def parse_output(out):
    data = {}
    for line in out.splitlines():
        k, sep, v = line.partition("=")
        if sep and k and k.replace("_", "").isalnum():
            data[k] = v
    for k in ("deadline", "remaining"):
        if k in data and re.fullmatch(r"[+-]?[0-9]{1,20}", data[k]):
            data[k] = int(data[k])
    if "timer_alive" in data:
        data["timer_alive"] = data["timer_alive"] == "yes"
    return data


def install(module, state_dir):
    """Write guard.sh into state_dir if it is missing or different. Returns its path."""
    os.makedirs(state_dir, mode=0o755, exist_ok=True)
    os.chmod(state_dir, 0o755)
    try:
        with open(os.path.join(state_dir, ".lock"), "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return _install_locked(module, state_dir)
    except (OSError, UnicodeError) as exc:
        raise RuntimeError(
            "Read installed guard failed (%s)" % type(exc).__name__
        ) from None


def _install_locked(module, state_dir):
    path = os.path.join(state_dir, "guard.sh")
    try:
        with open(path) as f:
            same = f.read() == GUARD_SH
    except FileNotFoundError:
        same = False
    if not same:
        if any(
            name in ("armed", "confirming", "reverting", "committed")
            or name.startswith("extending.")
            for name in os.listdir(state_dir)
        ):
            module.fail_json(
                msg="Resolve the active change with its original guard before upgrading"
            )
        fd, tmp = tempfile.mkstemp(prefix=".guard.", dir=state_dir)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(GUARD_SH)
            os.chmod(tmp, 0o700)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    return path


def run(module, state_dir, *args):
    path = install(module, state_dir)
    rc, out, err = module.run_command(
        ["/bin/sh", path] + [str(a) for a in args],
        environ_update={"ANSIBLE_CONFIRMED_DIR": state_dir},
    )
    data = parse_output(out)
    return rc, data, out, err


def read_state(state_dir):
    """Read-only view of the guard state, for any user (the files it reads are 0644)."""

    def read(name):
        try:
            with open(os.path.join(state_dir, name)) as f:
                return f.read().strip()
        except FileNotFoundError:
            return None
        except (OSError, UnicodeError) as exc:
            raise RuntimeError(
                "Read guard state failed (%s)" % type(exc).__name__
            ) from None

    import time

    st = {"state": "idle"}
    armed = read("armed")
    if armed:
        parts = armed.split()
        st["state"] = "armed"
        st["id"] = parts[0]
        if len(parts) > 1 and parts[1].isdigit():
            st["deadline"] = int(parts[1])
            st["remaining"] = st["deadline"] - int(time.time())
            st["deadline_iso"] = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(st["deadline"])
            )
        st["backend"] = read("backend")
        pid = read("timer.pid")
        if st["backend"] == "detached":
            st["timer_alive"] = bool(
                pid and pid.isdigit() and os.path.isdir("/proc/" + pid)
            )
    else:
        markers = (("reverting", "reverting"),)
        try:
            markers += tuple(
                (name, "extending")
                for name in os.listdir(state_dir)
                if name.startswith("extending.")
            )
        except FileNotFoundError:
            return {"state": "idle"}
        except OSError as exc:
            raise RuntimeError(
                "List guard state failed (%s)" % type(exc).__name__
            ) from None
        if read("backend") == "systemd":
            markers += (("committed", "confirmed"),)
        markers += (("confirming", "confirming"),)
        for marker, state in markers:
            record = read(marker)
            if record:
                st.update(state=state, id=record.split()[0])
                break
    last = read("last")
    if last:
        st["last"] = last
    return st
