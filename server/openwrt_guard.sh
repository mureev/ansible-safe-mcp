# ansible-safe-mcp guard for OpenWrt. POSIX sh for busybox ash; ported from infra-bridge, where it guards real changes.
# The server writes this to /tmp/asm-guard/guard.sh when it arms, so the timer can run it after the SSH session is gone.
#   arm SECONDS JOB   snapshot the guarded files, then revert after SECONDS unless cancelled
#   cancel JOB        keep the change: stop the timer, delete the snapshot
#   revert WHY JOB    restore the snapshot now and let reload_config restart what changed
#   status
# Everything lives in /tmp (RAM). A reboot inside the window loses the guard and the change stays, exactly as with
# LuCI's own apply-and-rollback (rpcd keeps its rollback timer in memory too).
R=${R:-}
G="$R/tmp/asm-guard"
GUARDED="etc/config etc/dropbear etc/crontabs etc/rc.local etc/firewall.user etc/hosts etc/ethers etc/sysupgrade.conf etc/passwd etc/shadow etc/group etc/nftables.d"
umask 077
stage=""

say() { echo "asm-guard: $*"; }
digest() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1"
  else shasum -a 256 < "$1"; fi
}
log() {
  logger -t asm-guard "$*" 2>/dev/null
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$G/guard.log"
}
reload() {
  rc="$R/sbin/reload_config"
  [ -x "$rc" ] || rc=$(command -v reload_config 2>/dev/null)
  [ -n "$rc" ] && "$rc" >/dev/null 2>&1
}
stop_timer() {
  # The worker exits when its own marker disappears. Never signal a recycled PID.
  rm -f "$G/timer.pid"
}

lock_owner() { cat "$G/arm.lock/pid" 2>/dev/null; }
lock_release() {
  # Only the owner removes the lock and its own staging files. A trap that runs after a successful
  # arm must not remove a later arm's state.
  [ "$(lock_owner)" = "$$" ] || return 0
  if [ -n "$stage" ]; then rm -rf "$stage"; fi
  rm -rf "$G/arm.lock"
}
lock_claim() {
  if [ -d "$G/arm.lock" ]; then
    old=$(lock_owner)
    # An owner that has not written its PID yet still owns the lock; never break a live or
    # just-created one.
    [ -n "$old" ] || return 1
    if kill -0 "$old" 2>/dev/null; then return 1; fi
    # Admission is serialized even while reclaiming a dead owner's lock.
    stale="$G/arm.lock.stale.$$"
    mv "$G/arm.lock" "$stale" 2>/dev/null || return 1
    rm -rf "$stale"
  fi
  mkdir "$G/arm.lock" 2>/dev/null || return 1
  echo $$ > "$G/arm.lock/pid"
}
lock_acquire() {
  # A normal arm never depends on a stale-lock breaker. The exclusive mkdir
  # also arbitrates a normal arrival in the middle of stale-lock recovery.
  if mkdir "$G/arm.lock" 2>/dev/null; then
    echo $$ > "$G/arm.lock/pid"
    return $?
  fi
  # Never rename a directory based on a PID read before another contender took it.
  mkdir "$G/admission" 2>/dev/null || return 1
  result=0
  lock_claim || result=1
  rmdir "$G/admission" || return 1
  return "$result"
}

arm() {
  secs=$1
  job=$2
  case "$job" in ''|*[!A-Za-z0-9_-]*) say "missing or invalid job"; return 2;; esac
  case "$secs" in ''|*[!0-9]*) say "arm needs a number of seconds"; return 2;; esac
  command -v cmp >/dev/null 2>&1 || { say "missing cmp for archive validation"; return 5; }
  # Prepare the snapshot under one device-side lock: two routes to the same router can otherwise
  # both pass the armed check and build a snapshot over each other.
  if ! lock_acquire; then say "another arm is already in progress"; return 3; fi
  trap lock_release 0
  trap 'lock_release; exit 3' 1 2 15
  if [ -e "$G/armed" ] || [ -e "$G/reverting" ]; then say "already armed; confirm or revert that change first"; return 3; fi
  for item in snapshot.tgz config.list; do
    if [ -e "$G/$item" ] || [ -L "$G/$item" ]; then
      say "another arm is already in progress or recovery files remain; inspect before retry"
      return 3
    fi
  done
  stage=$(mktemp -d "$G/stage.XXXXXX") || return 5
  present=""
  for p in $GUARDED; do [ -e "$R/$p" ] && present="$present $p"; done
  # Stage privately. Never replace another job's snapshot, even after a lock failure.
  # shellcheck disable=SC2086
  tar -C "$R/" -czf "$stage/snapshot.tgz" $present || {
    rm -f "$stage/snapshot.tgz"; say "snapshot failed"; return 4;
  }
  tar -tzf "$stage/snapshot.tgz" > "$stage/config.list" || return 5
  grep -q '^etc/config/' "$stage/config.list" || return 5
  check_restored_paths || { say "cannot verify guarded paths before arm"; return 5; }
  deadline=$(( $(date +%s) + secs ))
  sum=$(digest "$stage/snapshot.tgz") || return 5
  echo "$deadline $job ${sum%% *}" > "$stage/armed" || return 5
  chmod 644 "$stage/armed" || return 5
  for item in snapshot.tgz config.list; do
    if [ -e "$G/$item" ] || ! ln "$stage/$item" "$G/$item" 2>/dev/null; then
      say "another arm is already in progress or recovery files remain; inspect before retry"
      return 3
    fi
  done
  if [ "$0" != "$G/guard.sh" ]; then
    cp "$0" "$stage/guard.sh" && mv "$stage/guard.sh" "$G/guard.sh" || return 5
  fi
  # Allow the separate status account to traverse to the script and public markers only.
  chmod 711 "$G" && chmod 644 "$G/guard.sh" || return 5
  ln "$stage/armed" "$G/armed" || { say "already armed or marker publication failed"; return 5; }
  # Keep the lock until the script exits, after the timer is registered: a cancel from another
  # route must not take the lock in the gap, delete armed, and let this arm start a timer anyway.
  # The EXIT trap releases it.
  # The timer outlives the SSH session: HUP is ignored and no file descriptor of the session is kept open.
  (
    trap '' HUP
    remaining=$secs
    while [ "$remaining" -gt 0 ]; do
      sleep 1
      remaining=$((remaining-1))
      read -r until_time active hash < "$G/armed" && [ "$job" = "$active" ] || exit 0
    done
    sh "$G/guard.sh" revert timeout "$job"
  ) </dev/null >/dev/null 2>&1 &
  timer=$!
  echo "$timer" > "$G/timer.pid" && kill -0 "$timer" || return 5
  log "armed for ${secs}s"
  echo "state=armed"; echo "id=$job"; echo "timer_alive=yes"
}

cancel() {
  if ! lock_acquire; then say "another arm is in progress"; return 3; fi
  trap lock_release 0
  trap 'lock_release; exit 3' 1 2 15
  read -r deadline job hash < "$G/armed" && [ -n "$job" ] && [ "$job" = "$1" ] || return 3
  [ "$(date +%s)" -lt "$deadline" ] || return 3
  rm "$G/armed" || return 5
  stop_timer
  rm -f "$G/snapshot.tgz" "$G/config.list"
  log "cancelled: change kept"
  echo "confirmed $(date -u +%Y-%m-%dT%H:%M:%SZ): change kept" > "$G/last"
  echo "state=confirmed"; echo "id=$job"
}

# Do not delete unrecognised files outside UCI. An overlay extraction can
# restore the saved entries and still leave a new cron job or firewall rule.
check_restored_paths() {
  # Compare both directions. A successful reload can also remove a saved path.
  (
    cd "$R/" || exit 1
    for item in $GUARDED; do
      [ -e "$item" ] || [ -L "$item" ] || continue
      find "$item" -print || exit 1
    done
  ) > "$stage/paths" || return 1
  sed 's:/$::' "$stage/config.list" > "$stage/names" || return 1
  LC_ALL=C sort "$stage/names" > "$stage/expected" || return 1
  LC_ALL=C sort "$stage/paths" > "$stage/current" || return 1
  cmp -s "$stage/expected" "$stage/current"
}

revert() {
  why=${1:-manual}
  tries=0
  until lock_acquire; do
    tries=$((tries+1)); [ "$tries" -le 30 ] || return 3
    sleep 1
  done
  trap lock_release 0
  trap 'lock_release; exit 3' 1 2 15
  marker="$G/armed"
  if [ -e "$G/reverting" ]; then marker="$G/reverting"; fi
  read -r deadline job hash < "$marker" && [ -n "$job" ] && [ "$job" = "$2" ] || return 3
  if [ "$marker" = "$G/armed" ]; then mv "$marker" "$G/reverting" || return 5; fi
  stop_timer
  stage=$(mktemp -d "$G/stage.XXXXXX") || return 6
  sum=$(digest "$G/snapshot.tgz") || return 6
  [ -n "$hash" ] && [ "${sum%% *}" = "$hash" ] || return 6
  tar -tzf "$G/snapshot.tgz" > "$stage/config.list" || return 6
  cmp "$stage/config.list" "$G/config.list" >/dev/null || return 6
  grep -q '^etc/config/' "$G/config.list" || return 6
  # config files the change created go; everything in the snapshot comes back
  for f in "$R"/etc/config/*; do
    [ -e "$f" ] || continue
    grep -Fqx -e "etc/config/$(basename "$f")" "$G/config.list" 2>/dev/null || {
      [ "$?" = 1 ] && rm -f "$f" || return 6
    }
  done
  if ! tar -C "$R/" -xzf "$G/snapshot.tgz"; then
    log "restore FAILED ($why)"; say "restore FAILED: the snapshot is kept at $G/snapshot.tgz"; return 6
  fi
  rm -rf "$R/tmp/.uci" || return 6
  check_restored_paths || { say "guarded path mismatch before reload, snapshot kept"; return 6; }
  reload || { say "reload_config failed, snapshot kept"; return 6; }
  check_restored_paths || { say "guarded path mismatch after restore, snapshot kept"; return 6; }
  rm -f "$G/snapshot.tgz" "$G/config.list" "$G/timer.pid" && rm "$G/reverting" || return 6
  log "reverted ($why)"
  echo "reverted $(date -u +%Y-%m-%dT%H:%M:%SZ) ($why)" > "$G/last"
  echo "state=reverted"; echo "id=$job"
}

status() {
  if [ -e "$G/armed" ]; then
    read -r d job hash < "$G/armed" || return 5
    say "job=$job"
    alive=unknown
    if [ -r "$G/timer.pid" ]; then
      alive=no
      kill -0 "$(cat "$G/timer.pid")" 2>/dev/null && alive=yes
    fi
    say "ARMED: reverts in $(( d - $(date +%s) ))s (deadline $d), timer running: $alive"
  elif [ -e "$G/reverting" ]; then
    say "reverting now"
  elif [ -e "$G/snapshot.tgz" ] || [ -e "$G/config.list" ]; then
    say "recovery files remain; inspect before retry"
  else
    say "not armed"
  fi
  [ -r "$G/last" ] && echo "last: $(cat "$G/last")"
  [ -r "$G/guard.log" ] && tail -n 5 "$G/guard.log"
  return 0
}

case "$1" in
  arm) arm "$2" "$3" ;;
  cancel) cancel "$2" ;;
  revert) revert "$2" "$3" ;;
  status) status ;;
  *) say "usage: arm SECONDS JOB | cancel JOB | revert WHY JOB | status"; exit 2 ;;
esac
