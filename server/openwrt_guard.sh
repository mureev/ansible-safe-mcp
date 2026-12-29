# ansible-safe-mcp guard for OpenWrt. POSIX sh for busybox ash; ported from infra-bridge, where it guards real changes.
# The server writes this to /tmp/asm-guard/guard.sh when it arms, so the timer can run it after the SSH session is gone.
#   arm SECONDS   snapshot the guarded files, then revert after SECONDS unless cancelled (refuses if already armed)
#   cancel        keep the change: stop the timer, delete the snapshot
#   revert [WHY]  restore the snapshot now and let reload_config restart what changed
#   status
# Everything lives in /tmp (RAM). A reboot inside the window loses the guard and the change stays, exactly as with
# LuCI's own apply-and-rollback (rpcd keeps its rollback timer in memory too).
R=${R:-}
G="$R/tmp/asm-guard"
GUARDED="etc/config etc/dropbear etc/crontabs etc/rc.local etc/firewall.user etc/hosts etc/ethers etc/sysupgrade.conf etc/passwd etc/shadow etc/group etc/nftables.d"
umask 077

say() { echo "asm-guard: $*"; }
log() {
  logger -t asm-guard "$*" 2>/dev/null
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$G/guard.log"
}
reload() {
  rc="$R/sbin/reload_config"
  if [ ! -x "$rc" ] && [ -z "$R" ]; then rc=$(command -v reload_config 2>/dev/null); fi
  [ -n "$rc" ] && [ -x "$rc" ] && "$rc" >/dev/null 2>&1
}
stop_timer() {
  [ -f "$G/timer.pid" ] && kill "$(cat "$G/timer.pid")" 2>/dev/null
  rm -f "$G/timer.pid"
}

lock_owner() { cat "$G/arm.lock/pid" 2>/dev/null; }
lock_release() {
  # Only the owner removes the lock and its own staging files. A trap that runs after a successful
  # arm must not remove a later arm's state.
  [ "$(lock_owner)" = "$$" ] || return 0
  rm -f "$G/snapshot.tgz.new.$$" "$G/config.list.new.$$" "$G/armed.new.$$"
  rm -rf "$G/arm.lock"
}
lock_acquire() {
  if ! mkdir "$G/arm.lock" 2>/dev/null; then
    old=$(lock_owner)
    # An owner that has not written its PID yet still owns the lock; never break a live or
    # just-created one.
    [ -n "$old" ] || return 1
    if kill -0 "$old" 2>/dev/null; then return 1; fi
    # A killed arm leaves the directory. Rename it aside so two breakers cannot remove each other's
    # fresh lock, then take the name.
    stale="$G/arm.lock.stale.$$"
    mv "$G/arm.lock" "$stale" 2>/dev/null || return 1
    rm -rf "$stale"
    mkdir "$G/arm.lock" 2>/dev/null || return 1
  fi
  echo $$ > "$G/arm.lock/pid"
}

arm() {
  secs=$1
  case "$secs" in ''|*[!0-9]*) say "arm needs a number of seconds"; return 2;; esac
  # Prepare the snapshot under one device-side lock: two routes to the same router can otherwise
  # both pass the armed check and build a snapshot over each other.
  if ! lock_acquire; then say "another arm is already in progress"; return 3; fi
  trap lock_release 0
  trap 'lock_release; exit 3' 1 2 15
  if [ -e "$G/armed" ] || [ -e "$G/reverting" ]; then say "already armed; confirm or revert that change first"; return 3; fi
  [ -f "$G/guard.sh" ] || { say "missing $G/guard.sh"; return 5; }
  present=""
  for p in $GUARDED; do [ -e "$R/$p" ] && present="$present $p"; done
  # Build beside the live names and switch them in with rename: a revert never reads half a snapshot.
  # shellcheck disable=SC2086
  tar -C "$R/" -czf "$G/snapshot.tgz.new.$$" $present || {
    rm -f "$G/snapshot.tgz.new.$$"; say "snapshot failed"; return 4;
  }
  if ! ls -1 "$R/etc/config" > "$G/config.list.new.$$" 2>/dev/null ||
     ! echo $(( $(date +%s) + secs )) > "$G/armed.new.$$" ||
     ! mv "$G/snapshot.tgz.new.$$" "$G/snapshot.tgz" ||
     ! mv "$G/config.list.new.$$" "$G/config.list" ||
     ! mv "$G/armed.new.$$" "$G/armed"; then
    say "could not publish snapshot and deadline"; return 4
  fi
  # Keep the lock until the script exits, after the timer is registered: a cancel from another
  # route must not take the lock in the gap, delete armed, and let this arm start a timer anyway.
  # The EXIT trap releases it.
  # The timer outlives the SSH session: HUP is ignored and no file descriptor of the session is kept open.
  ( trap '' HUP; sleep "$secs"; sh "$G/guard.sh" revert timeout ) </dev/null >/dev/null 2>&1 &
  echo $! > "$G/timer.pid"
  log "armed for ${secs}s"
  say "armed: reverts in ${secs}s unless cancelled (deadline $(cat "$G/armed"))"
}

cancel() {
  [ -e "$G/armed" ] || { say "no active guard to cancel"; return 3; }
  if ! lock_acquire; then say "another arm is in progress"; return 3; fi
  trap lock_release 0
  trap 'lock_release; exit 3' 1 2 15
  # Compete with the timer's rename. Only the winner owns the snapshot.
  rm "$G/armed" 2>/dev/null || { say "cancel lost the guard"; return 3; }
  stop_timer
  rm -f "$G/snapshot.tgz" "$G/config.list"
  lock_release
  trap - 0 1 2 15
  log "cancelled: change kept"
  echo "confirmed $(date -u +%Y-%m-%dT%H:%M:%SZ): change kept" > "$G/last"
  say "cancelled: the change stays"
}

revert() {
  why=${1:-manual}
  # No job ID in this protocol. Never replay a previous result or retry blindly.
  mv "$G/armed" "$G/reverting" 2>/dev/null || { say "no active guard to revert"; return 3; }
  [ "$why" = timeout ] || stop_timer
  # Missing metadata must never be treated as an empty original configuration.
  if ! tar -tzf "$G/snapshot.tgz" >/dev/null; then
    say "restore incomplete: inspect snapshot and file list"; return 6
  fi
  cleanup_ok=yes
  [ -f "$G/config.list" ] || cleanup_ok=no
  for f in "$R"/etc/config/*; do
    [ -f "$G/config.list" ] || break
    [ -e "$f" ] || [ -L "$f" ] || continue
    grep -Fx -e "${f##*/}" "$G/config.list" >/dev/null 2>&1
    case $? in
      0) ;;
      1) rm -f "$f" || cleanup_ok=no ;;
      *) cleanup_ok=no; break ;;
    esac
  done
  if ! tar -C "$R/" -xzf "$G/snapshot.tgz"; then
    log "restore FAILED ($why)"; say "restore FAILED: the snapshot is kept at $G/snapshot.tgz"; return 6
  fi
  # Still try to reactivate restored networking after an incomplete file cleanup.
  rm -rf "$R/tmp/.uci" || cleanup_ok=no
  reload || cleanup_ok=no
  if [ "$cleanup_ok" != yes ]; then
    log "reload incomplete ($why)"
    say "reload incomplete: snapshot retained for manual recovery"
    return 6
  fi
  rm -f "$G/snapshot.tgz" "$G/config.list" "$G/timer.pid" || return 6
  log "reverted ($why)"
  echo "reverted $(date -u +%Y-%m-%dT%H:%M:%SZ) ($why)" > "$G/last"
  rm "$G/reverting" || return 6
  say "reverted ($why)"
}

status() {
  if [ -e "$G/armed" ]; then
    d=$(cat "$G/armed")
    alive=no
    [ -f "$G/timer.pid" ] && kill -0 "$(cat "$G/timer.pid")" 2>/dev/null && alive=yes
    say "ARMED: reverts in $(( d - $(date +%s) ))s (deadline $d), timer running: $alive"
  elif [ -e "$G/reverting" ]; then
    say "restore in progress or incomplete: inspect snapshot and reload before retrying"
  else
    say "not armed"
  fi
  [ -f "$G/last" ] && echo "last: $(cat "$G/last")"
  [ -f "$G/guard.log" ] && tail -n 5 "$G/guard.log"
  return 0
}

case "$1" in
  arm) arm "$2" ;;
  cancel) cancel ;;
  revert) revert "$2" ;;
  status) status ;;
  *) say "usage: arm SECONDS | cancel | revert [why] | status"; exit 2 ;;
esac
