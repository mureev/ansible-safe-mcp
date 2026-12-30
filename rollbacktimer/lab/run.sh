#!/usr/bin/env bash
# Run only against the one disposable Ubuntu target described in README.md.
set -euo pipefail

if [[ $# != 2 || ! -f $1 || ! -f $2 ]]; then
  echo "Usage: bash rollbacktimer/lab/run.sh ARCHIVE SSH_CONFIG" >&2
  exit 2
fi
lab=$(cd "$(dirname "$0")" && pwd)
scratch=$(mktemp -d /tmp/rollbacktimer-lab.XXXXXXXX)
trap 'rm -rf "$scratch"' EXIT
cp "$2" "$scratch/ssh.cfg"
cp "$lab/scenarios.yml" "$scratch"

# Bind Ansible and independent probes to one explicit host and SSH configuration.
ssh_options=(-F "$scratch/ssh.cfg" -o ControlMaster=no -o ControlPath=none
  -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=4
  -o IdentityAgent=none -o IdentitiesOnly=yes)
target() {
  LC_ALL=C ssh "${ssh_options[@]}" labchange@rollbacktimer-lab "$@"
}

target 'set -eu
  test "$(cat /etc/rollbacktimer-disposable)" = rollbacktimer-lab
  test "$(cat /proc/1/comm)" = systemd
  test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
  test -x /usr/bin/python3
  sudo -n systemctl is-active --quiet ssh
  sudo -n test ! -e /var/lib/ansible-confirmed/armed
  sudo -n test ! -e /etc/ssh/sshd_config.d/91-rollbacktimer-lab.conf
  test ! -e /var/tmp/rollbacktimer-fixture'

ansible_command() {
  env -i PATH="$PATH" HOME="$scratch/home" \
    ANSIBLE_HOME="$scratch/home" ANSIBLE_LOCAL_TEMP="$scratch/local" \
    ANSIBLE_COLLECTIONS_PATH="$scratch/installed" ANSIBLE_COLLECTIONS_SCAN_SYS_PATH=false \
    ANSIBLE_CONFIG="$scratch/ansible.cfg" "$@"
}
cat > "$scratch/ansible.cfg" <<EOF_CFG
[defaults]
inventory = $scratch/inventory.ini
host_key_checking = True
[ssh_connection]
ssh_args = ${ssh_options[*]}
EOF_CFG
echo 'rollbacktimer-lab ansible_user=labchange ansible_python_interpreter=/usr/bin/python3' > "$scratch/inventory.ini"

ansible_command ansible-galaxy collection install "$1" -p "$scratch/installed"
cd "$scratch"
ansible_command ansible-doc rollbacktimer.guard.arm >/dev/null

target 'set -eu
  mkdir -m 755 /var/tmp/rollbacktimer-fixture
  printf "original\n" > /var/tmp/rollbacktimer-fixture/value
  printf "healthy\n" > /var/tmp/rollbacktimer-fixture/health
  sudo -n systemd-run --unit=rollbacktimer-fixture /usr/bin/python3 -m http.server 18880 --bind 127.0.0.1 --directory /var/tmp/rollbacktimer-fixture'

ansible_command ansible-playbook scenarios.yml --tags keep
# Start this wait after confirmation, so it crosses the original 20s window.
sleep 21
target 'set -eu
  printf "kept\n" | cmp - /var/tmp/rollbacktimer-fixture/value
  sudo -n test ! -e /var/lib/ansible-confirmed/armed
  sudo -n grep -Ex "confirmed [^ ]+ labkeep *" /var/lib/ansible-confirmed/last'
echo 'PASS keep after the deadline'

ansible_command ansible-playbook scenarios.yml --tags lock
# SSH can evaluate the new rule before another module can open a connection.
# Install and reload it over one already authenticated connection.
started=$SECONDS
remaining=$(target 'sudo -n sh -se' <<'REMOTE'
exec 9>> /var/lib/ansible-confirmed/.lock
flock -w 4 -x 9
read -r id deadline extra < /var/lib/ansible-confirmed/armed
test -z "$extra"
test "$id" = lablock
test "$(date +%s)" -lt "$deadline"
printf "locked\n" | cmp - /var/tmp/rollbacktimer-fixture/value
printf 'DenyUsers labchange\n' > /etc/ssh/sshd_config.d/91-rollbacktimer-lab.conf
sshd -t
systemctl reload ssh
echo "$((deadline - $(date +%s)))"
REMOTE
)
[[ $remaining =~ ^[0-9]+$ ]]
rc=0
target true > during-ssh.log 2>&1 || rc=$?
test "$rc" -eq 255
test "$((SECONDS - started + 1))" -lt "$remaining"
grep -Eq 'Permission denied \(([^,()]*,)*publickey(,[^,()]*)*\)\.' during-ssh.log
cat during-ssh.log

attempts=0
until recovery=$(target 'set -eu
  test "$(cat /etc/rollbacktimer-disposable)" = rollbacktimer-lab
  printf "kept\n" | cmp - /var/tmp/rollbacktimer-fixture/value
  sudo -n test ! -e /etc/ssh/sshd_config.d/91-rollbacktimer-lab.conf
  sudo -n test ! -e /var/lib/ansible-confirmed/armed
  sudo -n grep -Ex "reverted [^ ]+ lablock [(]timeout[)] *" /var/lib/ansible-confirmed/last' 2>&1); do
  attempts=$((attempts + 1))
  if [[ $attempts -gt 30 ]]; then
    printf 'Timeout recovery was not verified. %s\n' "$recovery" >&2
    exit 1
  fi
  sleep 2
done
printf '%s\n' "$recovery"
echo 'PASS fresh SSH refused and restored after timeout'

for scenario in application observer; do
  target true
  ansible_command ansible-playbook scenarios.yml --tags refusal -e "scenario=$scenario"
  target true
  echo "PASS $scenario refusal and immediate restore"
done
