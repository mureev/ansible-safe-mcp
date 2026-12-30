#!/usr/bin/env bash
# Shared suite for each stable ansible-core line. Only use the checkout and disposable local state.
set -euo pipefail

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ANSIBLE_HOME="$tmp/home" ANSIBLE_CONFIG="$tmp/ansible.cfg" ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
export ANSIBLE_LOCAL_TEMP="$tmp/local" ANSIBLE_REMOTE_TEMP="$tmp/remote" PYTHONDONTWRITEBYTECODE=1
mkdir -p "$ANSIBLE_LOCAL_TEMP" "$tmp/state"
printf '[defaults]\n' >"$ANSIBLE_CONFIG"
echo 'fixture 2000000000' > "$tmp/state/armed"
cat > "$tmp/local.yml" <<'YAML'
- hosts: localhost
  connection: local
  gather_facts: false
  vars:
    ansible_python_interpreter: "{{ ansible_playbook_python }}"
  tasks:
    - name: Read the disposable marker through the collection loader
      rollbacktimer.guard.status:
        state_dir: "{{ playbook_dir }}/state"
      register: observed
    - ansible.builtin.assert:
        that:
          - observed.state == 'armed'
          - observed.id == 'fixture'
    - name: Reject a different job before any command runs
      rollbacktimer.guard.confirm:
        state_dir: "{{ playbook_dir }}/state"
        id: other
      register: refused
      ignore_errors: true
    - ansible.builtin.assert:
        that:
          - refused is failed
          - "'the armed change is fixture, not other' in refused.msg"
YAML
ansible-playbook -i localhost, "$tmp/local.yml"
test "$(cat "$tmp/state/armed")" = 'fixture 2000000000'
python ci/collection.py

# Test the installed archive away from the checkout and without other collections.
source_root=$PWD
export ANSIBLE_COLLECTIONS_SCAN_SYS_PATH=false
export ANSIBLE_COLLECTIONS_PATH="$tmp/installed"
mkdir "$tmp/dist"
ansible-galaxy collection build \
  "$source_root/collections/ansible_collections/rollbacktimer/guard" --output-path "$tmp/dist"
archives=("$tmp"/dist/rollbacktimer-guard-*.tar.gz)
test "${#archives[@]}" -eq 1
ansible-galaxy collection install "${archives[0]}" -p "$ANSIBLE_COLLECTIONS_PATH"
cd "$tmp"
for module in arm confirm extend revert status; do
  ansible-doc "rollbacktimer.guard.$module" >/dev/null
done
ansible-playbook -i localhost, local.yml
test "$(cat "$tmp/state/armed")" = 'fixture 2000000000'
