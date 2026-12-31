# RollbackTimer SSH lab

Run this lab only on a fresh, disposable Ubuntu 24.04 VM with console access.
It temporarily blocks SSH login for the lab account. Delete the VM when you
finish. Use a controller outside the VM with Bash, OpenSSH and Ansible.

## Prepare the guest and controller

1. On the controller, create a private temporary directory and a throwaway key:

   ```sh
   lab_dir=$(mktemp -d)
   ssh-keygen -t ed25519 -N '' -f "$lab_dir/lab-key"
   ```
2. From the VM console, install `openssh-server`, `python3` and `sudo`.
   Create the test account and allow passwordless sudo inside this VM:

   ```sh
   sudo adduser --disabled-password --gecos '' labchange
   sudo install -d -m 0700 -o labchange -g labchange /home/labchange/.ssh
   sudo install -m 0600 -o labchange -g labchange /dev/null /home/labchange/.ssh/authorized_keys
   echo 'labchange ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/91-rollbacktimer-lab
   echo rollbacktimer-lab | sudo tee /etc/rollbacktimer-disposable
   sudo systemctl start ssh
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

   Add the controller's `lab-key.pub` to the guest's
   `/home/labchange/.ssh/authorized_keys`. Keep the console open.
3. Save this controller SSH config as `"$lab_dir/lab-ssh.conf"`. Use the VM's
   reachable address and port and absolute paths. Pin the VM's host key
   in the dedicated known-hosts file. If you collect it with
   `ssh-keyscan -t ed25519 -p PORT ADDRESS`, verify the fingerprint against
   the VM console before trusting it.

   ```sshconfig
   Host rollbacktimer-lab
       HostName VM_ADDRESS
       Port 22
       IdentityFile /absolute/path/to/lab-key
       UserKnownHostsFile /absolute/path/to/lab-known-hosts
       GlobalKnownHostsFile /dev/null
   ```

   Verify `ssh -F "$lab_dir/lab-ssh.conf" labchange@rollbacktimer-lab true` succeeds.

## Run the four cases

Choose one block from the source root. The runner installs the archive in a
private directory on the controller.

For [v0.6.0](https://github.com/mureev/ansible-safe-mcp/releases/tag/v0.6.0),
download `rollbacktimer-guard-0.1.0.tar.gz` and `SHA256SUMS` to an empty `dist/`
directory, then run

```sh
(cd dist && shasum -a 256 -c SHA256SUMS) &&
bash rollbacktimer/lab/run.sh dist/rollbacktimer-guard-0.1.0.tar.gz "$lab_dir/lab-ssh.conf"
```

To test this checkout (0.2.0, unreleased) instead, run

```sh
mkdir -p dist &&
ansible-galaxy collection build collections/ansible_collections/rollbacktimer/guard --output-path dist &&
bash rollbacktimer/lab/run.sh dist/rollbacktimer-guard-0.2.0.tar.gz "$lab_dir/lab-ssh.conf"
```

| Case | What the run verifies |
|---|---|
| F1 · Keep | `labkeep` confirms and the new contents still exist over fresh SSH after the original window. |
| F2 · Lose SSH | A new connection gets an authentication denial. The guest restores the file and SSH access without controller intervention. The last outcome records `lablock (timeout)`. |
| F3 · Application fails | The test HTTP service returns 404 while SSH works. Confirmation refuses `probe 2` and restores health and contents for `labapplication`. |
| F4 · Evidence missing | SSH and HTTP both pass. With no observer configured, confirmation refuses `independent observer` and restores the contents for `labobserver`. |

The first case deliberately attempts a second arm and checks its rejection.
The last two cases log an expected confirmation failure. Each is followed by assertions for the exact ID, failed probe
and restored state. A separate HTTP request observes the 404. The confirmation
result identifies the failed URL check without recording its HTTP status.
Before each PASS, a fresh SSH connection verifies the entire guard record,
the absence of an armed change and the exact bytes of both files. A skipped
play cannot pass on the previous case’s record. A run succeeds only if all four PASS lines appear
and the command exits successfully. Inspect the positive checks and the
remote history in the output if it stops early. If access does not
return, use the VM console to inspect `/var/lib/ansible-confirmed/guard.log`
and `journalctl -u ansible-confirmed-revert.service`.

Delete the VM after the run. The HTTP fixture and the test account are
intentionally left inside the guest for inspection.

Remove the temporary directory containing the throwaway key and SSH config.
