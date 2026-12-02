# Phone approval for Claude and Codex

Ansible Safe can return an HTTPS review link with a job ID. Open the link in your phone's browser and choose
Approve or Deny with your enrolled passkey. The selected decision applies to that job for five minutes. The
controller still performs its usual version check, dry run and guarded execution. A mobile decision authorizes
a single run. Claude and Codex use the same local queue and show the same type of link.

## Set up the private endpoint

The controller must be awake and reachable from the phone. Provision a private DNS name and HTTPS certificate
trusted by the phone. Use a private interface and restrict access to your devices. Keep the TLS private key, the
service's database and the controller's existing state inaccessible to agent shells. The HTTPS service serves
only approval and enrollment pages. The Ansible MCP connection remains local.

Install the optional WebAuthn dependency into the installed Python environment. Run the following in a trusted
terminal on macOS and substitute your private DNS name, bind address and certificate paths. Use the same origin
on the phone. The example uses an unprivileged HTTPS port.

```sh
asm_install="$HOME/.config/claude-mcp/ansible-safe-mcp"
asm_python="$asm_install/venv/bin/python"
asm_phone="$asm_install/app/server/phone_approval_service.py"
asm_phone_dir="$HOME/.local/state/ansible-safe-mcp/phone"
uv pip install --python "$asm_python" 'webauthn==2.8.0'
"$asm_python" -B "$asm_phone" --dir "$asm_phone_dir" init --origin https://approve.example.net:8443
"$asm_python" -B "$asm_phone" --dir "$asm_phone_dir" serve \
  --bind 192.168.10.20 --port 8443 --cert /path/to/cert.pem --key /path/to/key.pem --enroll
```

Open the one-time enrollment link from that terminal on your phone within five minutes and create the passkey.
Keep the enrollment link private. After enrollment, run the service without `--enroll` for regular use. To disable
the web service, stop that process. Requests with no recorded decision expire.

Enable `ASM_PHONE_APPROVALS=1` in the Ansible Safe MCP environment of Claude and Codex, or set it when running
`install.sh` to update both entries. Reconnect their MCP processes to read the setting. The default installation
continues using local approvals. `bash install.sh --app-only` can update the installed code without changing client
settings or closing the apps. Do this between jobs and reconnect before using the new code.

## Select an operation

1. Run `plan` with the exact host, tags, parameters, checks and rollback options you intend to use. For a reviewed
   single-host Linux playbook it prints a **Phone review ID**. Inspect the staged version and the plan before adding it.
2. In your terminal, register that exact ID with an owner-written summary suitable to display on your phone.

   ```sh
   "$asm_python" -B "$asm_phone" --dir "$asm_phone_dir" allow REVIEW_ID --summary 'Refresh the application configuration'
   ```

3. Run `apply` from Claude or Codex with the same options. Open the returned link and review the job. Declining or
   letting it expire closes the request before remote execution. Remove a review ID and its pending requests with
   the service's `disallow REVIEW_ID` command. The server checks the allowlist again after the dry run.

The review ID covers the staged files, inventory, targets, tags, guard options, parameters and window. Review a new
ID after any of these inputs changes. Keep access-affecting changes on the local approval path. Router changes,
`hands`, host enrollment, project checks, multi-host scopes and applies selecting static `t2` tasks use the local
approval policy for this mode, as do applies with a `t2` handler or unavailable tag inspection.

## Temporary local grants

The controller owner can place one `check-grant.json` in the private installation directory. The file must have
mode `0600`, with the parent directory owned by the controller user and restricted to that user. It holds a
`digests` array of fingerprints from `server/check_grant.py`, plus integer Unix timestamps `issued` and `expires`
at most 24 hours apart. A check fingerprint covers the exact Linux check version, host inventory record, and
project. An apply fingerprint covers the project and the exact reviewed single-host Linux operation, including
its version and parameters. Limit grants to reviewed work with known effects. Removing the file revokes the grant.
Successful use is recorded in the audit log and does not create a reusable native approval. Applies still use
the normal dry run and rollback guard.
