# Tests

## Python quality checks

From the repository root with the [test dependencies](../.github/workflows/offline-tests.yml)
installed, run `bash tests/python-quality.sh` before `bash tests/python-coverage.sh`.
Use `python -m ruff format .` for formatting. CI requires Ruff 0.14.10 and checks both
lint and formatting in every Python job.

## SSH integration suites

The MCP suite needs a disposable Linux box it may break, with sshd on 127.0.0.1:2222 and the key in `$ASM_TEST_KEY`
(default `/root/.ssh/asm_test`) accepted by these accounts:

| Account | Shell | Sudo |
|---|---|---|
| `look` | bash | none |
| `change` | bash | `NOPASSWD: ALL` |
| `rlook`, `rchange` | `ForceCommand /usr/local/bin/fakeros` (copy `tests/fakeros` there) | none |
| `owrt` | `SetEnv R=/tmp/fakeowrt`, `ForceCommand /usr/local/bin/owrt-shell` (copy `tests/owrt-shell` there, `tests/fake-uci` to `/usr/local/bin/uci` and `tests/fake-sysupgrade` to `/usr/local/bin/sysupgrade`) | none |

`fakeros` is a small stand-in for a RouterOS console: exec commands change `/tmp/fakeros/config`; an interactive
session has Safe Mode (Ctrl+X), Ctrl+D undoes, `/quit` keeps, an abnormal end undoes; `/lock` refuses every new login
until a revert. It tests the server's handling of Safe Mode, not RouterOS itself: run a real change on a spare router.

- [RollbackTimer SSH lab](../rollbacktimer/lab/README.md): the installed collection on a disposable Ubuntu VM.
- `python3 tests/e2e_server.py`: the MCP server over stdio, 99 checks.

The unit suites in this folder (approval channel and order, host locks, the DSH bridge and plugin, the OpenWrt
guard, redaction and the tool contract) need neither a host nor Ansible. CI runs them on Linux and macOS; the
plugin suite uses `node --test`.

## GitHub merge check

The required **Merge gate** verifies every CI job in the current workflow
attempt. Use **Re-run all jobs** when a run fails or is cancelled. Partial
re-runs can omit required results. Update the gate's expected job names in
`.github/workflows/offline-tests.yml` alongside changes to the CI matrix.
