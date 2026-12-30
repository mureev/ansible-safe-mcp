#!/usr/bin/env python3
"""ansible-safe-mcp's ASM_APPROVER hook, answered in the DSH conversation.

The MCP server runs this command for each approval it needs (a new playbook version, a
governed check, adding a host) and passes {"title", "text"} as JSON on stdin. The command
forwards that to the DSH plugin over a Unix socket; the plugin shows the approval card in
the chat and returns the person's decision. Exit 0 approves, 1 is an explicit decline, and 2
means the bridge itself is broken, so a missing plugin or a broken socket can never read as a refusal.

Install: this file is the source; the copy the server runs lives outside the agent's
writable workspace, at ~/.config/claude-mcp/ansible-safe-mcp/bridge/dsh_approver.py, and
is refreshed with `bash sync.sh` from this bundle. Invoke it as `python3 -I -B ...` so
nothing in the script directory can shadow the standard library.

A one-line trace per call lands in ~/.dsh/ansible-safe-approver.log (outcomes
only, without request or reply text) so a failing bridge can be diagnosed without the
server's captured stderr.
"""

import json
import os
import socket
import sys
import time

HOME = os.environ.get("DSH_HOME", os.path.expanduser("~/.dsh"))
SOCK = os.environ.get(
    "ASM_DSH_APPROVAL_SOCK", os.path.join(HOME, "ansible-safe-approval.sock")
)
LOG = os.path.join(HOME, "ansible-safe-approver.log")
LOG_LIMIT = 256 * 1024
DEFAULT_WAIT = 590.0


def trace(message):
    try:
        if os.path.exists(LOG) and os.path.getsize(LOG) > LOG_LIMIT:
            os.replace(LOG, LOG + ".old")
        fd = os.open(LOG, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as handle:
            handle.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), message))
    except OSError:
        print("approval trace unavailable", file=sys.stderr)


def stop(code, message):
    """Exit 1 for a decision, 2 for a broken channel: the server reports the two differently."""
    trace(("deny " if code == 1 else "fail ") + message)
    print(("deny: " if code == 1 else "error: ") + message, file=sys.stderr)
    return code


def main():
    try:
        wait = float(os.environ.get("ASM_DSH_APPROVAL_WAIT", DEFAULT_WAIT))
    except ValueError:
        return stop(2, "ASM_DSH_APPROVAL_WAIT is not a number")
    if not 0 < wait <= DEFAULT_WAIT:
        return stop(2, "approval wait outside the server window")
    try:
        request = json.load(sys.stdin)
    except (ValueError, RecursionError, OSError):
        return stop(2, "unreadable request")
    if not isinstance(request, dict):
        return stop(2, "request is not an object")
    title = request.get("title")
    text = request.get("text")
    if not isinstance(title, str) or not title.strip() or not isinstance(text, str):
        return stop(2, "request has no title or text")

    # The plugin ends the socket after one JSON line. A second frame, a partial
    # response or a peer sending one byte per timeout cannot grant approval.
    deadline = time.monotonic() + wait
    try:
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(wait)
            conn.connect(SOCK)
            conn.settimeout(max(0, deadline - time.monotonic()))
            conn.sendall((json.dumps({"title": title, "text": text}) + "\n").encode())
            buffer = bytearray()
            while len(buffer) <= 4096:
                conn.settimeout(max(0, deadline - time.monotonic()))
                chunk = conn.recv(4097 - len(buffer))
                if not chunk:
                    break
                buffer.extend(chunk)
    except OSError:
        return stop(2, "bridge unavailable")
    if len(buffer) > 4096 or buffer.count(b"\n") != 1 or not buffer.endswith(b"\n"):
        return stop(2, "invalid answer frame")

    def unique_fields(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError("duplicate key")
        return fields

    try:
        answer = json.loads(buffer.decode(), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        return stop(2, "unreadable answer")
    if time.monotonic() >= deadline:
        return stop(2, "approval expired")
    if answer == {"decision": "approve", "outcome": "allowed-once"}:
        trace("approve")
        return 0
    if answer == {"decision": "deny", "outcome": "rejected"}:
        return stop(1, "declined")
    return stop(2, "no decision")


if __name__ == "__main__":
    try:
        code = main()
    except Exception:  # noqa: BLE001 - any crash here must read as a broken channel, not a refusal
        trace("fail unhandled error")
        code = 2
    sys.exit(code)
