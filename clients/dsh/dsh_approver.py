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

A one-line trace per call lands in ~/.dsh/ansible-safe-approver.log (titles and outcomes
only, never the full request text) so a failing bridge can be diagnosed without the
server's captured stderr.
"""
import json
import os
import socket
import sys
import time

HOME = os.environ.get("DSH_HOME", os.path.expanduser("~/.dsh"))
SOCK = os.environ.get("ASM_DSH_APPROVAL_SOCK", os.path.join(HOME, "ansible-safe-approval.sock"))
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
        pass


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
    try:
        request = json.load(sys.stdin)
    except Exception as exc:  # noqa: BLE001 - anything here is a denial
        return stop(2, "unreadable request: %s" % exc)
    if not isinstance(request, dict):
        return stop(2, "request is not an object")
    title = request.get("title")
    text = request.get("text")
    if not isinstance(title, str) or not title.strip() or not isinstance(text, str):
        return stop(2, "request has no title or text")

    short = title.strip()[:80].replace("\n", " ")
    try:
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(wait)
        conn.connect(SOCK)
        conn.sendall((json.dumps({"title": title, "text": text}) + "\n").encode("utf-8"))
        buffer = b""
        while not buffer.endswith(b"\n"):
            chunk = conn.recv(4096)
            if not chunk:
                break
            buffer += chunk
        conn.close()
    except Exception as exc:  # noqa: BLE001 - no bridge, no approval
        return stop(2, "bridge unavailable for %r: %s" % (short, exc))

    try:
        answer = json.loads(buffer.decode("utf-8") or "{}")
    except Exception as exc:  # noqa: BLE001
        return stop(2, "unreadable answer for %r: %s" % (short, exc))
    if not isinstance(answer, dict):
        return stop(2, "answer is not an object")

    if answer.get("decision") == "approve":
        trace("approve %r" % short)
        return 0
    if answer.get("decision") == "deny" and answer.get("outcome") == "rejected":
        return stop(1, "%r: declined" % short)
    # A timeout, a withdrawn request or an unavailable answerer is not a decision.
    return stop(2, "no decision for %r (%s)" % (short, answer.get("why") or answer.get("outcome") or "empty answer"))


if __name__ == "__main__":
    try:
        code = main()
    except Exception:  # noqa: BLE001 - any crash here must read as a broken channel, not a refusal
        trace("fail unhandled error")
        code = 2
    sys.exit(code)
