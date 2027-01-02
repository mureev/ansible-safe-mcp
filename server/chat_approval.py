"""Send a form to the MCP client while its tool call is in progress."""

from dataclasses import dataclass, field
import re
import secrets
import threading
import time

import redact

ACCESS_CHOICE = "Allow access changes for 1 hour"
HOUR_CHOICE = "Allow for 1 hour"


def approval_stop(how):
    """Describe what the approval transport reported, without guessing who answered."""
    if how == "approver declined":
        return "declined in the approver"
    if how == "request cancelled":
        return "cancelled with the request; no decision was made"
    if how.startswith("approver "):
        detail = how.split(":", 1)[1].strip() if ":" in how else how
        return "the approval channel failed (%s); no decision was made" % detail
    return {
        "chat approval declined": "chat approval declined in the form",
        "chat approval not-approved": "chat approval not received (the client returned decline)",
        "chat approval unsupported": "chat approval unsupported by this client connection",
        "chat approval unavailable": "chat approval unavailable (the client returned an error)",
        "chat approval dismissed": "chat approval dismissed",
        "chat approval expired": "chat approval expired before a decision arrived",
        "chat approval cancelled": "chat approval cancelled with the request",
        "chat approval invalid": "chat approval invalid (no valid decision returned)",
    }.get(how, "approval not received (%s)" % how if how else "approval not received")


def _inline(value):
    text = str(value)
    return (
        "".join(char if char.isprintable() else repr(char)[1:-1] for char in text)
        or '""'
    )


def hour_message(project):
    return redact.redact(
        f"Ansible Safe · Project {_inline(project)} · This chat only\n"
        "All registered hosts. Playbooks, one-off commands and checks can run as administrator.\n"
        "New host keys and required approvals still need your confirmation.\n"
        "Say “Revoke access” to block new runs. Active jobs continue."
    )


def apply_message(playbook, host, window):
    name = _inline(playbook.removeprefix("playbooks/"))
    return redact.redact(f"Run once on {host}?\n{name}\nRollback · {window}")


def apply_details(window, *, reason, params, tags, checks, paths, services):
    lines = []
    reason = " ".join(redact.redact(reason).split())
    if reason:
        lines.append(f"Why · {_inline(reason)}")
    lines.append(f"Rollback window · {window}")
    if checks == ["ssh"]:
        lines.append("Verify · SSH")
    else:
        lines.extend(("", "Verification", *(f"• {_inline(check)}" for check in checks)))
    tag_labels = {"--tags": "Run tags", "--skip-tags": "Skip tags"}
    for flag, value in zip(tags[::2], tags[1::2]):
        lines.append(f"{tag_labels[flag]} · {_inline(value)}")
    if params:
        lines.extend(
            (
                "",
                "Parameters",
                *(
                    f"• {_inline(key)} = {_inline(value)}"
                    for key, value in params.items()
                ),
            )
        )
    for label, values in (
        ("Additional rollback paths", paths),
        ("Restart on rollback", services),
    ):
        if values:
            lines.extend(("", label, *(f"• {_inline(value)}" for value in values)))
    return redact.redact("\n".join(lines))


def check_message(name, hosts, account):
    return f"Run check on {hosts}?\n{name} · {account}"


def host_approval_message(title, details, fingerprint_output):
    fingerprints = re.findall(
        r"(?<!\S)SHA256:[A-Za-z0-9+/]{43}(?!\S)", fingerprint_output
    )
    if not fingerprints:
        return ""
    # These are public SSH fingerprints for the user's comparison. Mask the rest of the text normally.
    return (
        redact.redact(f"{title}\n\n{details}")
        + "\n\nSSH key fingerprints\n"
        + "\n".join(fingerprints)
    )


@dataclass
class _Form:
    deadline: float
    wall: float
    choice: str
    id: str = field(default_factory=lambda: "approval-" + secrets.token_hex(16))
    ready: threading.Event = field(default_factory=threading.Event)
    outcome: str | None = None
    approved_at: tuple | None = None


@dataclass(eq=False)
class Request:
    tool_id: str | int
    form: _Form | None = None
    outcome: str | None = None
    approved_at: tuple | None = None
    cancelled: bool = False
    thread_id: str | None = None


class ChatApproval:
    def __init__(self, send):
        self.send = send
        self.version = None
        self.supported = False
        self.lock = threading.Lock()
        self.requests = set()
        self.pending = {}

    def configure(self, version, capabilities):
        self.version = version
        mode = (
            capabilities.get("elicitation") if isinstance(capabilities, dict) else None
        )
        self.supported = (
            version in ("2025-11-25", "2025-06-18")
            and isinstance(mode, dict)
            and (not mode or isinstance(mode.get("form"), dict))
        )

    def begin(self, tool_id):
        request = Request(tool_id)
        with self.lock:
            self.requests.add(request)
        return request

    def cancelled(self, request):
        with self.lock:
            return request.cancelled

    def finish(self, request):
        with self.lock:
            self.requests.discard(request)
            if request.form is not None:
                self.pending.pop(request.form.id, None)
                request.cancelled = True
                request.form.ready.set()
            return "cancelled" if request.cancelled else request.outcome

    def confirm(
        self,
        request,
        message,
        timeout,
        *,
        session=False,
        access=False,
        observed_seconds=None,
    ):
        choice = HOUR_CHOICE if session else "Approve once"
        if access:
            choice = ACCESS_CHOICE
        if observed_seconds is not None:
            duration = (
                f"{observed_seconds} sec"
                if observed_seconds % 60
                else f"{observed_seconds // 60} min"
            )
            choice = f"Allow multiple plans for {duration}"
        params = {
            "message": message,
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "decision": {
                        "type": "string",
                        "title": "Allow access for one hour from approval?"
                        if session
                        else "Decision",
                        "enum": ["Decline", choice],
                    },
                },
                "required": ["decision"],
            },
        }
        if self.version == "2025-11-25":
            params["mode"] = "form"
        with self.lock:
            if request.cancelled:
                return "cancelled"
            if request not in self.requests or request.form is not None:
                return "invalid"
            if not self.supported:
                request.outcome = "unsupported"
                return request.outcome
            form = _Form(time.monotonic() + timeout, time.time() + timeout, choice)
            request.form = form
            self.pending[form.id] = form
        try:
            self.send(
                {
                    "jsonrpc": "2.0",
                    "id": form.id,
                    "method": "elicitation/create",
                    "params": params,
                }
            )
            form.ready.wait(max(0, form.deadline - time.monotonic()))
        finally:
            with self.lock:
                outcome = (
                    "cancelled" if request.cancelled else (form.outcome or "expired")
                )
                request.outcome = outcome
                request.approved_at = form.approved_at
                request.form = None
                self.pending.pop(form.id, None)
        if outcome in ("expired", "cancelled"):
            self.send(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {
                        "requestId": form.id,
                        "reason": "Approval timed out or the tool call was cancelled",
                    },
                }
            )
        return outcome

    def resolve(self, message):
        request_id = message.get("id")
        if not isinstance(request_id, str):
            return
        result = message.get("result")
        outcome = "invalid"
        reply = message.get("jsonrpc") == "2.0" and "method" not in message
        if reply and isinstance(result, dict) and "error" not in message:
            action = result.get("action")
            if action == "accept":
                content = result.get("content")
                outcome = (
                    "declined" if content == {"decision": "Decline"} else "accepted"
                )
            elif action == "decline":
                # The client may send this without displaying a form. Only the explicit choice is attributed
                # to the form; both responses stop the operation.
                outcome = "not-approved"
            elif action == "cancel":
                outcome = "dismissed"
        elif (
            reply and isinstance(message.get("error"), dict) and "result" not in message
        ):
            outcome = "unavailable"
        with self.lock:
            form = self.pending.get(request_id)
            if form is not None and form.outcome is None:
                if outcome == "accepted":
                    outcome = (
                        "approved"
                        if content == {"decision": form.choice}
                        else "invalid"
                    )
                wall, tick = time.time(), time.monotonic()
                form.outcome = (
                    outcome if tick < form.deadline and wall < form.wall else "expired"
                )
                if form.outcome == "approved":
                    form.approved_at = wall, tick
                form.ready.set()

    def cancel(self, tool_id):
        with self.lock:
            for request in self.requests:
                if request.tool_id == tool_id:
                    request.cancelled = True
                    if request.form is not None:
                        request.form.ready.set()
