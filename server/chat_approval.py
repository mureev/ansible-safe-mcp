"""Send a form to the MCP client while its tool call is in progress."""
from dataclasses import dataclass, field
import secrets
import threading
import time

import redact


def _inline(value):
    text = str(value)
    return ''.join(char if char.isprintable() else repr(char)[1:-1] for char in text) or '""'


def apply_message(playbook, host, window, *, show_plan):
    name = _inline(playbook.removeprefix('playbooks/'))
    if len(name) > 48:
        name = f'{name[:21]}…{name[-26:]}'
        show_plan = True
    rollback = f'Rollback · {window}'
    if show_plan:
        rollback += ' · See Plan'
    return redact.redact(f'Run once on {host}?\n{name}\n{rollback}')


def apply_details(window, *, reason, params, tags, checks, paths, services):
    lines = []
    reason = ' '.join(redact.redact(reason).split())
    if reason:
        lines.append(f'Why · {_inline(reason)}')
    lines.append(f'Rollback window · {window}')
    if checks == ['ssh']:
        lines.append('Verify · SSH')
    else:
        lines.extend(('', 'Verification', *(f'• {_inline(check)}' for check in checks)))
    tag_labels = {'--tags': 'Run tags', '--skip-tags': 'Skip tags'}
    for flag, value in zip(tags[::2], tags[1::2]):
        lines.append(f'{tag_labels[flag]} · {_inline(value)}')
    if params:
        lines.extend(('', 'Parameters', *(f'• {_inline(key)} = {_inline(value)}' for key, value in params.items())))
    for label, values in (('Additional rollback paths', paths), ('Restart on rollback', services)):
        if values:
            lines.extend(('', label, *(f'• {_inline(value)}' for value in values)))
    return redact.redact('\n'.join(lines))


def check_message(name, host):
    return f'Run check on {host} as root?\n{name}'


@dataclass
class Request:
    tool_id: str | int
    id: str = field(default_factory=lambda: 'approval-' + secrets.token_hex(16))
    ready: threading.Event = field(default_factory=threading.Event)
    outcome: str | None = None
    deadline: float | None = None
    consumed: bool = False


class ChatApproval:
    def __init__(self, send):
        self.send = send
        self.version = None
        self.supported = False
        self.lock = threading.Lock()
        self.pending = {}

    def configure(self, version, capabilities):
        self.version = version
        mode = capabilities.get('elicitation') if isinstance(capabilities, dict) else None
        self.supported = (version in ('2025-11-25', '2025-06-18') and isinstance(mode, dict)
                          and (not mode or isinstance(mode.get('form'), dict)))

    def begin(self, tool_id):
        request = Request(tool_id)
        with self.lock:
            self.pending[request.id] = request
        return request

    def finish(self, request):
        with self.lock:
            self.pending.pop(request.id, None)
            return request.outcome

    def confirm(self, request, message, timeout):
        if not self.supported:
            return 'unsupported'
        params = {'message': message, 'requestedSchema': {
            'type': 'object', 'properties': {
                'decision': {'type': 'string', 'title': 'Decision', 'enum': ['Decline', 'Approve once']},
            }, 'required': ['decision'],
        }}
        if self.version == '2025-11-25':
            params['mode'] = 'form'
        with self.lock:
            if request.outcome is not None:
                return request.outcome
            request.deadline = time.monotonic() + timeout
            self.send({'jsonrpc': '2.0', 'id': request.id, 'method': 'elicitation/create', 'params': params})
        request.ready.wait(max(0, request.deadline - time.monotonic()))
        with self.lock:
            if request.outcome is None:
                request.outcome = 'expired'
            outcome = request.outcome
            request.consumed = True
        if outcome in ('expired', 'cancelled'):
            self.send({'jsonrpc': '2.0', 'method': 'notifications/cancelled',
                       'params': {'requestId': request.id, 'reason': 'Approval timed out or the tool call was cancelled'}})
        return outcome

    def resolve(self, message):
        request_id = message.get('id')
        if not isinstance(request_id, str):
            return
        result = message.get('result')
        outcome = 'invalid'
        if isinstance(result, dict) and 'error' not in message:
            action = result.get('action')
            if action == 'accept':
                content = result.get('content')
                if content == {'decision': 'Approve once'}:
                    outcome = 'approved'
                elif content == {'decision': 'Decline'}:
                    outcome = 'declined'
            elif action == 'decline':
                outcome = 'declined'
            elif action == 'cancel':
                outcome = 'dismissed'
        elif 'error' in message:
            outcome = 'unavailable'
        with self.lock:
            request = self.pending.get(request_id)
            if request is not None and request.deadline is not None and request.outcome is None:
                request.outcome = outcome if time.monotonic() < request.deadline else 'expired'
                request.ready.set()

    def cancel(self, tool_id):
        with self.lock:
            for request in self.pending.values():
                if request.tool_id == tool_id and not request.consumed:
                    request.outcome = 'cancelled'
                    request.ready.set()
