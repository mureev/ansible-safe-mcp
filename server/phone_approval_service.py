#!/usr/bin/env python3
"""HTTPS passkey approval page. Run on a private interface on the MCP controller."""
import argparse
import hmac
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import re
import secrets
import ssl
import threading
import time

from phone_approval import IDENTIFIER, REQUEST_TTL, Store


REQUEST_ROUTE = re.compile(rf'/request/({IDENTIFIER})(?:/(approve|deny)/(options|finish))?')
ENROLL_ROUTE = re.compile(rf'/enroll/({IDENTIFIER})(?:/(options|finish))?')
SCRIPT = Path(__file__).with_suffix('.js')


def page(title, fields, actions):
    details = ''.join(f'<dt>{escape(label)}</dt><dd>{escape(str(value))}</dd>' for label, value in fields.items())
    buttons = ''.join(f'<button type="button" data-action="{action}">{label}</button>' for action, label in actions)
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}</title><script src="/approval.js" defer></script>
<style>
:root {{color-scheme:light dark;font:17px system-ui,sans-serif}} body {{max-width:38rem;margin:3rem auto;padding:0 1rem}}
h1 {{font-size:1.55rem}} dt {{font-weight:600;margin-top:.75rem}} dd {{margin:.25rem 0;white-space:pre-wrap;overflow-wrap:anywhere}}
button {{min-height:44px;font:inherit;padding:.45rem 1rem;margin:.75rem .5rem 0 0}}
</style></head><body><main><h1>{escape(title)}</h1><dl>{details}</dl>{buttons}
<p id="status" role="status" aria-live="polite"></p></main></body></html>'''


class Service(ThreadingHTTPServer):
    def __init__(self, address, store, enroll_token=None):
        if ipaddress.ip_address(address[0]).version == 6:
            import socket
            self.address_family = socket.AF_INET6
        super().__init__(address, Handler)
        self.store = store
        self.enroll_token = enroll_token
        self.enroll_deadline = time.monotonic() + REQUEST_TTL
        self.enroll_challenge = None
        self.enroll_lock = threading.Lock()

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(8)
        return connection, address

    def enrollment_open(self, identifier):
        if not self.enroll_token or not hmac.compare_digest(identifier, self.enroll_token):
            return False
        with self.store.connect() as db:
            return time.monotonic() < self.enroll_deadline and self.store.credential(db) is None

    def enrollment_options(self):
        from webauthn import generate_registration_options, options_to_json
        from webauthn.helpers.structs import AuthenticatorSelectionCriteria, ResidentKeyRequirement, UserVerificationRequirement

        self.enroll_challenge = secrets.token_bytes(32)
        return options_to_json(generate_registration_options(
            rp_id=self.store.rp_id, rp_name='Ansible Safe', user_name='owner', user_display_name='Owner',
            challenge=self.enroll_challenge, timeout=60000,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED),
        ))

    def finish_enrollment(self, payload):
        from webauthn import verify_registration_response
        from webauthn.helpers.exceptions import WebAuthnException

        challenge, self.enroll_challenge = self.enroll_challenge, None
        if challenge is None:
            return False
        try:
            verified = verify_registration_response(
                credential=payload, expected_challenge=challenge, expected_origin=self.store.origin,
                expected_rp_id=self.store.rp_id, require_user_verification=True,
            )
        except (WebAuthnException, ValueError, TypeError, KeyError):
            return False
        return time.monotonic() < self.enroll_deadline and self.store.enroll(
            verified.credential_id, verified.credential_public_key, verified.sign_count)

    def approval_options(self, identifier, choice):
        from webauthn import generate_authentication_options, options_to_json
        from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

        with self.store.connect() as db:
            credential = self.store.credential(db)
        challenge = self.store.challenge(identifier, choice) if credential else None
        if challenge is None:
            return None
        return options_to_json(generate_authentication_options(
            rp_id=self.store.rp_id, challenge=challenge, timeout=60000,
            allow_credentials=[PublicKeyCredentialDescriptor(id=credential[0])],
            user_verification=UserVerificationRequirement.REQUIRED,
        ))

    def finish_approval(self, identifier, choice, payload):
        from webauthn import verify_authentication_response
        from webauthn.helpers.exceptions import WebAuthnException

        def verify(challenge, credential):
            credential_id, public_key, sign_count = credential
            try:
                verified = verify_authentication_response(
                    credential=payload, expected_challenge=challenge, expected_origin=self.store.origin,
                    expected_rp_id=self.store.rp_id, credential_public_key=public_key,
                    credential_current_sign_count=sign_count, require_user_verification=True,
                )
            except (WebAuthnException, ValueError, TypeError, KeyError):
                return None
            return verified.new_sign_count if hmac.compare_digest(verified.credential_id, credential_id) else None

        return self.store.decide(identifier, choice, verify)


class Handler(BaseHTTPRequestHandler):
    server_version = 'AnsibleSafe'
    sys_version = ''

    def log_message(self, *_):
        pass  # URLs carry private per-request identifiers.

    def send(self, status, content, content_type='text/plain'):
        body = content.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', content_type + '; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Strict-Transport-Security', 'max-age=86400')
        self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'self'; connect-src 'self'; "
                         "style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get_all('Host') != [self.server.store.authority]:
            return self.send(400, 'Wrong host.')
        if self.path == '/approval.js':
            return self.send(200, SCRIPT.read_text(encoding='utf-8'), 'text/javascript')
        match = REQUEST_ROUTE.fullmatch(self.path)
        if match and not match[2]:
            data = self.server.store.pending(match[1])
            if data is not None:
                fields = {label: data[key] for key, label in (
                    ('summary', 'Change'), ('playbook', 'Playbook'), ('host', 'Host'), ('version', 'Version'),
                    ('job', 'Job'), ('window', 'Rollback window'))}
                return self.send(200, page('Approve an Ansible change', fields,
                                           [('approve', 'Approve'), ('deny', 'Deny')]), 'text/html')
        match = ENROLL_ROUTE.fullmatch(self.path)
        if match and not match[2] and self.server.enrollment_open(match[1]):
            return self.send(200, page('Enroll an approval passkey', {}, [('enroll', 'Create passkey')]), 'text/html')
        self.send(404, 'The request is unavailable, expired, or already decided.')

    def do_POST(self):
        if (self.headers.get_all('Host') != [self.server.store.authority]
                or self.headers.get_all('Origin') != [self.server.store.origin]):
            return self.send(403, 'Wrong origin.')
        lengths = self.headers.get_all('Content-Length') or []
        if (self.headers.get_content_type() != 'application/json' or self.headers.get('Transfer-Encoding')
                or len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,6}', lengths[0]) or int(lengths[0]) > 32768):
            return self.send(400, 'Expected a JSON body up to 32 KiB.')
        try:
            payload = json.loads(self.rfile.read(int(lengths[0])))
        except (ValueError, RecursionError, TimeoutError):
            return self.send(400, 'Invalid JSON.')
        if not isinstance(payload, dict):
            return self.send(400, 'Expected a JSON object.')
        match = REQUEST_ROUTE.fullmatch(self.path)
        if match and match[3] == 'options':
            options = self.server.approval_options(match[1], match[2])
            if options is not None:
                return self.send(200, options, 'application/json')
        if match and match[3] == 'finish':
            if self.server.finish_approval(match[1], match[2], payload):
                return self.send(200, '{}', 'application/json')
            return self.send(409, 'Passkey or request could not be verified.')
        match = ENROLL_ROUTE.fullmatch(self.path)
        if match and match[2]:
            with self.server.enroll_lock:
                if self.server.enrollment_open(match[1]):
                    if match[2] == 'options':
                        return self.send(200, self.server.enrollment_options(), 'application/json')
                    if self.server.finish_enrollment(payload):
                        return self.send(200, '{}', 'application/json')
                    return self.send(409, 'Passkey enrollment failed.')
        self.send(404, 'The request is unavailable, expired, or already decided.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dir', required=True, help='Private approval directory, outside the project')
    commands = parser.add_subparsers(dest='command', required=True)
    initialize = commands.add_parser('init')
    initialize.add_argument('--origin', required=True)
    allow = commands.add_parser('allow')
    allow.add_argument('review_id')
    allow.add_argument('--summary', required=True, help='Owner-reviewed, non-sensitive description shown to the phone')
    disallow = commands.add_parser('disallow')
    disallow.add_argument('review_id')
    serve = commands.add_parser('serve')
    serve.add_argument('--bind', default='127.0.0.1')
    serve.add_argument('--port', type=int, default=443)
    serve.add_argument('--cert', required=True)
    serve.add_argument('--key', required=True)
    serve.add_argument('--enroll', action='store_true', help='Print a one-time enrollment URL to this terminal')
    options = parser.parse_args()
    if options.command == 'init':
        Store.initialize(options.dir, options.origin)
        return
    store = Store(options.dir)
    if options.command == 'allow':
        store.allow(options.review_id, options.summary)
        return
    if options.command == 'disallow':
        store.disallow(options.review_id)
        return
    import webauthn  # only the phone service requires this optional dependency

    address = ipaddress.ip_address(options.bind)
    if not (address.is_loopback or address.is_private) or address.is_unspecified or address.is_multicast:
        parser.error('bind to one private or loopback address')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(options.cert, options.key)
    token = secrets.token_urlsafe(32) if options.enroll else None
    if token:
        with store.connect() as db:
            if store.credential(db) is not None:
                parser.error('a passkey is already enrolled')
    with Service((options.bind, options.port), store, token) as service:
        service.socket = context.wrap_socket(service.socket, server_side=True, do_handshake_on_connect=False)
        print(f'Listening for {store.origin}', flush=True)
        if token:
            print(f'Enroll within {REQUEST_TTL} seconds: {store.origin}/enroll/{token}', flush=True)
        try:
            service.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
