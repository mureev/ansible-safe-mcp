"""Exercise the shared queue and the HTTPS WebAuthn ceremonies without any Ansible targets."""
import hashlib
from http.client import HTTPSConnection
import json
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import bytes_to_base64url

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'server'))
import phone_approval as phone
from phone_approval_service import Service


class PhoneApprovalTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = tempfile.TemporaryDirectory()
        cls.addClassCleanup(fixture.cleanup)
        cls.folder = Path(fixture.name).resolve()
        cls.cert, cls.key = cls.folder / 'cert.pem', cls.folder / 'key.pem'
        subprocess.run(['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                        '-keyout', str(cls.key), '-out', str(cls.cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def setUp(self):
        # Bind once, then use the selected port as the WebAuthn origin.
        self.token = secrets.token_urlsafe(32)
        self.server = Service(('127.0.0.1', 0), None, self.token)
        self.addCleanup(self.server.server_close)
        self.port = self.server.server_port
        self.origin = f'https://localhost:{self.port}'
        self.store = phone.Store.initialize(self.folder / secrets.token_hex(4), self.origin)
        self.server.store = self.store
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, self.key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True, do_handshake_on_connect=False)
        worker = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(self.server.shutdown)
        self.credentials = ec.generate_private_key(ec.SECP256R1())
        self.identifier = secrets.token_bytes(32)
        self.counter = 0
        self.review = phone.review_id('a' * 64, {}, 600)
        self.display = {'playbook': 'playbooks/example.yml', 'host': 'lab', 'job': 'sample',
                        'version': 'a' * 64, 'window': '10m'}

    def http(self, path, body=None, *, origin=None):
        ctx = ssl.create_default_context(cafile=str(self.cert))
        connection = HTTPSConnection('localhost', self.port, context=ctx, timeout=3)
        try:
            if body is None:
                connection.request('GET', path)
            else:
                connection.request('POST', path, json.dumps(body), {
                    'Content-Type': 'application/json', 'Origin': origin or self.origin,
                })
            response = connection.getresponse()
            return response.status, response.read().decode()
        finally:
            connection.close()

    def authenticator(self, challenge, kind, *, uv=True, origin=None):
        client_data = json.dumps({'type': 'webauthn.' + kind, 'challenge': challenge,
                                  'origin': origin or self.origin, 'crossOrigin': False}).encode()
        flag = 0x01 | (0x04 if uv else 0)
        if kind == 'get':
            self.counter += 1
        else:
            flag |= 0x40
        auth_data = hashlib.sha256(b'localhost').digest() + bytes([flag]) + self.counter.to_bytes(4, 'big')
        response = {'clientDataJSON': bytes_to_base64url(client_data)}
        if kind == 'get':
            signature = self.credentials.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
            response.update(authenticatorData=bytes_to_base64url(auth_data), signature=bytes_to_base64url(signature))
        else:
            public = self.credentials.public_key().public_numbers()
            cose = {1: 2, 3: -7, -1: 1, -2: public.x.to_bytes(32, 'big'), -3: public.y.to_bytes(32, 'big')}
            auth_data += bytes(16) + len(self.identifier).to_bytes(2, 'big') + self.identifier + cbor2.dumps(cose)
            response['attestationObject'] = bytes_to_base64url(cbor2.dumps({
                'fmt': 'none', 'attStmt': {}, 'authData': auth_data,
            }))
        identifier = bytes_to_base64url(self.identifier)
        return {'id': identifier, 'rawId': identifier, 'type': 'public-key', 'response': response}

    def enroll(self):
        route = f'/enroll/{self.token}'
        self.assertEqual(self.http(route)[0], 200)
        for uv, expected in ((False, 409), (True, 200)):
            code, raw = self.http(route + '/options', {})
            self.assertEqual(code, 200)
            options = json.loads(raw)
            self.assertEqual(options['authenticatorSelection']['userVerification'], 'required')
            payload = self.authenticator(options['challenge'], 'create', uv=uv)
            self.assertEqual(self.http(route + '/finish', payload)[0], expected)
        self.assertEqual(self.http(route)[0], 404)

    def options(self, route):
        status, content = self.http(route + '/options', {})
        self.assertEqual(status, 200)
        options = json.loads(content)
        self.assertEqual(options['userVerification'], 'required')
        return options['challenge']

    def test_decisions_are_authenticated_for_the_exact_request_and_choice(self):
        self.enroll()
        self.store.allow(self.review, 'Refresh <config>')
        # Represent two local MCP processes sharing the same store.
        other = phone.Store(self.store.path)
        first = self.store.publish(self.review, self.display)
        second = other.publish(self.review, {**self.display, 'job': 'another job'})
        route = f'/request/{first}'
        code, page = self.http(route)
        self.assertEqual(code, 200)
        self.assertIn('Refresh &lt;config&gt;', page)
        self.assertEqual(self.http(route + '/approve/options', {}, origin='https://other.invalid')[0], 403)
        self.assertEqual(self.http(route + '/approve/finish', {})[0], 409)
        approve = route + '/approve'
        deny = f'/request/{second}/deny'
        self.http(f'/request/{second}/approve/options', {})
        challenge = self.options(approve)
        self.assertEqual(self.http(approve + '/finish', self.authenticator(challenge, 'get', uv=False))[0], 409)
        wrong_origin = self.authenticator(challenge, 'get', origin='https://other.invalid')
        self.assertEqual(self.http(approve + '/finish', wrong_origin)[0], 409)
        valid = self.authenticator(challenge, 'get')
        self.assertEqual(self.http(f'/request/{second}/approve/finish', valid)[0], 409)
        self.assertEqual(self.http(route + '/deny/finish', valid)[0], 409)
        self.assertEqual(self.http(approve + '/finish', valid)[0], 200)
        self.assertEqual(self.http(approve + '/finish', valid)[0], 409)
        self.assertEqual(self.store.claim(first), 'approve')
        self.assertEqual(self.store.claim(first), 'expired')
        self.assertIsNone(other.claim(second))
        rejected = self.authenticator(self.options(deny), 'get')
        self.assertEqual(self.http(deny + '/finish', rejected)[0], 200)
        self.assertEqual(other.claim(second), 'deny')

    def test_expiry_revocation_and_scope_changes_fail_closed(self):
        self.store.allow(self.review, 'Refresh config')
        with self.assertRaisesRegex(ValueError, 'no phone passkey'):
            self.store.publish(self.review, self.display)
        self.enroll()
        for variant in (phone.review_id('b' * 64, {}, 600), phone.review_id('a' * 64, {'v': 1}, 600),
                        phone.review_id('a' * 64, {}, 601)):
            self.assertIsNone(self.store.publish(variant, self.display))
        expired = self.store.publish(self.review, self.display, ttl=-1)
        self.assertEqual(self.http(f'/request/{expired}')[0], 404)
        self.assertEqual(self.store.claim(expired), 'expired')
        pending = self.store.publish(self.review, self.display)
        self.store.disallow(self.review)
        self.assertEqual(self.store.claim(pending), 'expired')
        self.assertIsNone(self.store.publish(self.review, self.display))


if __name__ == '__main__':
    unittest.main()
