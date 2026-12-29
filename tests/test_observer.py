"""Offline confirmation tests with a temporary local observer and fake device modules."""
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'collections'))
from ansible_collections.mureev.confirmed.plugins.action.confirm import ActionModule, ActionBase
from ansible_collections.mureev.confirmed.plugins.module_utils import observer


class Observation(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.endpoint = os.path.join(directory.name, 'o')
        self.scope = dict(job='job', host='web', version='v', kind='linux', plan='r', planJobId='attempt', run='run')

    def test_round_trip(self):
        replies = []
        requests = []
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(self.endpoint)
            listener.listen()
            listener.settimeout(2)

            def serve():
                for variant in ('pass', 'replay', 'extra', 'deny', 'other-plan', 'pass', 'replay', 'pass', 'timeout'):
                    with listener.accept()[0] as peer:
                        peer.settimeout(2)
                        # Wait for the client's write shutdown before replying and closing.
                        with peer.makefile('rb') as stream:
                            body = stream.read(4097)
                        if len(body) > 4096 or body.count(b'\n') != 1 or not body.endswith(b'\n'):
                            return
                        requests.append(json.loads(body))
                        replies.append(b'PASS ' + hashlib.sha256(body).hexdigest().encode() + b'\n')
                        if variant == 'other-plan':
                            wrong = body.replace(b'"planJobId":"attempt"', b'"planJobId":"earlier"')
                            peer.sendall(b'PASS ' + hashlib.sha256(wrong).hexdigest().encode() + b'\n')
                        elif variant == 'timeout':
                            time.sleep(.15)
                        else:
                            peer.sendall({'replay': replies[0], 'extra': replies[-1] + b'x',
                                          'deny': b'DENY\n'}.get(variant, replies[-1]))

            worker = threading.Thread(target=serve)
            worker.start()
            self.assertTrue(observer.request(self.endpoint, self.scope, 'prepare'))
            for _ in range(4):
                self.assertFalse(observer.request(self.endpoint, self.scope, 'verify'))
            self.assertTrue(observer.request(self.endpoint, self.scope, 'verify'))
            self.assertFalse(observer.request(self.endpoint, self.scope, 'settle'))
            self.assertTrue(observer.request(self.endpoint, self.scope, 'settle'))
            self.assertFalse(observer.request(self.endpoint, self.scope, 'verify', timeout=.05))
            worker.join(3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(len({r['nonce'] for r in requests}), 9)
            self.assertEqual(requests[7]['phase'], 'settle')
            for request in requests:
                self.assertEqual(set(request['scope']), {'job', 'version', 'host', 'kind', 'plan', 'planJobId', 'run'})
                self.assertEqual(request['scope'], self.scope)
        self.assertFalse(observer.request(self.endpoint, self.scope, 'verify'))

    def test_prior_confirmation_is_not_fresh_evidence(self):
        action = ActionModule.__new__(ActionModule)
        action._task = SimpleNamespace(args=dict(id='job', require_observer=True), check_mode=False)
        action._module = Mock(return_value=dict(state='idle', last='confirmed earlier job'))
        with patch.object(ActionBase, 'run', return_value={}):
            result = action.run(task_vars=dict(inventory_hostname='web'))
        self.assertTrue(result['failed'])
        self.assertFalse(result['confirmed'])

    def test_wrong_device_receipt_cannot_inherit_requested_id(self):
        for receipt in ({}, dict(id='other'), dict(id='job', reverted=True), dict(id='job', confirmed=False)):
            action = ActionModule.__new__(ActionModule)
            action._task = SimpleNamespace(args=dict(id='job', require_observer=True), check_mode=False)
            action._connection = Mock()
            action._module = Mock(side_effect=[dict(state='armed', id='job'), {}, dict(state='confirmed', **receipt)])
            with patch.object(ActionBase, 'run', return_value={}), patch.dict(
                    os.environ, ASM_OBSERVATION=json.dumps([self.endpoint, self.scope])), patch.object(
                    observer, 'request', return_value=True):
                result = action.run(task_vars=dict(inventory_hostname='web'))
            self.assertTrue(result['failed'])
            self.assertFalse(result['confirmed'])

    def test_device_confirmation_boundary(self):
        for decision, host, outcome in ((True, 'web', 'confirm'), (False, 'web', 'revert'),
                                        (True, 'other', 'revert'), (None, 'web', 'revert')):
            action = ActionModule.__new__(ActionModule)
            action._task = SimpleNamespace(args=dict(id='job', require_observer=True), check_mode=False)
            action._connection = Mock()
            action._module = Mock(side_effect=[dict(state='armed', id='job'), {},
                                               dict(id='job', state='confirmed' if outcome == 'confirm' else 'reverted')])
            env = {} if decision is None else {'ASM_OBSERVATION': json.dumps([self.endpoint, self.scope])}
            with patch.object(ActionBase, 'run', return_value={}), patch.dict(os.environ, env, clear=True), \
                    patch.object(observer, 'request', return_value=decision) as request:
                result = action.run(task_vars=dict(inventory_hostname=host))
            self.assertEqual(action._module.call_args.args[0], 'mureev.confirmed.' + outcome)
            self.assertEqual(result['confirmed'], outcome == 'confirm')
            if decision is not None and host == 'web':
                request.assert_called_once_with(self.endpoint, self.scope, 'verify')
            else:
                request.assert_not_called()


if __name__ == '__main__':
    unittest.main()
