"""Exercise the MCP approval probe over stdio with a scripted client."""
import json
import os
from pathlib import Path
from queue import Queue
import subprocess
import sys
import tempfile
import threading
import unittest

SERVER = Path(__file__).resolve().parents[1] / 'server/ansible_safe_mcp.py'


class ChatApprovalTest(unittest.TestCase):
    def start(self, capability, version='2025-11-25'):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        folder = Path(temporary.name)
        self.process = subprocess.Popen([sys.executable, '-B', str(SERVER)], text=True, stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        env={**os.environ, 'ASM_STATE': str(folder / 'state'),
                                             'ASM_PROJECT': str(folder / 'project')})
        self.addCleanup(self.close)
        self.messages = Queue()
        reader = threading.Thread(target=self.read, daemon=True)
        reader.start()
        self.send(id=1, method='initialize', params={'protocolVersion': version, 'capabilities': capability})
        self.assertEqual(self.receive()['result']['protocolVersion'], version)
        self.send(method='notifications/initialized')

    def read(self):
        for line in self.process.stdout:
            self.messages.put(json.loads(line))

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
        self.process.communicate(timeout=5)

    def send(self, **message):
        self.process.stdin.write(json.dumps({'jsonrpc': '2.0', **message}) + '\n')
        self.process.stdin.flush()

    def receive(self):
        return self.messages.get(timeout=8)

    def probe(self, request_id):
        self.send(id=request_id, method='tools/call', params={'name': 'approval_probe', 'arguments': {'timeout_s': 5}})
        return self.receive()

    def assert_outcome(self, result, tool_id, state):
        self.assertEqual(result['id'], tool_id)
        self.assertFalse(result['result']['isError'])
        self.assertEqual(result['result']['content'][0]['text'], f'Chat approval test: {state}. No hosts were contacted.')

    def test_explicit_decision_is_returned_to_the_originating_tool(self):
        self.start({'elicitation': {'form': {}}})
        first = self.probe(2)
        second = self.probe(3)
        self.assertEqual(first['method'], 'elicitation/create')
        self.assertEqual(first['params']['mode'], 'form')
        self.assertEqual(first['params']['requestedSchema']['required'], ['decision'])
        self.assertNotEqual(first['id'], second['id'])
        self.send(id=second['id'], result={'action': 'accept', 'content': {'decision': 'Approve once'}})
        self.assert_outcome(self.receive(), 3, 'approved')
        self.send(id=first['id'], result={'action': 'decline'})
        self.assert_outcome(self.receive(), 2, 'declined')

    def test_bare_automatic_accept_is_invalid(self):
        self.start({'elicitation': {}})
        request = self.probe(2)
        self.send(id=request['id'], result={'action': 'accept', 'content': {}})
        self.assert_outcome(self.receive(), 2, 'invalid')

    def test_missing_form_support_is_reported_without_request(self):
        self.start({'elicitation': {'url': {}}})
        self.assert_outcome(self.probe(2), 2, 'unsupported')

    def test_legacy_form_omits_mode(self):
        self.start({'elicitation': {}}, '2025-06-18')
        request = self.probe(2)
        self.assertNotIn('mode', request['params'])
        self.send(id=request['id'], result={'action': 'cancel'})
        self.assert_outcome(self.receive(), 2, 'dismissed')

    def test_parent_cancellation_cancels_the_card(self):
        self.start({'elicitation': {}})
        request = self.probe(2)
        self.send(method='notifications/cancelled', params={'requestId': 2})
        cancellation = self.receive()
        self.assertEqual(cancellation['method'], 'notifications/cancelled')
        self.assertEqual(cancellation['params']['requestId'], request['id'])
        self.send(id=request['id'], result={'action': 'accept', 'content': {'decision': 'Approve once'}})
        self.send(id=3, method='ping')
        self.assertEqual(self.receive()['id'], 3)

    def test_timeout_removes_card_and_ignores_late_decision(self):
        self.start({'elicitation': {}})
        request = self.probe(2)
        cancellation = self.receive()
        self.assertEqual(cancellation['method'], 'notifications/cancelled')
        self.assertEqual(cancellation['params']['requestId'], request['id'])
        self.assert_outcome(self.receive(), 2, 'expired')
        self.send(id=request['id'], result={'action': 'accept', 'content': {'decision': 'Approve once'}})
        self.send(id=3, method='ping')
        self.assertEqual(self.receive()['id'], 3)


if __name__ == '__main__':
    unittest.main()
