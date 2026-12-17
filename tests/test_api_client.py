"""Draft tests for scripts/api_client.py signing against the app ingest.

To be placed in tests/ and run only after explicit confirmation to
process the repository content. Uses a synthetic target key created
through the app's own Admin flow in a temp DB; no real keys.
"""
import hashlib
import hmac
import importlib.util
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from siem_dashboard.app import create_app  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    'api_client',
    os.path.join(os.path.dirname(__file__), '..', 'scripts',
                 'api_client.py'))
api_client = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api_client)


class ApiClientSigningTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = create_app({
            'TESTING': True,
            'DB_PATH': os.path.join(self.tmp.name, 'test.db'),
            'SECRET_KEY': 'test-secret',
            'LAB_MODE': False,
        })
        self.client = self.app.test_client()
        from siem_dashboard.app import create_user
        create_user(self.app.config['DB_PATH'], 'admin',
                    'Synthetic-Test-123!', 'Admin')
        # log in and create a target to get a real synthetic key once
        self.client.get('/login')
        with self.client.session_transaction() as sess:
            csrf = sess['csrf']
        self.client.post('/login', data={
            'username': 'admin', 'password': 'Synthetic-Test-123!',
            'csrf_token': csrf})
        with self.client.session_transaction() as sess:
            csrf = sess['csrf']
        resp = self.client.post('/targets', data={
            'name': 'demo', 'url': '', 'csrf_token': csrf})
        html = resp.get_data(as_text=True)
        # key shown once in page; extract keyid.secret shape
        import re
        m = re.search(r'([0-9a-f]{12}\.[A-Za-z0-9_\-]{20,})', html)
        self.assertIsNotNone(m, 'target key not shown once')
        self.api_key = m.group(1)

    def tearDown(self):
        self.tmp.cleanup()

    def _post_signed(self, event):
        req = api_client.build_request('http://127.0.0.1:5000',
                                       self.api_key, event)
        return self.client.post(
            '/api/v2/ingest', data=req.data,
            headers=dict(req.header_items()))

    def test_signed_event_accepted_then_duplicate(self):
        event = {'event_id': 'evt-client-1',
                 'event_type': 'login_failed', 'username': 'test_user'}
        resp = self._post_signed(event)
        self.assertEqual(resp.status_code, 202)
        resp2 = self._post_signed(event)
        self.assertEqual(resp2.status_code, 200)
        self.assertEqual(resp2.get_json()['status'], 'duplicate')

    def test_bad_signature_rejected(self):
        event = {'event_id': 'evt-client-2',
                 'event_type': 'login_failed'}
        req = api_client.build_request('http://127.0.0.1:5000',
                                       self.api_key, event)
        headers = dict(req.header_items())
        headers['X-signature'] = '0' * 64
        resp = self.client.post('/api/v2/ingest', data=req.data,
                                headers=headers)
        self.assertEqual(resp.status_code, 401)

    def test_sign_formula_matches_server(self):
        body = json.dumps({'event_id': 'x'}, separators=(',', ':')).encode()
        expected = hmac.new(self.api_key.encode(), b'123.' + body,
                            hashlib.sha256).hexdigest()
        self.assertEqual(api_client.sign(self.api_key, 123, body), expected)


if __name__ == '__main__':
    unittest.main()
