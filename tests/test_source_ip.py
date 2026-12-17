"""Actor source_ip reported by the HMAC-authenticated connector.

The dashboard accepts a validated source_ip from the signed event
body (the real client IP the connector saw at login) and keeps the
ingest connection address separately in ingest_ip. Missing or
invalid values fall back to the connection address. Synthetic
target key in a temp DB; no real keys, nothing leaves the machine.
"""
import importlib.util
import os
import re
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from siem_dashboard.app import create_app, create_user  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    'api_client',
    os.path.join(os.path.dirname(__file__), '..', 'scripts',
                 'api_client.py'))
api_client = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api_client)


class SourceIpTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, 'test.db')
        self.app = create_app({
            'TESTING': True,
            'DB_PATH': self.db_path,
            'SECRET_KEY': 'test-secret',
            'LAB_MODE': False,
        })
        self.client = self.app.test_client()
        create_user(self.db_path, 'admin', 'Synthetic-Test-123!',
                    'Admin')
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
        m = re.search(r'([0-9a-f]{12}\.[A-Za-z0-9_\-]{20,})',
                      resp.get_data(as_text=True))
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

    def _stored(self, event_id):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            'SELECT source_ip, ingest_ip FROM events WHERE event_id=?',
            (event_id,)).fetchone()
        conn.close()
        return row

    def test_valid_ipv4_recorded_as_actor_ip(self):
        resp = self._post_signed({
            'event_id': 'evt-ip-1', 'event_type': 'login_success',
            'username': 'test_user', 'source_ip': '203.0.113.7'})
        self.assertEqual(resp.status_code, 202)
        row = self._stored('evt-ip-1')
        self.assertEqual(row['source_ip'], '203.0.113.7')
        # connection address kept separately for audit
        self.assertEqual(row['ingest_ip'], '127.0.0.1')

    def test_two_logins_different_ips_both_visible(self):
        # simulates the same user logging in without VPN, then with VPN
        self._post_signed({
            'event_id': 'evt-ip-2a', 'event_type': 'login_success',
            'username': 'test_user', 'source_ip': '197.51.100.23'})
        self._post_signed({
            'event_id': 'evt-ip-2b', 'event_type': 'login_success',
            'username': 'test_user', 'source_ip': '198.51.100.99'})
        self.assertEqual(self._stored('evt-ip-2a')['source_ip'],
                         '197.51.100.23')
        self.assertEqual(self._stored('evt-ip-2b')['source_ip'],
                         '198.51.100.99')

    def test_valid_ipv6_recorded_canonical(self):
        resp = self._post_signed({
            'event_id': 'evt-ip-3', 'event_type': 'login_failed',
            'username': 'test_user',
            'source_ip': '2001:0db8:0000:0000:0000:0000:0000:0001'})
        self.assertEqual(resp.status_code, 202)
        self.assertEqual(self._stored('evt-ip-3')['source_ip'],
                         '2001:db8::1')

    def test_invalid_source_ip_falls_back_to_connection(self):
        for i, bad in enumerate(['not-an-ip', '999.1.1.1',
                                 '203.0.113.7; DROP TABLE events',
                                 12345, {'ip': '203.0.113.7'}, '']):
            event_id = f'evt-ip-bad-{i}'
            resp = self._post_signed({
                'event_id': event_id, 'event_type': 'login_failed',
                'username': 'test_user', 'source_ip': bad})
            self.assertEqual(resp.status_code, 202)
            row = self._stored(event_id)
            self.assertEqual(row['source_ip'], '127.0.0.1',
                             f'bad value {bad!r} must not be stored')
            self.assertEqual(row['ingest_ip'], '127.0.0.1')

    def test_missing_source_ip_uses_connection(self):
        resp = self._post_signed({
            'event_id': 'evt-ip-4', 'event_type': 'login_success',
            'username': 'test_user'})
        self.assertEqual(resp.status_code, 202)
        row = self._stored('evt-ip-4')
        self.assertEqual(row['source_ip'], '127.0.0.1')
        self.assertEqual(row['ingest_ip'], '127.0.0.1')

    def test_unsigned_event_cannot_report_ip(self):
        # without a valid signature the event is rejected outright,
        # so source_ip can never be spoofed by an unauthenticated
        # sender
        event = {'event_id': 'evt-ip-5', 'event_type': 'login_success',
                 'username': 'test_user', 'source_ip': '203.0.113.7'}
        req = api_client.build_request('http://127.0.0.1:5000',
                                       self.api_key, event)
        headers = dict(req.header_items())
        headers['X-signature'] = '0' * 64
        resp = self.client.post('/api/v2/ingest', data=req.data,
                                headers=headers)
        self.assertEqual(resp.status_code, 401)
        self.assertIsNone(self._stored('evt-ip-5'))


if __name__ == '__main__':
    unittest.main()
