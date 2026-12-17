"""First-run setup, account settings, admin users, connector spool.

All credentials below are synthetic test fixtures only.
"""
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from siem_dashboard import create_app, create_user  # noqa: E402
from website_connector import WebsiteConnector  # noqa: E402

STRONG = 'Synthetic-Strong-123!'
STRONG2 = 'Synthetic-Stronger-456!'


class SetupAccountTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, 'test.db')
        self.app = create_app({'DB_PATH': self.db, 'SECRET_KEY': 'test-key',
                               'TESTING': True, 'LAB_MODE': False})
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def csrf(self, client):
        with client.session_transaction() as sess:
            return sess.get('csrf', '')

    def setup_admin(self, client=None, username='owner'):
        client = client or self.client
        self.assertEqual(client.get('/setup').status_code, 200)
        return client.post('/setup', data={
            'username': username, 'password': STRONG, 'confirm': STRONG,
            'csrf_token': self.csrf(client)})

    def login(self, client, username, password):
        client.get('/login')
        return client.post('/login', data={
            'username': username, 'password': password,
            'csrf_token': self.csrf(client)})

    def test_first_run_setup_once_only(self):
        self.assertEqual(self.client.get('/').status_code, 302)
        self.assertIn('/setup', self.client.get('/').headers['Location'])
        self.assertIn('/setup', self.client.get('/login').headers['Location'])
        resp = self.setup_admin()
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.client.get('/').status_code, 200)
        # Disabled forever after the first user exists.
        other = self.app.test_client()
        self.assertEqual(other.get('/setup').status_code, 404)
        other.get('/login')
        self.assertEqual(other.post('/setup', data={
            'username': 'attacker', 'password': STRONG2,
            'confirm': STRONG2,
            'csrf_token': self.csrf(other)}).status_code, 404)
        conn = sqlite3.connect(self.db)
        self.assertEqual(conn.execute(
            'SELECT COUNT(*) FROM users').fetchone()[0], 1)
        audit = conn.execute(
            "SELECT action FROM audit_log WHERE action='first_admin_created'"
        ).fetchone()
        self.assertIsNotNone(audit)
        conn.close()

    def test_setup_validation_csrf_and_rate_limit(self):
        self.client.get('/setup')
        self.assertEqual(self.client.post('/setup', data={
            'username': 'owner', 'password': STRONG,
            'confirm': STRONG}).status_code, 400)  # no CSRF
        for _ in range(5):
            resp = self.client.post('/setup', data={
                'username': 'x', 'password': 'weak', 'confirm': 'weak',
                'csrf_token': self.csrf(self.client)})
            self.assertEqual(resp.status_code, 400)
        resp = self.client.post('/setup', data={
            'username': 'owner', 'password': STRONG, 'confirm': STRONG,
            'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 429)

    def test_change_username_and_password_invalidates_other_sessions(self):
        self.setup_admin()
        other = self.app.test_client()
        self.assertEqual(self.login(other, 'owner', STRONG).status_code, 302)
        self.assertEqual(other.get('/account').status_code, 200)
        resp = self.client.post('/account', data={
            'action': 'change_username', 'username': 'owner2',
            'current': STRONG, 'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.client.get('/account').status_code, 200)
        self.assertEqual(other.get('/account').status_code, 302)
        resp = self.client.post('/account', data={
            'action': 'change_password', 'current': STRONG,
            'new': STRONG2, 'confirm': STRONG2,
            'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 302)
        fresh = self.app.test_client()
        self.assertEqual(self.login(fresh, 'owner2', STRONG).status_code, 401)
        self.assertEqual(self.login(fresh, 'owner2', STRONG2).status_code, 302)
        conn = sqlite3.connect(self.db)
        actions = [r[0] for r in conn.execute(
            'SELECT action FROM audit_log ORDER BY id')]
        self.assertIn('username_change', actions)
        self.assertIn('password_change', actions)
        details = ' '.join(r[0] for r in conn.execute(
            'SELECT detail FROM audit_log'))
        self.assertNotIn(STRONG, details)
        self.assertNotIn(STRONG2, details)
        conn.close()

    def test_username_uniqueness_case_insensitive(self):
        self.setup_admin()
        create_user(self.db, 'Analyst1', STRONG, 'Analyst')
        resp = self.client.post('/account', data={
            'action': 'change_username', 'username': 'analyst1',
            'current': STRONG, 'csrf_token': self.csrf(self.client)},
            follow_redirects=True)
        self.assertIn(b'already taken', resp.data)

    def test_admin_user_management_disable_and_reset(self):
        self.setup_admin()
        resp = self.client.post('/users', data={
            'action': 'create', 'username': 'analyst1', 'password': STRONG,
            'role': 'Analyst', 'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 302)
        analyst = self.app.test_client()
        self.assertEqual(self.login(analyst, 'analyst1', STRONG).status_code,
                         302)
        self.assertEqual(analyst.get('/users').status_code, 403)
        conn = sqlite3.connect(self.db)
        uid = conn.execute("SELECT id FROM users WHERE username='analyst1'"
                           ).fetchone()[0]
        conn.close()
        self.client.post('/users', data={
            'action': 'reset_password', 'user_id': uid, 'password': STRONG2,
            'csrf_token': self.csrf(self.client)})
        self.assertEqual(analyst.get('/account').status_code, 302)
        self.client.post('/users', data={
            'action': 'disable', 'user_id': uid,
            'csrf_token': self.csrf(self.client)})
        fresh = self.app.test_client()
        self.assertEqual(self.login(fresh, 'analyst1', STRONG2).status_code,
                         401)
        # Admin cannot disable self / last active Admin.
        conn = sqlite3.connect(self.db)
        admin_id = conn.execute(
            "SELECT id FROM users WHERE username='owner'").fetchone()[0]
        conn.close()
        resp = self.client.post('/users', data={
            'action': 'disable', 'user_id': admin_id,
            'csrf_token': self.csrf(self.client)}, follow_redirects=True)
        self.assertIn(b'cannot disable your own', resp.data)


class ConnectorSpoolTest(unittest.TestCase):
    def test_spool_retry_idempotent_and_dead_letter(self):
        with tempfile.TemporaryDirectory() as tmp:
            spool = os.path.join(tmp, 'spool.jsonl')
            calls = []

            def flaky(event):
                calls.append(event['event_id'])
                return (503, {}) if len(calls) == 1 else (200, {})

            connector = WebsiteConnector(spool, sender=flaky)
            event_id = connector.enqueue(
                {'event_type': 'login_failed', 'username': 'test_user'})
            self.assertEqual(connector.flush_once(), (0, 1, 0))
            self.assertEqual(connector.flush_once(), (1, 0, 0))
            self.assertEqual(calls, [event_id, event_id])  # stable id
            connector.enqueue({'event_type': 'bogus'})
            bad = WebsiteConnector(spool, sender=lambda e: (400, {}))
            self.assertEqual(bad.flush_once(), (0, 0, 1))
            self.assertTrue(os.path.exists(
                spool.replace('.jsonl', '.dead.jsonl')))

    def test_heartbeat_event_type(self):
        with tempfile.TemporaryDirectory() as tmp:
            seen = []
            connector = WebsiteConnector(
                os.path.join(tmp, 'spool.jsonl'),
                sender=lambda e: seen.append(e) or (202, {}))
            connector.heartbeat()
            self.assertEqual(connector.flush_once(), (1, 0, 0))
            self.assertEqual(seen[0]['event_type'], 'connector_heartbeat')


if __name__ == '__main__':
    unittest.main()
