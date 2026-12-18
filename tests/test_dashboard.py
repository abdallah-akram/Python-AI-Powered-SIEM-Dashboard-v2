"""Dashboard v2 tests. All secrets/data below are synthetic fixtures."""
import hashlib
import hmac
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from siem_dashboard import create_app, create_user  # noqa: E402
from siem_dashboard.redactor import redact_text  # noqa: E402

ADMIN_PW = 'Synthetic-Admin-123!'
ANALYST_PW = 'Synthetic-Analyst-123!'
VIEWER_PW = 'Synthetic-Viewer-123!'


class DashboardTest(unittest.TestCase):
    def setUp(self, lab_mode=False):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, 'test.db')
        self.app = create_app({'DB_PATH': self.db, 'SECRET_KEY': 'test-key',
                               'TESTING': True, 'LAB_MODE': lab_mode,
                               'INGEST_RATE_PER_MIN': 1000})
        create_user(self.db, 'admin', ADMIN_PW, 'Admin')
        create_user(self.db, 'analyst', ANALYST_PW, 'Analyst')
        create_user(self.db, 'viewer', VIEWER_PW, 'Viewer')
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    # helpers -------------------------------------------------------------
    def csrf(self, client):
        with client.session_transaction() as sess:
            return sess.get('csrf', '')

    def login(self, username='admin', password=ADMIN_PW, client=None):
        client = client or self.client
        client.get('/login')
        return client.post('/login', data={
            'username': username, 'password': password,
            'csrf_token': self.csrf(client)})

    def make_target(self):
        self.login()
        resp = self.client.post('/targets', data={
            'name': 'Synthetic Site', 'url': 'https://example.invalid',
            'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 200)
        match = re.search(rb'([0-9a-f]{12}\.[A-Za-z0-9_-]{20,})', resp.data)
        self.assertIsNotNone(match, 'API key shown once')
        return match.group(1).decode()

    def ingest(self, api_key, payload, timestamp=None, sign_key=None,
               extra_headers=None):
        body = json.dumps(payload).encode()
        ts = str(timestamp if timestamp is not None else int(time.time()))
        signature = hmac.new((sign_key or api_key).encode(),
                             ts.encode() + b'.' + body,
                             hashlib.sha256).hexdigest()
        headers = {'X-API-Key': api_key, 'X-Timestamp': ts,
                   'X-Signature': signature, 'Content-Type': 'application/json'}
        headers.update(extra_headers or {})
        return self.client.post('/api/v2/ingest', data=body, headers=headers)

    # auth / roles ----------------------------------------------------------
    def test_unauthenticated_rejected(self):
        self.assertEqual(self.client.get('/').status_code, 302)
        self.assertEqual(self.client.get('/api/health/detail').status_code, 401)
        self.assertEqual(self.client.get('/api/stream?once=1').status_code, 401)
        self.assertEqual(self.client.get('/health').status_code, 200)

    def test_login_and_roles(self):
        self.assertEqual(self.login('viewer', VIEWER_PW).status_code, 302)
        # Phase 2: non-Admins get a scoped targets page (assigned
        # targets only, no keys) instead of 403; key management
        # routes stay Admin-only (covered in tests/test_phase2.py).
        resp = self.client.get('/targets')
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'No targets are assigned to you yet', resp.data)
        self.assertEqual(self.client.get('/export/incidents.csv').status_code, 403)
        resp = self.client.post('/incidents/1/triage', data={
            'disposition': 'OPEN', 'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 403)

    def test_analyst_cannot_manage_targets(self):
        self.login('analyst', ANALYST_PW)
        # Scoped read-only targets page is allowed (Phase 2); it
        # shows no targets (none assigned) and no key material.
        resp = self.client.get('/targets')
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'No targets are assigned to you yet', resp.data)
        self.assertNotIn(b'Key ID', resp.data)
        self.assertEqual(self.client.get('/audit-log').status_code, 403)
        self.assertEqual(self.client.get('/incidents').status_code, 200)

    def test_login_rate_limit(self):
        for _ in range(5):
            self.login('admin', 'wrong-password')
        resp = self.login('admin', 'wrong-password')
        self.assertEqual(resp.status_code, 429)

    def test_csrf_required(self):
        self.login()
        resp = self.client.post('/targets', data={'name': 'x'})
        self.assertEqual(resp.status_code, 400)

    def test_lab_mode_off_blocks_lab(self):
        self.login()
        self.assertEqual(self.client.get('/lab').status_code, 404)
        resp = self.client.post('/api/lab/retrain',
                                data={'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 404)

    def test_lab_mode_on_admin_only(self):
        self.tearDown()
        self.setUp(lab_mode=True)
        self.login('analyst', ANALYST_PW)
        self.assertEqual(self.client.get('/lab').status_code, 403)
        self.client.post('/logout', data={'csrf_token': self.csrf(self.client)})
        self.login()
        self.assertEqual(self.client.get('/lab').status_code, 200)

    # ingest ----------------------------------------------------------------
    def test_ingest_auth_and_replay_and_duplicate(self):
        api_key = self.make_target()
        payload = {'event_id': 'evt-1', 'event_type': 'login_failed',
                   'username': 'test_user', 'synthetic': True,
                   'target_id': 9999, 'source_ip': '203.0.113.99'}
        # no key
        self.assertEqual(self.client.post(
            '/api/v2/ingest', json=payload).status_code, 401)
        # wrong HMAC
        self.assertEqual(self.ingest(api_key, payload,
                                     sign_key='wrong').status_code, 401)
        # replayed (stale) timestamp
        self.assertEqual(self.ingest(
            api_key, payload,
            timestamp=int(time.time()) - 3600).status_code, 400)
        # good, then duplicate is idempotent
        self.assertEqual(self.ingest(api_key, payload).status_code, 202)
        dup = self.ingest(api_key, payload)
        self.assertEqual(dup.status_code, 200)
        self.assertEqual(dup.get_json()['status'], 'duplicate')
        # payload target_id ignored: event stored under the real
        # target. payload source_ip from this HMAC-authenticated
        # connector is the actor IP and is recorded/shown; the
        # ingest connection address is kept separately in ingest_ip
        # (covered in tests/test_source_ip.py).
        page = self.client.get('/')
        self.assertIn(b'203.0.113.99', page.data)

    def test_spoofed_forwarded_for_ignored(self):
        api_key = self.make_target()
        resp = self.ingest(
            api_key,
            {'event_id': 'evt-xff', 'event_type': 'page_view',
             'username': 'sara', 'synthetic': True},
            extra_headers={'X-Forwarded-For': '198.51.100.77'})
        self.assertEqual(resp.status_code, 202)
        self.assertNotIn(b'198.51.100.77', self.client.get('/').data)

    def test_oversized_body_413(self):
        api_key = self.make_target()
        big = {'event_id': 'evt-big', 'event_type': 'page_view',
               'evidence': 'x' * 70000}
        self.assertEqual(self.ingest(api_key, big).status_code, 413)

    def test_login_story_correlation_one_incident(self):
        api_key = self.make_target()
        for i in range(5):
            self.ingest(api_key, {'event_id': f'f{i}',
                                  'event_type': 'login_failed',
                                  'username': 'test_user', 'synthetic': True})
        self.ingest(api_key, {'event_id': 'ok1', 'event_type': 'login_success',
                              'username': 'test_user', 'synthetic': True})
        resp = self.ingest(api_key, {'event_id': 'exp1',
                                     'event_type': 'data_export',
                                     'username': 'test_user',
                                     'synthetic': True})
        self.assertEqual(resp.status_code, 202)
        page = self.client.get('/incidents')
        self.assertIn(b'Login-to-data attack story', page.data)
        self.assertIn(b'synthetic fixture', page.data)

    def _incident_count(self, title):
        conn = sqlite3.connect(self.db)
        try:
            return conn.execute(
                'SELECT COUNT(*) FROM incidents WHERE title=?',
                (title,)).fetchone()[0]
        finally:
            conn.close()

    def test_brute_force_after_prior_success_deduped(self):
        api_key = self.make_target()
        self.ingest(api_key, {'event_id': 'ok-before',
                              'event_type': 'login_success',
                              'username': 'test_user', 'synthetic': True})
        for i in range(12):
            resp = self.ingest(api_key, {
                'event_id': f'bf{i}', 'event_type': 'login_failed',
                'username': 'test_user', 'synthetic': True})
            self.assertEqual(resp.status_code, 202)
        self.assertEqual(
            self._incident_count('Brute-force login burst'), 1)
        page = self.client.get('/incidents')
        self.assertIn(b'Brute-force login burst', page.data)
        conn = sqlite3.connect(self.db)
        reasons = conn.execute(
            "SELECT reasons FROM incidents WHERE title=?",
            ('Brute-force login burst',)).fetchone()[0]
        conn.close()
        self.assertIn('12 failed logins', reasons)
        self.assertIn('10 minutes', reasons)

    def test_brute_force_spread_over_window_no_incident(self):
        api_key = self.make_target()
        for i in range(4):
            self.ingest(api_key, {'event_id': f'old{i}',
                                  'event_type': 'login_failed',
                                  'username': 'test_user',
                                  'synthetic': True})
        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE events SET received_at="
            "datetime(received_at, '-11 minutes') "
            "WHERE event_id LIKE 'old%'")
        conn.commit(); conn.close()
        for i in range(4):
            self.ingest(api_key, {'event_id': f'new{i}',
                                  'event_type': 'login_failed',
                                  'username': 'test_user',
                                  'synthetic': True})
        self.assertEqual(
            self._incident_count('Brute-force login burst'), 0)
        # Fifth failure inside the current window crosses threshold.
        self.ingest(api_key, {'event_id': 'new4',
                              'event_type': 'login_failed',
                              'username': 'test_user', 'synthetic': True})
        self.assertEqual(
            self._incident_count('Brute-force login burst'), 1)

    def test_honeytoken_db_fixture_incident(self):
        api_key = self.make_target()
        resp = self.ingest(api_key, {
            'event_id': 'db1', 'event_type': 'honeytoken_access',
            'username': 'test_user', 'db_user': 'svc_app',
            'table_name': 'honeytoken_records', 'rows_returned': 3,
            'query_fingerprint': 'fp-synthetic', 'synthetic': True,
            'evidence': 'SELECT ... password="synthetic-secret"'})
        self.assertEqual(resp.status_code, 202)
        page = self.client.get('/incidents')
        self.assertIn(b'Honeytoken table accessed', page.data)

    def test_triage_and_csv_export(self):
        api_key = self.make_target()
        self.ingest(api_key, {'event_id': 'db2',
                              'event_type': 'db_bulk_export',
                              'username': '=cmd|calc', 'db_user': 'svc',
                              'table_name': 'customers', 'rows_returned': 5000,
                              'synthetic': True})
        incidents = self.client.get('/incidents')
        match = re.search(rb'/incidents/(\d+)', incidents.data)
        incident_id = match.group(1).decode()
        resp = self.client.post(f'/incidents/{incident_id}/triage', data={
            'disposition': 'INVESTIGATING', 'notes': 'checking synthetic fixture',
            'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 302)
        csv_resp = self.client.get('/export/incidents.csv')
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn(b"'=cmd|calc", csv_resp.data)  # formula neutralised

    # redactor ---------------------------------------------------------------
    def test_redactor_formats(self):
        cases = [
            '{"password": "synthetic-secret-1"}',
            'token=synthetic-secret-2',
            'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123',
            'Authorization: Bearer synthetic-secret-3',
            'https://user:synthetic-secret-4@example.invalid/path',
            'Cookie: sessionid=synthetic-secret-5; theme=dark',
            'session_id=synthetic-secret-6',
        ]
        for case in cases:
            out = redact_text(case)
            self.assertNotIn('synthetic-secret', out, case)
            self.assertNotIn('signaturepart123', out, case)

    # SOC overview stats ----------------------------------------------------
    def test_stats_endpoint_auth_and_shape(self):
        self.assertEqual(self.client.get('/api/stats').status_code, 401)
        api_key = self.make_target()
        self.ingest(api_key, {'event_id': 'st1',
                              'event_type': 'honeytoken_access',
                              'username': 'test_user', 'synthetic': True})
        data = self.client.get('/api/stats?window=24h').get_json()
        self.assertEqual(data['window'], '24h')
        self.assertEqual(data['events'], 1)
        self.assertEqual(data['open_incidents'], 1)
        self.assertGreater(data['risk']['score'], 0)
        self.assertEqual(len(data['mitre']), 14)
        exfil = [m for m in data['mitre']
                 if m['tactic'] == 'Exfiltration'][0]
        # Phase 3: synthetic incidents are separated, never
        # merged into observed MITRE counts.
        self.assertEqual(exfil['n'], 0)
        self.assertEqual(exfil['synthetic_n'], 1)
        page = self.client.get('/?window=1h')
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'MITRE ATT', page.data)
        self.assertIn(b'Incident Risk', page.data)
        self.assertIn(b'Overall Posture', page.data)

    def test_stats_window_filter_excludes_old_events(self):
        api_key = self.make_target()
        self.ingest(api_key, {'event_id': 'old1',
                              'event_type': 'page_view',
                              'username': 'sara', 'synthetic': True})
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE events SET received_at="
                     "datetime('now','-2 days')")
        conn.commit(); conn.close()
        self.assertEqual(
            self.client.get('/api/stats?window=15m').get_json()['events'], 0)
        self.assertEqual(
            self.client.get('/api/stats?window=all').get_json()['events'], 1)
        # invalid window falls back to 24h, never 500s
        data = self.client.get('/api/stats?window=bogus').get_json()
        self.assertEqual(data['window'], '24h')


if __name__ == '__main__':
    unittest.main()
