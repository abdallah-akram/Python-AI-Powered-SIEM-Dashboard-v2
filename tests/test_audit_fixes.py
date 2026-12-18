"""Pre-push audit regression tests (one class per fix area).

All data is synthetic. No network, no real secrets: signing keys
below are throwaway test values set via the environment only for
the duration of each test.
"""
import importlib.util
import json
import os
import re
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import pyotp  # noqa: E402

from siem_dashboard import (ai_anomaly, cases, catalog, create_app,  # noqa: E402
                           create_user, mfa, notify, ops)
from siem_dashboard import db as dbmod  # noqa: E402
from siem_dashboard.app import (IngestFailureBucket,  # noqa: E402
                                StreamRegistry)

_spec = importlib.util.spec_from_file_location(
    'api_client_audit',
    os.path.join(os.path.dirname(__file__), '..', 'scripts',
                 'api_client.py'))
api_client = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api_client)

PW = 'Synthetic-Audit-123!'


def benign_events(n=120):
    users = ['sara', 'omar', 'mona', 'karim']
    return [{
        'id': i + 1, 'event_id': f'b{i}', 'target_id': 1,
        'username': users[i % 4],
        'source_ip': f'10.0.0.{11 + (i % 4)}',
        'event_type': 'page_view' if i % 5 else 'login_success',
        'outcome': 'success', 'service': 'frontend',
        'http_status': 200, 'bytes_out': 2000 + (i % 7) * 300,
        'duration_ms': 80 + (i % 5) * 20,
        'ts': f'2026-12-16T{9 + (i % 8):02d}:{(i * 7) % 60:02d}:00+00:00',
        'received_at': '2026-12-16T12:00:00+00:00',
        'synthetic': 1,
    } for i in range(n)]


class AppFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, 'test.db')
        self.key = notify.generate_key()
        self.app = create_app({
            'DB_PATH': self.db, 'DATA_DIR': self.tmp.name,
            'SECRET_KEY': 'test-key', 'TESTING': True,
            'LAB_MODE': False, 'SIEM_REQUIRE_MFA': 'off',
            'SIEM_ENCRYPTION_KEY': self.key})
        create_user(self.db, 'admin', PW, 'Admin')
        create_user(self.db, 'analyst', PW, 'Analyst')
        self.client = self.app.test_client()

    def tearDown(self):
        catalog.clear_telemetry_cache()
        self.tmp.cleanup()

    def conn(self):
        return dbmod.connect(self.db)

    def csrf(self, client=None):
        client = client or self.client
        with client.session_transaction() as sess:
            return sess.get('csrf', '')

    def login(self, username='admin', client=None):
        client = client or self.client
        client.get('/login')
        resp = client.post('/login', data={
            'username': username, 'password': PW,
            'csrf_token': self.csrf(client)})
        self.assertEqual(resp.status_code, 302)
        return client

    def seed_target(self, c):
        cur = c.execute(
            'INSERT INTO targets(name,key_id,key_salt,key_hash,'
            'created_at) VALUES(?,?,?,?,?)',
            ('Site', 'keyaudit', 'salt', 'hash', dbmod.now_iso()))
        return cur.lastrowid

    def seed_incident(self):
        c = self.conn()
        now = dbmod.now_iso()
        cur = c.execute(
            'INSERT INTO incidents(dedup_key,title,severity,'
            'risk_score,reasons,mitre,method,category,username,'
            'source_ip,first_seen,last_seen,disposition,status,'
            'synthetic) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            ('audit-1', 'Seed', 'high', 70, '[]', 'T1110',
             'rule-based', 'A07', 'alice', '203.0.113.9',
             now, now, 'OPEN', 'NEW', 0))
        c.commit()
        incident_id = cur.lastrowid
        c.close()
        return incident_id


class LifecycleLockingTest(AppFixture):
    def test_stale_snapshot_transition_rejected(self):
        incident_id = self.seed_incident()
        c = self.conn()
        stale = c.execute('SELECT * FROM incidents WHERE id=?',
                          (incident_id,)).fetchone()
        # Another analyst resolves it first.
        fresh = c.execute('SELECT * FROM incidents WHERE id=?',
                          (incident_id,)).fetchone()
        cases.apply_transition(
            c, fresh, 'RESOLVED', 'analyst-a',
            classification='false_positive',
            explanation='checked: known scanner')
        c.commit()
        # The stale NEW snapshot must not overwrite the verdict.
        with self.assertRaises(cases.CaseError) as ctx:
            cases.apply_transition(
                c, stale, 'INVESTIGATING', 'analyst-b')
        self.assertIn('Conflict', str(ctx.exception))
        c.rollback()
        row = c.execute('SELECT * FROM incidents WHERE id=?',
                        (incident_id,)).fetchone()
        self.assertEqual(row['status'], 'RESOLVED')
        self.assertEqual(row['resolution_classification'],
                         'false_positive')
        self.assertEqual(row['resolution_explanation'],
                         'checked: known scanner')
        self.assertTrue(row['resolved_at'])
        c.close()


class AiArtifactSigningTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, 'ai.json')

    def tearDown(self):
        self.tmp.cleanup()

    def test_signed_loads_tamper_with_recomputed_sha_refused(self):
        env = {'SIEM_SECRET_KEY': 'throwaway-test-secret'}
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop('SIEM_ENCRYPTION_KEY', None)
            ai_anomaly.save_model(
                ai_anomaly.train(benign_events()), self.path)
            model = ai_anomaly.load_model(self.path)
            self.assertIn('forest', model)
            with open(self.path, encoding='utf-8') as fh:
                data = json.load(fh)
            self.assertTrue(data.get('hmac_sha256'))
            # Attacker tampers and recomputes the plain hash.
            data['threshold'] = -999
            data['sha256'] = ai_anomaly._hash(data)
            with open(self.path, 'w', encoding='utf-8') as fh:
                json.dump(data, fh)
            with self.assertRaises(
                    ai_anomaly.ModelIntegrityError):
                ai_anomaly.load_model(self.path)

    def test_legacy_sha_only_refused_when_key_configured(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            ai_anomaly.save_model(
                ai_anomaly.train(benign_events()), self.path)
            # No key: legacy behaviour still loads.
            self.assertIn('forest', ai_anomaly.load_model(self.path))
        with mock.patch.dict(
                os.environ,
                {'SIEM_SECRET_KEY': 'throwaway-test-secret'},
                clear=True):
            with self.assertRaises(
                    ai_anomaly.ModelIntegrityError):
                ai_anomaly.load_model(self.path)


class TelemetryCacheTest(AppFixture):
    def test_cache_hit_within_ttl(self):
        catalog.clear_telemetry_cache()
        c = self.conn()
        first = catalog.telemetry_availability(c, None)
        self.assertFalse(first['any_events'])
        now = dbmod.now_iso()
        target_id = self.seed_target(c)
        c.execute(
            'INSERT INTO events(event_id,target_id,ts,received_at,'
            'event_type) VALUES(?,?,?,?,?)',
            ('cache-1', target_id, now, now, 'login_success'))
        c.commit()
        # Within TTL the cached (stale) answer is served: this is
        # the documented trade-off, bounded by the TTL.
        second = catalog.telemetry_availability(c, None)
        self.assertFalse(second['any_events'])
        catalog.clear_telemetry_cache()
        third = catalog.telemetry_availability(c, None)
        self.assertTrue(third['any_events'])
        self.assertIn('login_success', third['event_types'])
        c.close()


class StreamCapTest(unittest.TestCase):
    def test_per_user_and_global_caps(self):
        registry = StreamRegistry(per_user=3, total=4)
        self.assertTrue(registry.acquire(1))
        self.assertTrue(registry.acquire(1))
        self.assertTrue(registry.acquire(1))
        self.assertFalse(registry.acquire(1))  # per-user cap
        self.assertTrue(registry.acquire(2))
        self.assertFalse(registry.acquire(3))  # global cap
        registry.release(1)
        self.assertTrue(registry.acquire(3))
        self.assertEqual(registry.counts()['total'], 4)


class DetectionQueueCountsTest(AppFixture):
    def test_counts_and_status_surfacing(self):
        c = self.conn()
        now = dbmod.now_iso()
        target_id = self.seed_target(c)
        for index, status in enumerate(
                ('pending', 'pending', 'failed', 'done')):
            cur = c.execute(
                'INSERT INTO events(event_id,target_id,ts,'
                'received_at,event_type) VALUES(?,?,?,?,?)',
                (f'queue-{index}', target_id, now, now,
                 'login_success'))
            c.execute(
                'INSERT INTO detection_queue(event_row_id,status,'
                'created_at) VALUES(?,?,?)',
                (cur.lastrowid, status, now))
        c.commit()
        counts = ops.detection_queue_counts(c)
        self.assertEqual(counts['pending'], 2)
        self.assertEqual(counts['failed'], 1)
        self.assertEqual(counts['done'], 1)
        self.assertIsNotNone(counts['oldest_pending_at'])
        cfg = ops.resolve_config({'DB_PATH': self.db})
        status = ops.collect_status(c, cfg)
        self.assertEqual(status['detection_queue']['failed'], 1)
        self.assertEqual(status['status'], 'degraded')
        c.close()


class MfaConfigTest(unittest.TestCase):
    def test_invalid_require_value_raises(self):
        with self.assertRaises(mfa.MfaError):
            mfa.resolve_config({'SIEM_REQUIRE_MFA': 'admins'})
        self.assertEqual(
            mfa.resolve_config(
                {'SIEM_REQUIRE_MFA': 'off'})['require'], 'off')


class StepupGapsTest(AppFixture):
    def enroll(self, client):
        resp = client.post('/account/mfa/enroll', data={
            'csrf_token': self.csrf(client), 'password': PW})
        self.assertEqual(resp.status_code, 200)
        secret = re.search(
            r'<p class="mono">([A-Z2-7]{16,})</p>',
            resp.get_data(as_text=True)).group(1)
        resp = client.post('/account/mfa/enroll/confirm', data={
            'csrf_token': self.csrf(client),
            'code': pyotp.TOTP(secret).now()})
        self.assertEqual(resp.status_code, 200)
        return secret

    def test_voluntary_enrolment_requires_password(self):
        self.login()
        resp = self.client.post('/account/mfa/enroll', data={
            'csrf_token': self.csrf(), 'password': 'wrong'})
        self.assertEqual(resp.status_code, 302)
        self.assertIn('/account/mfa', resp.headers['Location'])
        c = self.conn()
        admin_id = c.execute(
            "SELECT id FROM users WHERE username='admin'"
        ).fetchone()['id']
        self.assertFalse(mfa.get_state(c, admin_id)['pending'])
        c.close()
        # Correct password starts enrolment.
        resp = self.client.post('/account/mfa/enroll', data={
            'csrf_token': self.csrf(), 'password': PW})
        self.assertEqual(resp.status_code, 200)

    def test_production_training_requires_fresh_stepup(self):
        self.login()
        self.enroll(self.client)
        with self.client.session_transaction() as sess:
            sess['mfa_stepup_at'] = time.time() - 3600
        for path in ('/training/ai', '/training/statistical'):
            resp = self.client.post(path, data={
                'csrf_token': self.csrf()})
            self.assertEqual(resp.status_code, 302, path)
            self.assertIn('/mfa/step-up', resp.headers['Location'])

    def test_account_change_does_not_refresh_stepup(self):
        self.login()
        self.enroll(self.client)
        stale = time.time() - 3600
        with self.client.session_transaction() as sess:
            sess['mfa_stepup_at'] = stale
        resp = self.client.post('/account', data={
            'csrf_token': self.csrf(), 'action': 'change_password',
            'current': PW, 'new': 'Synthetic-Audit-456!',
            'confirm': 'Synthetic-Audit-456!'})
        self.assertEqual(resp.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get('mfa_stepup_at'), stale)


class IngestFailureBucketTest(unittest.TestCase):
    def test_bucket_coalesces_after_limit(self):
        bucket = IngestFailureBucket(limit=3, window_seconds=60)
        results = [bucket.should_record('203.0.113.1', now=1000)
                   for _ in range(5)]
        self.assertEqual(results, [True, True, True, False, False])
        # A different IP has its own budget; window expiry resets.
        self.assertTrue(bucket.should_record('203.0.113.2',
                                             now=1000))
        self.assertTrue(bucket.should_record('203.0.113.1',
                                             now=1061))


class OffboxGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, 'backup.db')
        with open(self.path, 'wb') as fh:
            fh.write(b'synthetic')

    def tearDown(self):
        self.tmp.cleanup()

    def cfg(self, **extra):
        base = {'SIEM_BACKUP_S3_BUCKET': 'backups',
                'SIEM_BACKUP_S3_ACCESS_KEY': 'ak',
                'SIEM_BACKUP_S3_SECRET_KEY': 'sk',
                'SIEM_BACKUP_S3_ENDPOINT':
                    'https://storage.example.invalid'}
        base.update(extra)
        return ops.resolve_config(base)

    def test_http_endpoint_refused_without_waiver(self):
        cfg = self.cfg(
            SIEM_BACKUP_S3_ENDPOINT='http://storage.example.invalid',
            SIEM_BACKUP_ENCRYPTION_KEY='throwaway')
        with self.assertRaises(ops.OpsError):
            ops.upload_offbox(self.path, cfg,
                              transport=lambda *a: None)
        cfg = self.cfg(
            SIEM_BACKUP_S3_ENDPOINT='http://127.0.0.1:9000',
            SIEM_BACKUP_ENCRYPTION_KEY='throwaway',
            SIEM_BACKUP_ALLOW_HTTP='1')
        result = ops.upload_offbox(self.path, cfg,
                                   transport=lambda *a: None)
        self.assertTrue(result['configured'])

    def test_plaintext_refused_without_waiver(self):
        with self.assertRaises(ops.OpsError):
            ops.upload_offbox(self.path, self.cfg(),
                              transport=lambda *a: None)
        cfg = self.cfg(SIEM_BACKUP_ALLOW_PLAINTEXT_OFFBOX='1')
        result = ops.upload_offbox(self.path, cfg,
                                   transport=lambda *a: None)
        self.assertTrue(result['uploaded'])


class ApiClientUrlTest(unittest.TestCase):
    def test_localhost_exception_is_exact_host(self):
        for ok in ('https://siem.example.com',
                   'http://127.0.0.1:5000',
                   'http://localhost:5000',
                   'http://[::1]:5000'):
            self.assertEqual(api_client.validate_base_url(ok), ok)
        for bad in ('http://siem.example.com',
                    'http://127.0.0.1.evil.example',
                    'http://localhost.evil.example',
                    'http://evil.example/localhost',
                    'http://evil.example/?x=127.0.0.1',
                    'http://127.0.0.1@evil.example',
                    'ftp://127.0.0.1'):
            with self.assertRaises(RuntimeError, msg=bad):
                api_client.validate_base_url(bad)

    def test_redirects_not_followed(self):
        handler = api_client._NoRedirectHandler()
        self.assertIsNone(handler.redirect_request(
            None, None, 302, 'Found', {},
            'https://evil.example/steal'))


class MigrationGuardTest(unittest.TestCase):
    def test_newer_schema_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'future.db')
            dbmod.init_db(path)
            c = dbmod.connect(path)
            c.execute(
                f'PRAGMA user_version = {dbmod.SCHEMA_VERSION + 1}')
            c.commit()
            c.close()
            with self.assertRaises(RuntimeError) as ctx:
                dbmod.init_db(path)
            self.assertIn('newer', str(ctx.exception))


class ChannelOwnershipTest(AppFixture):
    def test_owner_id_wins_over_username(self):
        self.login('analyst')
        c = self.conn()
        analyst_id = c.execute(
            "SELECT id FROM users WHERE username='analyst'"
        ).fetchone()['id']
        admin_id = c.execute(
            "SELECT id FROM users WHERE username='admin'"
        ).fetchone()['id']
        now = dbmod.now_iso()
        # Channel created_by says 'analyst' (renamed/reused name)
        # but the owner id is the Admin: analyst must not manage.
        cur = c.execute(
            'INSERT INTO notification_channels(kind,'
            'config_enc,created_by,created_at,owner_user_id) '
            'VALUES(?,?,?,?,?)',
            ('webhook', 'x', 'analyst', now, admin_id))
        channel_id = cur.lastrowid
        # Legacy row without owner id: username fallback applies.
        cur = c.execute(
            'INSERT INTO notification_channels(kind,'
            'config_enc,created_by,created_at,owner_user_id) '
            'VALUES(?,?,?,?,NULL)',
            ('webhook', 'x', 'analyst', now))
        legacy_id = cur.lastrowid
        # Analyst needs a target scope to see global channels?
        # Global channels are Admin-visible only, so give both a
        # target the analyst can see instead.
        target_id = self.seed_target(c)
        c.execute('UPDATE notification_channels SET target_id=?',
                  (target_id,))
        c.execute(
            'INSERT INTO user_targets(user_id,target_id,'
            'granted_by,granted_at) VALUES(?,?,?,?)',
            (analyst_id, target_id, 'admin', now))
        c.commit()
        c.close()
        resp = self.client.post(
            f'/notifications/channels/{channel_id}/toggle',
            data={'csrf_token': self.csrf()})
        self.assertEqual(resp.status_code, 403)
        resp = self.client.post(
            f'/notifications/channels/{legacy_id}/toggle',
            data={'csrf_token': self.csrf()})
        self.assertEqual(resp.status_code, 302)


if __name__ == '__main__':
    unittest.main()
