"""v4 Phase 5: engineering & security hardening.

Synthetic fixtures only; SMTP/DNS/sockets are mocked, no real
network is contacted.
"""
import hashlib
import hmac
import io
import json
import os
import re
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from siem_dashboard import create_app, create_user  # noqa: E402
from siem_dashboard import (db as dbmod, notify, ops,  # noqa: E402
                            scope as scopemod, secretbox)
import siem_dashboard.app as appmod  # noqa: E402

PW = 'Synthetic-Admin-123!'


def email_config(**over):
    cfg = {'name': 'mail', 'smtp_host': 'mail.example.com',
           'smtp_port': 587, 'from_addr': 'siem@example.com',
           'to_addrs': 'oncall@example.com',
           'smtp_username': 'siem', 'smtp_password': 'synthetic-pw',
           'use_tls': True, 'use_ssl': False}
    cfg.update(over)
    return cfg


class SmtpGuardTest(unittest.TestCase):
    def test_internal_destinations_refused_at_save(self):
        for host in ('127.0.0.1', '10.0.0.5', '192.168.1.10',
                     '172.16.0.9', '169.254.169.254', '::1',
                     'fe80::1', '0.0.0.0', 'localhost',
                     'mailserver', 'smtp.corp.local',
                     'relay.internal', 'host.lan'):
            with self.assertRaises(notify.NotifyError, msg=host):
                notify.validate_channel(
                    'email', email_config(smtp_host=host))

    def test_public_host_and_tls_required(self):
        clean = notify.validate_channel('email', email_config())
        self.assertEqual(clean['smtp_host'], 'mail.example.com')
        with self.assertRaises(notify.NotifyError):
            notify.validate_channel(
                'email', email_config(use_tls=False))

    def test_allowlisted_internal_relay(self):
        clean = notify.validate_channel(
            'email',
            email_config(smtp_host='relay.internal',
                         use_tls=False),
            smtp_allowed_hosts={'relay.internal'})
        self.assertEqual(clean['smtp_host'], 'relay.internal')
        self.assertFalse(clean['use_tls'])

    def _channel(self, key, cfg_over=None, **config_over):
        cfg = notify.resolve_config(
            {'SIEM_ENCRYPTION_KEY': key, **(cfg_over or {})})
        config = notify.validate_channel(
            'email', email_config(**config_over),
            smtp_allowed_hosts=cfg['smtp_allowed_hosts'])
        return {'kind': 'email',
                'config_enc': notify.encrypt_config(config, key)}, cfg

    def test_rebinding_to_private_refused_at_send(self):
        key = notify.generate_key()
        channel, cfg = self._channel(key)
        called = []
        with self.assertRaises(notify.NotifyDeliveryError):
            notify.deliver(
                channel, {'text': 'x', 'severity': 'high',
                          'title': 't'}, cfg,
                resolver=lambda host, port: ['10.0.0.5'])
        self.assertEqual(called, [])

    def test_external_provider_pinned_ip_with_sni_host(self):
        key = notify.generate_key()
        channel, cfg = self._channel(key)
        dialled = {}

        class FakeSock:
            def makefile(self, mode):
                return io.BytesIO(b'220 ready\r\n')

            def close(self):
                pass

        def fake_connect(address, timeout):
            dialled['address'] = address
            return FakeSock()

        class FakeSMTP:
            def __init__(self, timeout=None):
                self.sock = None
                self.file = None
                self._host = None
                dialled['server'] = self

            def getreply(self):
                return 220, b'ready'

            def starttls(self, context=None):
                dialled['tls_host'] = self._host

            def login(self, user, password):
                dialled['login'] = user

            def send_message(self, message):
                dialled['subject'] = message['Subject']

            def quit(self):
                pass

        with mock.patch.object(notify.socket, 'create_connection',
                               fake_connect), \
                mock.patch.object(notify.smtplib, 'SMTP', FakeSMTP):
            notify.deliver(
                channel, {'text': 'x', 'severity': 'high',
                          'title': 't'}, cfg,
                resolver=lambda host, port: ['8.8.8.8'])
        # Dialled the validated IP, TLS identity stays the host.
        self.assertEqual(dialled['address'], ('8.8.8.8', 587))
        self.assertEqual(dialled['tls_host'], 'mail.example.com')
        self.assertEqual(dialled['login'], 'siem')

    def test_allowlisted_relay_delivery_via_factory(self):
        key = notify.generate_key()
        channel, cfg = self._channel(
            key,
            cfg_over={'SIEM_SMTP_ALLOWED_HOSTS': 'relay.internal'},
            smtp_host='relay.internal', use_tls=False)
        sent = {}

        class FakeSMTP:
            def __init__(self, host, port, timeout=None):
                sent['host'] = host

            def login(self, user, password):
                pass

            def send_message(self, message):
                sent['ok'] = True

            def quit(self):
                pass

        notify.deliver(channel, {'text': 'x', 'severity': 'low',
                                 'title': 't'}, cfg,
                       smtp_factory=FakeSMTP)
        self.assertEqual(sent, {'host': 'relay.internal',
                                'ok': True})


class AppFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, 'test.db')
        self.app = self.make_app()
        create_user(self.db, 'admin', PW, 'Admin')
        create_user(self.db, 'analyst', PW, 'Analyst')
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def make_app(self, **extra):
        config = {'DB_PATH': self.db, 'DATA_DIR': self.tmp.name,
                  'SECRET_KEY': 't', 'TESTING': True}
        config.update(extra)
        return create_app(config)

    def csrf(self, client):
        with client.session_transaction() as sess:
            return sess.get('csrf', '')

    def login(self, username='admin', password=PW, client=None):
        client = client or self.client
        client.get('/login')
        return client.post('/login', data={
            'username': username, 'password': password,
            'csrf_token': self.csrf(client)})

    def make_target(self):
        self.login()
        resp = self.client.post('/targets', data={
            'name': 'Synthetic Site',
            'url': 'https://example.invalid',
            'csrf_token': self.csrf(self.client)})
        match = re.search(rb'([0-9a-f]{12}\.[A-Za-z0-9_-]{20,})',
                          resp.data)
        self.assertIsNotNone(match)
        return match.group(1).decode()

    def ingest(self, api_key, payload, client=None, sign_key=None):
        body = json.dumps(payload).encode()
        ts = str(int(time.time()))
        signature = hmac.new((sign_key or api_key).encode(),
                             ts.encode() + b'.' + body,
                             hashlib.sha256).hexdigest()
        return (client or self.client).post(
            '/api/v2/ingest', data=body, headers={
                'X-API-Key': api_key, 'X-Timestamp': ts,
                'X-Signature': signature,
                'Content-Type': 'application/json'})

    def conn(self):
        return dbmod.connect(self.db)


class RateLimitTest(AppFixture):
    def test_db_counter_shared_and_pruned(self):
        c1, c2 = self.conn(), self.conn()
        now = 1_700_000_000
        for _ in range(3):
            self.assertTrue(dbmod.rate_limit_hit(
                c1, 'bucket', 3, 60, now=now))
            c1.commit()
        self.assertFalse(dbmod.rate_limit_hit(
            c2, 'bucket', 3, 60, now=now))
        c2.rollback()
        # Old rows pruned on record; bucket count bounded.
        dbmod.rate_limit_record(c1, 'fresh', 60, now=now + 7200)
        c1.commit()
        rows = c1.execute(
            'SELECT COUNT(*) n FROM rate_limit_counters'
        ).fetchone()['n']
        self.assertEqual(rows, 1)
        c1.close()
        c2.close()

    def test_login_per_ip_spraying_cap(self):
        app = self.make_app(LOGIN_IP_MAX_ATTEMPTS=3,
                            LOGIN_MAX_ATTEMPTS=5)
        client = app.test_client()
        for name in ('alice', 'bob', 'carol'):
            resp = self.login(name, 'wrong-password', client)
            self.assertEqual(resp.status_code, 401)
        resp = self.login('dave', 'wrong-password', client)
        self.assertEqual(resp.status_code, 429)

    def test_login_timing_dummy_verify(self):
        calls = []
        real = appmod.check_password_hash

        def counting(stored, password):
            calls.append(stored)
            return real(stored, password)

        with mock.patch.object(appmod, 'check_password_hash',
                               counting):
            resp = self.login('no-such-user', 'whatever-password')
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(len(calls), 1)

    def test_ingest_rate_limit_survives_restart(self):
        api_key = self.make_target()
        app = self.make_app(INGEST_RATE_PER_MIN=2)
        client = app.test_client()
        payload = {'event_id': 'rl-1', 'event_type': 'login_success',
                   'username': 'alice', 'synthetic': True}
        self.assertEqual(
            self.ingest(api_key, payload, client).status_code, 202)
        payload['event_id'] = 'rl-2'
        self.assertEqual(
            self.ingest(api_key, payload, client).status_code, 202)
        payload['event_id'] = 'rl-3'
        self.assertEqual(
            self.ingest(api_key, payload, client).status_code, 429)
        # A fresh app instance (restart / other worker) shares it.
        app2 = self.make_app(INGEST_RATE_PER_MIN=2)
        payload['event_id'] = 'rl-4'
        self.assertEqual(self.ingest(
            api_key, payload, app2.test_client()).status_code, 429)

    def test_ingest_auth_errors_unified(self):
        api_key = self.make_target()
        payload = {'event_id': 'auth-1',
                   'event_type': 'login_success', 'synthetic': True}
        bodies = set()
        for key, sign in (('malformed', None),
                          ('unknownkey12.secret', None),
                          (api_key.split('.')[0] + '.wrong', None),
                          (api_key, 'other-key')):
            resp = self.ingest(key, payload, sign_key=sign)
            self.assertEqual(resp.status_code, 401)
            bodies.add(resp.get_json()['error'])
        self.assertEqual(bodies, {'invalid API key'})


class SecurityDefaultsTest(AppFixture):
    def test_cookie_secure_auto_on_with_domain_and_headers(self):
        app = self.make_app(SIEM_DOMAIN='siem.example.com')
        self.assertTrue(app.config['SESSION_COOKIE_SECURE'])
        client = app.test_client()
        resp = client.get('/login')
        self.assertIn('Strict-Transport-Security', resp.headers)
        self.assertIn('camera=()',
                      resp.headers['Permissions-Policy'])
        self.assertEqual(resp.headers['Cache-Control'], 'no-store')

    def test_dev_override_no_hsts(self):
        app = self.make_app(COOKIE_SECURE=False)
        self.assertFalse(app.config['SESSION_COOKIE_SECURE'])
        resp = app.test_client().get('/login')
        self.assertNotIn('Strict-Transport-Security', resp.headers)

    def test_mfa_default_admin_with_key_forced_enrolment(self):
        key = notify.generate_key()
        app = self.make_app(SIEM_ENCRYPTION_KEY=key)
        client = app.test_client()
        resp = self.login('admin', PW, client)
        self.assertEqual(resp.headers['Location'], '/mfa/enroll')
        # Analyst is not covered by the admin default.
        client2 = app.test_client()
        resp = self.login('analyst', PW, client2)
        self.assertEqual(resp.headers['Location'], '/')

    def test_mfa_default_without_key_never_locks_out(self):
        app = self.make_app(SIEM_ENCRYPTION_KEY='')
        client = app.test_client()
        resp = self.login('admin', PW, client)
        self.assertEqual(resp.headers['Location'], '/')
        self.assertEqual(client.get('/').status_code, 200)

    def test_route_policy_matches_decorators(self):
        # Documented manual exceptions: public routes, pending-MFA
        # routes (no full login), and handlers that check CSRF
        # inline. Any NEW mismatch fails this test.
        manual = {
            'health', 'ingest', 'login', 'setup', 'mfa_challenge',
            'mfa_enroll_page', 'logout', 'mfa_enroll_start',
            'mfa_enroll_confirm', 'account', 'mfa_stepup', 'users',
        }
        mismatches = set()
        for endpoint, policy in scopemod.ROUTE_POLICIES.items():
            fn = self.app.view_functions[endpoint]
            roles = getattr(fn, '_policy_roles', None)
            csrf = getattr(fn, '_policy_csrf', False)
            if roles != policy['roles'] or csrf != policy['csrf']:
                mismatches.add(endpoint)
        self.assertEqual(mismatches, manual)


class RotationAndDepsTest(unittest.TestCase):
    def test_multifernet_rotation(self):
        old, new = notify.generate_key(), notify.generate_key()
        ciphertext = secretbox.encrypt_text('synthetic', old)
        self.assertEqual(
            secretbox.decrypt_text(ciphertext, new, previous=old),
            'synthetic')
        rotated = secretbox.encrypt_text(
            'synthetic2', new, previous=old)
        with self.assertRaises(secretbox.SecretBoxError):
            secretbox.decrypt_text(rotated, old)
        # Channel config decrypts under previous key too.
        enc = notify.encrypt_config({'name': 'x'}, old)
        self.assertEqual(
            notify.decrypt_config(enc, new, previous=old),
            {'name': 'x'})

    def test_boto3_pinned_and_mock_upload(self):
        root = os.path.join(os.path.dirname(__file__), '..')
        with open(os.path.join(root, 'requirements.txt')) as fh:
            requirements = fh.read()
        self.assertIn('boto3==', requirements)
        for pinned in ('flask==', 'cryptography==',
                       'scikit-learn=='):
            self.assertIn(pinned, requirements)
        calls = {}

        class FakeClient:
            def upload_file(self, path, bucket, key):
                calls['upload'] = (path, bucket, key)

        fake = mock.MagicMock()
        fake.client.return_value = FakeClient()
        cfg = {'offbox': {'endpoint': '', 'access_key': 'a',
                          'secret_key': 's', 'region': '',
                          'bucket': 'backups', 'prefix': 'siem'}}
        with mock.patch.dict(sys.modules, {'boto3': fake}):
            ops._default_offbox_transport(
                '/tmp/backup.db', 'siem/backup.db', cfg)
        self.assertEqual(calls['upload'],
                         ('/tmp/backup.db', 'backups',
                          'siem/backup.db'))

    def test_retention_default_off_documented_choice(self):
        cfg = ops.resolve_config({})
        self.assertTrue(all(
            days == 0 for days in cfg['retention'].values()))


class PerfAndQueueTest(AppFixture):
    def test_pragmas(self):
        c = self.conn()
        self.assertEqual(c.execute(
            'PRAGMA synchronous').fetchone()[0], 1)  # NORMAL
        self.assertEqual(c.execute(
            'PRAGMA busy_timeout').fetchone()[0], 30000)
        self.assertEqual(c.execute(
            'PRAGMA journal_mode').fetchone()[0], 'wal')
        c.close()

    def test_migration_v14_preserves_data_with_backup(self):
        api_key = self.make_target()
        self.ingest(api_key, {'event_id': 'mig-1',
                              'event_type': 'db_drop',
                              'synthetic': True})
        c = self.conn()
        incidents = c.execute(
            'SELECT COUNT(*) n FROM incidents').fetchone()['n']
        c.execute('DROP TABLE rate_limit_counters')
        c.execute('DROP TABLE detection_queue')
        c.execute('PRAGMA user_version=13')
        c.commit()
        c.close()
        dbmod.init_db(self.db)
        c = self.conn()
        self.assertEqual(c.execute(
            'PRAGMA user_version').fetchone()[0], 14)
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM users').fetchone()['n'], 2)
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM targets').fetchone()['n'], 1)
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM incidents').fetchone()['n'],
            incidents)
        c.close()
        backups = os.listdir(os.path.join(self.tmp.name, 'backups'))
        self.assertTrue(any(b.startswith('pre-migration-')
                            for b in backups))

    def test_detection_failure_queued_then_retried(self):
        api_key = self.make_target()
        payload = {'event_id': 'dq-1', 'event_type': 'db_drop',
                   'username': 'alice', 'synthetic': True}
        with mock.patch.object(
                appmod, 'evaluate_event',
                side_effect=RuntimeError('synthetic failure')):
            resp = self.ingest(api_key, payload)
        # Durable accept, honest empty incident list, queued.
        self.assertEqual(resp.status_code, 202)
        self.assertEqual(resp.get_json()['incidents'], [])
        c = self.conn()
        self.assertEqual(c.execute(
            "SELECT status FROM detection_queue").fetchone()[0],
            'pending')
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM events').fetchone()['n'], 1)
        c.close()
        payload['event_id'] = 'dq-2'
        resp = self.ingest(api_key, payload)
        self.assertEqual(resp.status_code, 202)
        c = self.conn()
        statuses = [r[0] for r in c.execute(
            'SELECT status FROM detection_queue ORDER BY '
            'event_row_id')]
        self.assertEqual(statuses, ['done', 'done'])
        self.assertGreaterEqual(c.execute(
            'SELECT COUNT(*) n FROM incidents').fetchone()['n'], 1)
        c.close()

    def test_keyset_pagination_no_duplicates(self):
        self.login()
        c = self.conn()
        target_id = c.execute(
            "INSERT INTO targets(name,url,key_id,key_salt,key_hash,"
            "created_at) VALUES('T','','k1','s','h',?)",
            (dbmod.now_iso(),)).lastrowid
        for i in range(45):
            c.execute(
                'INSERT INTO incidents(dedup_key,target_id,title,'
                'severity,risk_score,reasons,first_seen,last_seen) '
                'VALUES(?,?,?,?,?,?,?,?)',
                (f'key-{i}', target_id, f'IncidentTitle{i:02d}',
                 'low', 10, '[]', dbmod.now_iso(),
                 dbmod.now_iso()))
            c.execute(
                'INSERT INTO events(event_id,target_id,ts,'
                'received_at,username,event_type,synthetic) '
                'VALUES(?,?,?,?,?,?,1)',
                (f'ev-{i}', target_id, dbmod.now_iso(),
                 dbmod.now_iso(), f'user{i:02d}', 'login_success'))
        c.commit()
        c.close()
        seen_titles, url = [], '/incidents'
        for _ in range(3):
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 200)
            seen_titles += re.findall(
                r'IncidentTitle\d+', resp.get_data(as_text=True))
            match = re.search(
                r'href="(/incidents\?[^"]*cursor=[^&"]+[^"]*)">next',
                resp.get_data(as_text=True))
            if not match:
                break
            url = match.group(1).replace('&amp;', '&')
        self.assertEqual(len(seen_titles), 45)
        self.assertEqual(len(set(seen_titles)), 45)
        seen_users, url = [], '/events'
        for _ in range(2):
            resp = self.client.get(url)
            seen_users += re.findall(
                r'user\d+', resp.get_data(as_text=True))
            match = re.search(
                r'href="(/events\?[^"]*cursor=[^&"]+[^"]*)">next',
                resp.get_data(as_text=True))
            if not match:
                break
            url = match.group(1).replace('&amp;', '&')
        self.assertEqual(len(set(seen_users)), 45)

    def test_export_cap_and_streamed_csv(self):
        api_key = self.make_target()
        self.ingest(api_key, {'event_id': 'exp-1',
                              'event_type': 'db_drop',
                              'synthetic': True})
        resp = self.client.get('/export/incidents.csv')
        self.assertEqual(resp.status_code, 200)
        self.assertIn('id,title,severity', resp.get_data(as_text=True))
        app = self.make_app(EXPORT_MAX_ROWS=1)
        client = app.test_client()
        self.login('admin', PW, client)
        c = self.conn()
        c.execute(
            'INSERT INTO incidents(dedup_key,title,severity,'
            'risk_score,reasons,first_seen,last_seen) '
            "VALUES('extra','Extra','low',1,'[]',?,?)",
            (dbmod.now_iso(), dbmod.now_iso()))
        c.commit()
        c.close()
        resp = client.get('/export/incidents.csv')
        self.assertEqual(resp.status_code, 413)
        self.assertIn('export too large', resp.get_json()['error'])
        resp = client.get('/export/incidents.pdf')
        self.assertEqual(resp.status_code, 413)

    def test_flood_aggregate_exact_count(self):
        api_key = self.make_target()
        c = self.conn()
        target_id = c.execute(
            'SELECT id FROM targets').fetchone()[0]
        now = dbmod.now_iso()
        c.executemany(
            'INSERT INTO events(event_id,target_id,ts,received_at,'
            'source_ip,event_type,http_status,synthetic) '
            "VALUES(?,?,?,?,?,'http_request',200,1)",
            [(f'flood-{i}', target_id, now, now, '8.8.8.8')
             for i in range(350)])
        c.commit()
        c.close()
        resp = self.ingest(api_key, {
            'event_id': 'flood-live', 'event_type': 'http_request',
            'source_ip': '8.8.8.8', 'path': '/x',
            'http_status': 200, 'synthetic': True})
        self.assertEqual(resp.status_code, 202)
        c = self.conn()
        reasons = ' '.join(r[0] for r in c.execute(
            'SELECT reasons FROM incidents'))
        c.close()
        self.assertIn('351 HTTP events', reasons)


if __name__ == '__main__':
    unittest.main()
