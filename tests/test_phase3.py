"""Phase 3 notification + escalation tests. Synthetic fixtures only.

Delivery is exercised against a local fake HTTP server and injected
transports/SMTP factories; no real external send ever happens. The
loopback fake server is reached through the test-only
NOTIFY_ALLOW_PRIVATE override (honoured only with TESTING true).
"""
import hashlib
import hmac
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from werkzeug.security import generate_password_hash  # noqa: E402

from siem_dashboard import create_app, detection, notify  # noqa: E402
from siem_dashboard import db as dbmod  # noqa: E402
from siem_dashboard import scope as scopemod  # noqa: E402

PW = 'Synthetic-Phase3-123!'
_HASH = generate_password_hash(PW)
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
BOT_TOKEN = '123456789:AAE-synthetic-token-value-1234567890'


class FakeServer:
    """Local HTTP endpoint recording requests; status/redirect are
    set by the test before processing the outbox."""

    def __init__(self):
        self.requests = []
        self.status = 200
        self.redirect_to = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(length)
                outer.requests.append({
                    'path': self.path, 'body': body,
                    'headers': dict(self.headers)})
                if outer.redirect_to:
                    self.send_response(302)
                    self.send_header('Location', outer.redirect_to)
                    self.end_headers()
                    return
                self.send_response(outer.status)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        return f'http://127.0.0.1:{self.port}/hook'

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Phase3Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, 'test.db')
        self.key = notify.generate_key()
        self.app = create_app({
            'DB_PATH': self.db, 'SECRET_KEY': 't', 'TESTING': True,
            'SIEM_ENCRYPTION_KEY': self.key,
            # v4 Phase 5: MFA defaults to required for Admin when
            # a key is set; notifications tests opt out.
            'SIEM_REQUIRE_MFA': 'off',
            'SIEM_PUBLIC_URL': 'https://siem.example.com'})
        self.cfg = notify.resolve_config({
            'TESTING': True, 'NOTIFY_ALLOW_PRIVATE': True,
            'SIEM_ENCRYPTION_KEY': self.key,
            'SIEM_PUBLIC_URL': 'https://siem.example.com',
            'NOTIFY_BACKOFF_BASE_SECONDS': 10})
        c = dbmod.connect(self.db)
        self.users = {}
        for name, role in (('admin', 'Admin'), ('analyst_a', 'Analyst'),
                           ('analyst_b', 'Analyst'),
                           ('analyst_c', 'Analyst'),
                           ('viewer_a', 'Viewer')):
            cur = c.execute(
                'INSERT INTO users(username,password_hash,role,'
                'created_at) VALUES(?,?,?,?)',
                (name, _HASH, role, dbmod.now_iso()))
            self.users[name] = cur.lastrowid
        self.targets, self.keys = {}, {}
        for name in ('AlphaSite', 'BetaSite'):
            secret = 'secret-' + name
            salt = 'salt-' + name
            key_id = 'key' + name[:5].lower()
            cur = c.execute(
                'INSERT INTO targets(name,url,key_id,key_salt,key_hash,'
                'created_at) VALUES(?,?,?,?,?,?)',
                (name, 'https://example.invalid', key_id, salt,
                 hashlib.sha256((salt + secret).encode()).hexdigest(),
                 dbmod.now_iso()))
            self.targets[name] = cur.lastrowid
            self.keys[name] = f'{key_id}.{secret}'
        for user, target in (('analyst_a', 'AlphaSite'),
                             ('analyst_c', 'AlphaSite'),
                             ('viewer_a', 'AlphaSite'),
                             ('analyst_b', 'BetaSite')):
            scopemod.grant(c, self.users[user], self.targets[target],
                           'admin', dbmod.now_iso())
        c.commit()
        c.close()
        self.server = FakeServer()

    def tearDown(self):
        self.server.close()
        self.tmp.cleanup()

    # helpers -------------------------------------------------------
    def conn(self):
        return dbmod.connect(self.db)

    def client_for(self, username):
        client = self.app.test_client()
        client.get('/login')
        with client.session_transaction() as sess:
            token = sess['csrf']
        resp = client.post('/login', data={
            'username': username, 'password': PW, 'csrf_token': token})
        self.assertEqual(resp.status_code, 302, username)
        return client

    def csrf(self, client):
        with client.session_transaction() as sess:
            return sess.get('csrf', '')

    def make_channel(self, kind='webhook', target='AlphaSite',
                     min_severity='low', secondary=False,
                     quiet_hours='', created_by='admin', **config):
        if kind == 'webhook':
            config.setdefault('url', self.server.url)
        config.setdefault('name', f'{kind} channel')
        c = self.conn()
        try:
            channel_id = notify.create_channel(
                c, target_id=(self.targets[target] if target else None),
                kind=kind, config=config, min_severity=min_severity,
                quiet_hours=quiet_hours, secondary=secondary,
                created_by=created_by, cfg=self.cfg)
            c.commit()
            return channel_id
        finally:
            c.close()

    def enqueue(self, event_kind='incident_created', severity='high',
                target='AlphaSite', dedup_base='base-1', now=NOW,
                title='Synthetic incident', **kw):
        c = self.conn()
        try:
            ids = notify.enqueue(
                c, event_kind,
                target_id=self.targets[target] if target else None,
                severity=severity, title=title, dedup_base=dedup_base,
                incident_id=kw.pop('incident_id', 42), risk=80,
                mitre='T1110', cfg=self.cfg, now=now, **kw)
            c.commit()
            return ids
        finally:
            c.close()

    def outbox(self):
        c = self.conn()
        try:
            return [dict(r) for r in c.execute(
                'SELECT * FROM notification_outbox ORDER BY id')]
        finally:
            c.close()

    def log_rows(self):
        c = self.conn()
        try:
            return [dict(r) for r in c.execute(
                'SELECT * FROM notification_log ORDER BY id')]
        finally:
            c.close()

    def process(self, now=NOW, cfg=None, **kw):
        return notify.process_outbox_once(
            self.db, cfg=cfg or self.cfg, now=now, **kw)

    # delivery ------------------------------------------------------
    def test_webhook_delivery_signed_and_summary_only(self):
        self.make_channel(signing_secret='signing-secret-value')
        self.enqueue()
        result = self.process()
        self.assertEqual(result['sent'], 1)
        self.assertEqual(len(self.server.requests), 1)
        req = self.server.requests[0]
        body = json.loads(req['body'])
        self.assertEqual(body['severity'], 'high')
        self.assertEqual(body['target'], 'AlphaSite')
        self.assertIn('New incident needs analyst review.',
                      body['text'])
        self.assertNotIn('EN:', body['text'])
        self.assertNotIn('AR:', body['text'])
        expected = 'sha256=' + hmac.new(
            b'signing-secret-value', req['body'],
            hashlib.sha256).hexdigest()
        self.assertEqual(req['headers'].get('X-Signature-256'), expected)
        self.assertEqual(self.outbox()[0]['status'], 'sent')
        self.assertEqual(self.log_rows()[0]['status'], 'sent')

    def test_telegram_delivery_cap_and_one_per_second(self):
        self.make_channel(kind='telegram', bot_token=BOT_TOKEN,
                          chat_id='-1001234567890')
        sent = []

        def transport(url, body, headers, timeout):
            sent.append((url, json.loads(body)))
            return 200, {}, b'{"ok":true}'

        self.enqueue(dedup_base='tg-1', text='x' * 5000)
        self.enqueue(dedup_base='tg-2')
        result = self.process(transport=transport)
        self.assertEqual((result['sent'], result['deferred']), (1, 1))
        url, payload = sent[0]
        self.assertTrue(url.startswith(
            'https://api.telegram.org/bot'))
        self.assertEqual(payload['chat_id'], '-1001234567890')
        self.assertEqual(len(payload['text']), 4096)
        # Second message waits for the 1s-per-chat spacing.
        self.assertEqual(self.process(
            now=NOW + timedelta(milliseconds=500),
            transport=transport)['sent'], 0)
        self.assertEqual(self.process(
            now=NOW + timedelta(seconds=2),
            transport=transport)['sent'], 1)

    def test_email_delivery_via_fake_smtp(self):
        self.make_channel(
            kind='email', smtp_host='mail.example.com', smtp_port=587,
            smtp_username='siem', smtp_password='mail-password-value',
            from_addr='siem@example.com',
            to_addrs='oncall@example.com')
        calls = {}

        class FakeSMTP:
            def __init__(self, host, port, timeout=None):
                calls['host'], calls['port'] = host, port

            def starttls(self, context=None):
                calls['tls'] = True

            def login(self, user, password):
                calls['login'] = (user, password)

            def send_message(self, message):
                calls['message'] = message

            def quit(self):
                calls['quit'] = True

        self.enqueue()
        result = self.process(smtp_factory=FakeSMTP)
        self.assertEqual(result['sent'], 1)
        self.assertTrue(calls['tls'])
        self.assertEqual(calls['login'],
                         ('siem', 'mail-password-value'))
        self.assertIn('[SIEM HIGH]', calls['message']['Subject'])
        self.assertNotIn('mail-password-value',
                         calls['message'].as_string())

    def test_retry_backoff_then_dead(self):
        self.server.status = 500
        self.make_channel()
        self.enqueue()
        cfg = dict(self.cfg, max_attempts=3)
        self.assertEqual(self.process(cfg=cfg)['failed'], 1)
        row = self.outbox()[0]
        self.assertEqual(row['attempts'], 1)
        self.assertEqual(notify._parse_iso(row['next_attempt_at']),
                         NOW + timedelta(seconds=10))
        # Not due yet: no extra attempt.
        self.assertEqual(self.process(
            now=NOW + timedelta(seconds=5), cfg=cfg)['failed'], 0)
        self.assertEqual(self.process(
            now=NOW + timedelta(seconds=10), cfg=cfg)['failed'], 1)
        row = self.outbox()[0]
        self.assertEqual(notify._parse_iso(row['next_attempt_at']),
                         NOW + timedelta(seconds=30))  # 10 + 20 backoff
        self.assertEqual(self.process(
            now=NOW + timedelta(seconds=30), cfg=cfg)['dead'], 1)
        self.assertEqual(self.outbox()[0]['status'], 'dead')
        self.assertEqual([r['status'] for r in self.log_rows()],
                         ['failed', 'failed', 'dead'])
        self.assertIn('HTTP 500', self.log_rows()[0]['detail'])

    def test_dedup_and_rate_cap(self):
        self.make_channel()
        self.assertEqual(len(self.enqueue(dedup_base='same')), 1)
        self.assertEqual(len(self.enqueue(dedup_base='same')), 0)
        self.assertEqual(len(self.outbox()), 1)
        self.enqueue(dedup_base='other')
        cfg = dict(self.cfg, channel_per_min=1)
        result = self.process(cfg=cfg)
        self.assertEqual((result['sent'], result['deferred']), (1, 1))

    def test_lease_blocks_second_worker(self):
        self.make_channel()
        self.enqueue()
        c = self.conn()
        c.execute(
            'INSERT INTO worker_leases(name,owner,expires_at,'
            'heartbeat_at) VALUES(?,?,?,?)',
            (notify.LEASE_NAME, 'other-worker',
             notify._iso(NOW + timedelta(seconds=60)),
             notify._iso(NOW)))
        c.commit()
        c.close()
        result = self.process()
        self.assertTrue(result['lease_held'])
        self.assertEqual(len(self.server.requests), 0)
        # Expired lease: delivery proceeds.
        c = self.conn()
        c.execute('UPDATE worker_leases SET expires_at=?',
                  (notify._iso(NOW - timedelta(seconds=1)),))
        c.commit()
        c.close()
        self.assertEqual(self.process()['sent'], 1)

    def test_worker_not_started_in_testing(self):
        self.assertIsNone(self.app.extensions['notify_worker'])

    # routing -------------------------------------------------------
    def test_routing_target_and_min_severity(self):
        self.make_channel(min_severity='critical')
        self.assertEqual(self.enqueue(severity='high'), [])
        self.assertEqual(self.enqueue(
            severity='critical', target='BetaSite',
            dedup_base='beta'), [])
        self.assertEqual(len(self.enqueue(
            severity='critical', dedup_base='alpha-crit')), 1)

    def test_quiet_hours_defer_below_critical_only(self):
        self.make_channel(quiet_hours='22:00-07:00')
        night = datetime(2026, 12, 17, 23, 0, tzinfo=timezone.utc)
        self.enqueue(severity='high', dedup_base='quiet-high',
                     now=night)
        self.enqueue(severity='critical', dedup_base='quiet-crit',
                     now=night)
        result = self.process(now=night)
        self.assertEqual(result['sent'], 1)  # critical only
        rows = {json.loads(r['payload_json'])['severity']: r
                for r in self.outbox()}
        self.assertEqual(
            notify._parse_iso(rows['high']['next_attempt_at']),
            datetime(2026, 12, 18, 7, 0, tzinfo=timezone.utc))
        morning = datetime(2026, 12, 18, 7, 0, tzinfo=timezone.utc)
        self.assertEqual(self.process(now=morning)['sent'], 1)

    def test_low_severity_hourly_digest(self):
        self.make_channel(min_severity='low')
        at = datetime(2026, 12, 17, 10, 15, tzinfo=timezone.utc)
        for i in range(3):
            self.enqueue(severity='low', dedup_base=f'low-{i}',
                         now=at, title=f'Low incident {i}')
        self.assertTrue(all(r['status'] == 'digest'
                            and r['event_kind'] == 'digest'
                            for r in self.outbox()))
        self.assertEqual(self.process(
            now=at + timedelta(minutes=30))['digests'], 0)
        result = self.process(
            now=datetime(2026, 12, 17, 11, 0, tzinfo=timezone.utc))
        self.assertEqual(result['digests'], 1)
        self.assertEqual(len(self.server.requests), 1)
        text = json.loads(self.server.requests[0]['body'])['text']
        for i in range(3):
            self.assertIn(f'Low incident {i}', text)
        self.assertTrue(all(r['status'] == 'digested'
                            for r in self.outbox()))
        self.assertEqual(self.log_rows()[0]['event_kind'], 'digest')

    def test_ack_sla_escalation_primary_and_secondary(self):
        self.make_channel(name='primary hook')
        self.make_channel(name='secondary hook', secondary=True)
        c = self.conn()
        cur = c.execute(
            'INSERT INTO incidents(dedup_key,target_id,title,severity,'
            'risk_score,reasons,first_seen,last_seen) '
            'VALUES(?,?,?,?,?,?,?,?)',
            ('ack-1', self.targets['AlphaSite'], 'Unacked critical',
             'critical', 95, '[]',
             notify._iso(NOW - timedelta(minutes=20)),
             notify._iso(NOW - timedelta(minutes=20))))
        incident_id = cur.lastrowid
        # A high incident inside its 60-minute SLA: no escalation.
        c.execute(
            'INSERT INTO incidents(dedup_key,target_id,title,severity,'
            'risk_score,reasons,first_seen,last_seen) '
            'VALUES(?,?,?,?,?,?,?,?)',
            ('ack-2', self.targets['AlphaSite'], 'Recent high',
             'high', 80, '[]',
             notify._iso(NOW - timedelta(minutes=30)),
             notify._iso(NOW - timedelta(minutes=30))))
        c.commit()
        inserted = notify.check_escalations(c, cfg=self.cfg, now=NOW)
        c.commit()
        self.assertEqual(len(inserted), 2)  # primary + secondary
        # Same round again: dedup collapses.
        self.assertEqual(notify.check_escalations(
            c, cfg=self.cfg, now=NOW), [])
        c.commit()
        # Next SLA round re-notifies.
        later = NOW + timedelta(minutes=16)
        self.assertEqual(len(notify.check_escalations(
            c, cfg=self.cfg, now=later)), 2)
        c.commit()
        # Acknowledged (disposition leaves OPEN): no more rounds.
        c.execute("UPDATE incidents SET "
                  "disposition='INVESTIGATING'")
        c.commit()
        self.assertEqual(notify.check_escalations(
            c, cfg=self.cfg, now=NOW + timedelta(hours=2)), [])
        c.close()
        kinds = {r['event_kind'] for r in self.outbox()}
        self.assertEqual(kinds, {'ack_sla_escalation'})

    def test_severity_escalation_via_detection_upsert(self):
        self.make_channel(min_severity='low')
        c = self.conn()
        cur = c.execute(
            'INSERT INTO events(event_id,target_id,ts,received_at,'
            'event_type) VALUES(?,?,?,?,?)',
            ('evt-esc', self.targets['AlphaSite'], dbmod.now_iso(),
             dbmod.now_iso(), 'login_failed'))
        event_pk = cur.lastrowid
        args = (c, 'dedup-esc', self.targets['AlphaSite'],
                'Brute-force login burst')
        detection._upsert_incident(
            *args, 'medium', 50, ['r'], 'T1110', 'someuser',
            '203.0.113.7', event_pk, 0)
        detection._upsert_incident(
            *args, 'high', 80, ['r'], 'T1110', 'someuser',
            '203.0.113.7', event_pk, 0)
        # Repeat at same severity and a downgrade attempt: no new
        # notification, stored severity stays high.
        detection._upsert_incident(
            *args, 'high', 80, ['r'], 'T1110', 'someuser',
            '203.0.113.7', event_pk, 0)
        detection._upsert_incident(
            *args, 'low', 10, ['r'], 'T1110', 'someuser',
            '203.0.113.7', event_pk, 0)
        c.commit()
        severity = c.execute(
            'SELECT severity FROM incidents').fetchone()['severity']
        c.close()
        self.assertEqual(severity, 'high')
        self.assertEqual([r['event_kind'] for r in self.outbox()],
                         ['incident_created', 'severity_escalated'])
        for row in self.outbox():
            self.assertNotIn('someuser', row['payload_json'])
            self.assertNotIn('203.0.113.7', row['payload_json'])

    # SSRF ----------------------------------------------------------
    def test_ssrf_rejected_at_save_and_send(self):
        for url in ('https://127.0.0.1/hook', 'https://10.0.0.5/hook',
                    'https://169.254.169.254/latest',
                    'http://hooks.example.com/hook',
                    'https://user:pass@hooks.example.com/hook'):
            with self.subTest(url=url):
                with self.assertRaises(notify.NotifyError):
                    notify.validate_webhook_url(url)
        # Host name resolving privately is refused at send time.
        self.make_channel(url='https://hooks.example.com/hook')
        self.enqueue()
        result = self.process(
            cfg=dict(self.cfg, allow_private=False),
            resolver=lambda host, port: ['10.1.2.3'])
        self.assertEqual(result['failed'], 1)
        self.assertIn('SSRF', self.log_rows()[0]['detail'])
        self.assertEqual(len(self.server.requests), 0)

    def test_redirect_to_private_rejected(self):
        self.server.redirect_to = 'https://127.0.0.1:9/evil'
        self.make_channel()  # loopback fake server, test override
        self.enqueue()
        result = self.process()
        self.assertEqual(result['failed'], 1)
        self.assertEqual(len(self.server.requests), 1)
        detail = self.log_rows()[0]['detail']
        self.assertTrue('private' in detail or 'SSRF' in detail,
                        detail)

    def test_allow_private_only_with_testing(self):
        notify.set_runtime_config({})
        try:
            self.assertFalse(notify.resolve_config(
                {'NOTIFY_ALLOW_PRIVATE': True})['allow_private'])
            self.assertTrue(notify.resolve_config(
                {'NOTIFY_ALLOW_PRIVATE': True,
                 'TESTING': True})['allow_private'])
        finally:
            notify.set_runtime_config(
                {k: self.app.config.get(k)
                 for k in notify.CONFIG_KEYS})

    # secrets -------------------------------------------------------
    def test_secret_encrypted_masked_and_scrubbed(self):
        admin = self.client_for('admin')
        resp = admin.post('/notifications/channels', data={
            'csrf_token': self.csrf(admin), 'name': 'On-call chat',
            'kind': 'telegram', 'target_id': '', 'min_severity': 'high',
            'bot_token': BOT_TOKEN, 'chat_id': '-1001234567890'})
        self.assertEqual(resp.status_code, 302)
        page = admin.get('/notifications').data
        self.assertNotIn(BOT_TOKEN.encode(), page)
        self.assertNotIn(b'-1001234567890', page)
        self.assertIn(b'On-call chat', page)
        c = self.conn()
        row = c.execute('SELECT config_enc FROM '
                        'notification_channels').fetchone()
        self.assertNotIn(BOT_TOKEN, row['config_enc'])
        audit = ' '.join(r['detail'] for r in c.execute(
            'SELECT detail FROM audit_log'))
        self.assertNotIn(BOT_TOKEN, audit)
        c.close()
        # A transport error echoing the token is scrubbed in the log.
        self.enqueue(target=None, dedup_base='scrub')

        def transport(url, body, headers, timeout):
            raise RuntimeError(f'failed for {url}')

        self.assertEqual(self.process(transport=transport)['failed'],
                         1)
        self.assertNotIn(BOT_TOKEN, self.log_rows()[0]['detail'])
        self.assertNotIn(BOT_TOKEN, self.outbox()[0]['last_error'])

    def test_refuses_save_without_encryption_key(self):
        cfg = dict(self.cfg, encryption_key='')
        c = self.conn()
        with self.assertRaises(notify.NotifyError):
            notify.create_channel(
                c, target_id=None, kind='webhook',
                config={'name': 'x', 'url': 'https://h.example.com/'},
                created_by='admin', cfg=cfg)
        c.close()
        self.assertEqual(self.outbox(), [])
        c = self.conn()
        count = c.execute('SELECT COUNT(*) n FROM '
                          'notification_channels').fetchone()['n']
        c.close()
        self.assertEqual(count, 0)

    # scope / UI ----------------------------------------------------
    def test_scope_isolation_and_roles(self):
        a = self.client_for('analyst_a')
        resp = a.post('/notifications/channels', data={
            'csrf_token': self.csrf(a), 'name': 'AlphaHook',
            'kind': 'webhook',
            'target_id': str(self.targets['AlphaSite']),
            'min_severity': 'high',
            'webhook_url': 'https://hooks.example.com/alpha'})
        self.assertEqual(resp.status_code, 302)
        c = self.conn()
        channel_id = c.execute(
            'SELECT id FROM notification_channels').fetchone()['id']
        c.close()
        # B (Beta only) cannot see or manage it.
        b = self.client_for('analyst_b')
        self.assertNotIn(b'AlphaHook',
                         b.get('/notifications').data)
        for action in ('test', 'toggle', 'delete'):
            resp = b.post(
                f'/notifications/channels/{channel_id}/{action}',
                data={'csrf_token': self.csrf(b)})
            self.assertEqual(resp.status_code, 404, action)
        # C shares the target: sees it, but only creator/Admin manage.
        analyst_c = self.client_for('analyst_c')
        self.assertIn(b'AlphaHook',
                      analyst_c.get('/notifications').data)
        resp = analyst_c.post(
            f'/notifications/channels/{channel_id}/test',
            data={'csrf_token': self.csrf(analyst_c)})
        self.assertEqual(resp.status_code, 403)
        # Viewer assigned to Alpha: read-only.
        viewer = self.client_for('viewer_a')
        self.assertIn(b'AlphaHook',
                      viewer.get('/notifications').data)
        resp = viewer.post('/notifications/channels', data={
            'csrf_token': self.csrf(viewer), 'name': 'Nope',
            'kind': 'webhook',
            'target_id': str(self.targets['AlphaSite']),
            'webhook_url': 'https://hooks.example.com/x'})
        self.assertEqual(resp.status_code, 403)
        # Analyst cannot create global or out-of-scope channels.
        resp = a.post('/notifications/channels', data={
            'csrf_token': self.csrf(a), 'name': 'GlobalNope',
            'kind': 'webhook', 'target_id': '',
            'webhook_url': 'https://hooks.example.com/x'})
        self.assertEqual(resp.status_code, 403)
        resp = a.post('/notifications/channels', data={
            'csrf_token': self.csrf(a), 'name': 'BetaNope',
            'kind': 'webhook',
            'target_id': str(self.targets['BetaSite']),
            'webhook_url': 'https://hooks.example.com/x'})
        self.assertEqual(resp.status_code, 404)
        # CSRF is required.
        resp = a.post('/notifications/channels', data={
            'name': 'NoCsrf', 'kind': 'webhook',
            'target_id': str(self.targets['AlphaSite']),
            'webhook_url': 'https://hooks.example.com/x'})
        self.assertEqual(resp.status_code, 400)
        # Admin global channel is invisible to scoped analysts.
        admin = self.client_for('admin')
        admin.post('/notifications/channels', data={
            'csrf_token': self.csrf(admin), 'name': 'GlobalHook',
            'kind': 'webhook', 'target_id': '',
            'webhook_url': 'https://hooks.example.com/global'})
        self.assertIn(b'GlobalHook',
                      admin.get('/notifications').data)
        self.assertNotIn(b'GlobalHook',
                         a.get('/notifications').data)

    def test_test_send_audited_and_logged(self):
        # Point the channel at the fake server through the UI; the
        # test-only override allows the loopback http endpoint.
        self.app.config['NOTIFY_ALLOW_PRIVATE'] = True
        admin = self.client_for('admin')
        admin.post('/notifications/channels', data={
            'csrf_token': self.csrf(admin), 'name': 'FakeHook',
            'kind': 'webhook', 'target_id': '',
            'min_severity': 'high', 'webhook_url': self.server.url})
        c = self.conn()
        channel_id = c.execute(
            'SELECT id FROM notification_channels').fetchone()['id']
        c.close()
        resp = admin.post(
            f'/notifications/channels/{channel_id}/test',
            data={'csrf_token': self.csrf(admin)},
            follow_redirects=True)
        self.assertIn(b'Test notification delivered', resp.data)
        self.assertEqual(len(self.server.requests), 1)
        body = json.loads(self.server.requests[0]['body'])
        self.assertEqual(body['event_kind'], 'test')
        c = self.conn()
        actions = [r['action'] for r in c.execute(
            'SELECT action FROM audit_log')]
        c.close()
        self.assertIn('notification_test_sent', actions)
        self.assertIn('notification_channel_created', actions)
        page = admin.get('/notifications').data
        self.assertIn(b'Delivery log', page)
        self.assertIn(b'sent', page)

    # ingest safety + migration ------------------------------------
    def _ingest(self, client, event_id, event_type='honeytoken_access'):
        body = json.dumps({
            'event_id': event_id, 'event_type': event_type,
            'username': 'secretuser', 'source_ip': '203.0.113.99',
            'evidence': 'secret evidence text',
            'table_name': 'honeytoken_table'}).encode()
        ts = str(int(time.time()))
        key = self.keys['AlphaSite']
        sig = hmac.new(key.encode(), ts.encode() + b'.' + body,
                       hashlib.sha256).hexdigest()
        return client.post('/api/v2/ingest', data=body, headers={
            'X-API-Key': key, 'X-Timestamp': ts, 'X-Signature': sig,
            'Content-Type': 'application/json'})

    def test_broken_channel_never_blocks_ingest(self):
        self.server.status = 500
        self.make_channel(target=None, name='broken hook')
        c = self.conn()
        # A channel whose secret cannot be decrypted at all.
        c.execute(
            'INSERT INTO notification_channels(target_id,user_scope,'
            'kind,config_enc,min_severity,created_by,created_at) '
            'VALUES(NULL,?,?,?,?,?,?)',
            ('global', 'webhook', 'not-valid-ciphertext', 'low',
             'admin', dbmod.now_iso()))
        c.commit()
        c.close()
        client = self.app.test_client()
        resp = self._ingest(client, 'evt-broken-1')
        self.assertEqual(resp.status_code, 202)
        rows = self.outbox()
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertNotIn('secretuser', row['payload_json'])
            self.assertNotIn('203.0.113.99', row['payload_json'])
            self.assertNotIn('secret evidence', row['payload_json'])
            self.assertIn('https://siem.example.com/incidents/',
                          row['payload_json'])
        result = self.process(now=datetime.now(timezone.utc))
        self.assertEqual(result['failed'], 2)
        # Ingest still accepts afterwards.
        resp = self._ingest(client, 'evt-broken-2',
                            event_type='login_success')
        self.assertEqual(resp.status_code, 202)

    def test_migration_from_pre_phase3_db(self):
        c = self.conn()
        for table in ('notification_log', 'notification_outbox',
                      'notification_channels', 'worker_leases'):
            c.execute(f'DROP TABLE {table}')
        c.commit()
        c.close()
        app2 = create_app({'DB_PATH': self.db, 'SECRET_KEY': 't',
                           'TESTING': True,
                           'SIEM_ENCRYPTION_KEY': self.key})
        backups = os.listdir(os.path.join(self.tmp.name, 'backups'))
        self.assertTrue(any(b.startswith('pre-migration-')
                            for b in backups), backups)
        c = self.conn()
        tables = {r['name'] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        users = c.execute('SELECT COUNT(*) n FROM users').fetchone()['n']
        c.close()
        for table in ('notification_log', 'notification_outbox',
                      'notification_channels', 'worker_leases'):
            self.assertIn(table, tables)
        self.assertEqual(users, 5)
        client = app2.test_client()
        client.get('/login')
        with client.session_transaction() as sess:
            token = sess['csrf']
        resp = client.post('/login', data={
            'username': 'admin', 'password': PW, 'csrf_token': token})
        self.assertEqual(resp.status_code, 302)
        resp = self._ingest(client, 'evt-after-migration',
                            event_type='login_success')
        self.assertEqual(resp.status_code, 202)


if __name__ == '__main__':
    unittest.main()
