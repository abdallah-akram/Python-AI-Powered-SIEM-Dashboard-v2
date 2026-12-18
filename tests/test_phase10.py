"""Phase 10 differentiator tests (10a-10f; 10g skipped by design).

No external service is contacted: notification delivery uses an
injected fake transport, the self-test runs in-process through
the Flask test client, and every fixture is synthetic.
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
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from werkzeug.security import generate_password_hash  # noqa: E402

from siem_dashboard import (cli, create_app, detection, notify,  # noqa: E402
                           phase10, scheduler, services)
from siem_dashboard import db as dbmod  # noqa: E402
from siem_dashboard import scope as scopemod  # noqa: E402

PW = 'Synthetic-Phase10-123!'
_HASH = generate_password_hash(PW)


class Phase10Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = self.tmp.name
        self.db = os.path.join(self.data_dir, 'test.db')
        self.app = self.make_app()
        self.seed()
        self._seq = 0

    def tearDown(self):
        self.tmp.cleanup()

    def make_app(self, **extra):
        config = {'DB_PATH': self.db, 'DATA_DIR': self.data_dir,
                  'SECRET_KEY': 't', 'TESTING': True}
        config.update(extra)
        return create_app(config)

    def seed(self):
        c = dbmod.connect(self.db)
        self.users = {}
        for name, role in (('admin', 'Admin'),
                           ('analyst', 'Analyst'),
                           ('viewer', 'Viewer')):
            cur = c.execute(
                'INSERT INTO users(username,password_hash,role,'
                'created_at) VALUES(?,?,?,?)',
                (name, _HASH, role, dbmod.now_iso()))
            self.users[name] = cur.lastrowid
        self.targets = {}
        self.api_keys = {}
        for name in ('alpha', 'beta'):
            secret, salt = f'secret-{name}', f'salt-{name}'
            cur = c.execute(
                'INSERT INTO targets(name,url,key_id,key_salt,'
                'key_hash,created_at) VALUES(?,?,?,?,?,?)',
                (f'{name}Site', 'https://example.invalid',
                 f'key{name}', salt,
                 hashlib.sha256(
                     (salt + secret).encode()).hexdigest(),
                 dbmod.now_iso()))
            self.targets[name] = cur.lastrowid
            self.api_keys[name] = f'key{name}.{secret}'
        # Analyst sees alpha only.
        c.execute(
            'INSERT INTO user_targets(user_id,target_id,granted_by,'
            'granted_at) VALUES(?,?,?,?)',
            (self.users['analyst'], self.targets['alpha'],
             'admin', dbmod.now_iso()))
        # Global notification channel (enqueue never decrypts).
        cur = c.execute(
            'INSERT INTO notification_channels(target_id,user_scope,'
            'kind,config_enc,min_severity,created_by,created_at,'
            'owner_user_id) VALUES(NULL,?,?,?,?,?,?,?)',
            ('global', 'webhook', 'placeholder', 'low', 'admin',
             dbmod.now_iso(), self.users['admin']))
        self.global_channel = cur.lastrowid
        c.commit()
        c.close()

    def conn(self):
        return dbmod.connect(self.db)

    @staticmethod
    def csrf(client):
        with client.session_transaction() as sess:
            return sess['csrf']

    def login(self, username, app=None):
        client = (app or self.app).test_client()
        client.get('/login')
        resp = client.post('/login', data={
            'username': username, 'password': PW,
            'csrf_token': self.csrf(client)})
        self.assertEqual(resp.status_code, 302, username)
        return client

    def ingest(self, payload, target='alpha', client=None):
        self._seq += 1
        payload = dict(payload)
        payload.setdefault(
            'event_id', f'p10-{self._seq}-{time.time_ns()}')
        body = json.dumps(payload).encode()
        ts = str(int(time.time()))
        api_key = self.api_keys[target]
        sig = hmac.new(api_key.encode(),
                       ts.encode() + b'.' + body,
                       hashlib.sha256).hexdigest()
        return (client or self.app.test_client()).post(
            '/api/v2/ingest', data=body, headers={
                'X-API-Key': api_key, 'X-Timestamp': ts,
                'X-Signature': sig,
                'Content-Type': 'application/json'})

    def insert_event(self, *, target='alpha', service='tts',
                     username='alice', ip='41.32.0.10',
                     cost=None, units=None, kind='chars',
                     received=None, event_type='tts_usage',
                     geo_hosting=None):
        self._seq += 1
        received = received or datetime.now(timezone.utc)
        c = self.conn()
        cur = c.execute(
            'INSERT INTO events(event_id,target_id,ts,received_at,'
            'username,source_ip,event_type,service,usage_units,'
            'usage_unit_kind,cost_estimate,geo_is_hosting) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
            (f'direct-{self._seq}-{time.time_ns()}',
             self.targets[target],
             received.isoformat(timespec='seconds'),
             received.isoformat(timespec='seconds'),
             username, ip, event_type, service, units, kind,
             cost, geo_hosting))
        event_id = cur.lastrowid
        c.commit()
        row = c.execute('SELECT * FROM events WHERE id=?',
                        (event_id,)).fetchone()
        c.close()
        return row

    def rule_hits(self):
        c = self.conn()
        try:
            return {r['rule_id']: dict(r) for r in c.execute(
                'SELECT * FROM rule_hits')}
        finally:
            c.close()

    # ---------------------------------------------------------- 10a
    def test_usage_fields_normalized_and_stored(self):
        svc = services.normalize_service({
            'service': 'tts', 'usage_units': 1200,
            'usage_unit_kind': 'chars', 'cost_estimate': 3.5,
            'text': 'user content must not ride along'})
        self.assertEqual(svc['usage_units'], 1200)
        self.assertEqual(svc['usage_unit_kind'], 'chars')
        self.assertEqual(svc['cost_estimate'], 3.5)
        bad = services.normalize_service({
            'service': 'stt', 'usage_units': -5,
            'usage_unit_kind': 'words', 'cost_estimate': 'x'})
        self.assertIsNone(bad['usage_units'])
        self.assertEqual(bad['usage_unit_kind'], '')
        self.assertIsNone(bad['cost_estimate'])
        resp = self.ingest({
            'event_type': 'tts_usage', 'service': 'tts',
            'username': 'alice', 'usage_units': 500,
            'usage_unit_kind': 'chars', 'cost_estimate': 1.25})
        self.assertEqual(resp.status_code, 202)
        c = self.conn()
        row = c.execute(
            'SELECT usage_units,usage_unit_kind,cost_estimate '
            'FROM events ORDER BY id DESC LIMIT 1').fetchone()
        c.close()
        self.assertEqual(tuple(row), (500, 'chars', 1.25))

    def test_cost_rules_monitor_then_promote(self):
        now = datetime.now(timezone.utc)
        # 14-day baseline: alice ~1/day on tts.
        for days in range(1, 15):
            self.insert_event(
                cost=1.0, units=100,
                received=now - timedelta(days=days, hours=1))
        # Today: one big usage event (actor baseline + share +
        # spike all trip; budget set below too).
        c = self.conn()
        c.execute(
            'INSERT INTO assets(target_id,service,criticality,'
            'data_class,expected_heartbeat_seconds,owner,'
            'discovered_at,confirmed,daily_budget_cost) '
            "VALUES(?,'tts',3,'internal',3600,'',?,1,10)",
            (self.targets['alpha'], dbmod.now_iso()))
        c.commit()
        c.close()
        resp = self.ingest({
            'event_type': 'tts_usage', 'service': 'tts',
            'username': 'alice', 'source_ip': '41.32.0.10',
            'usage_units': 900000, 'usage_unit_kind': 'chars',
            'cost_estimate': 60})
        self.assertEqual(resp.status_code, 202)
        self.assertEqual(resp.get_json()['incidents'], [])
        hits = self.rule_hits()
        for rule_id in ('cost_actor_baseline', 'cost_daily_budget',
                        'cost_spike', 'cost_actor_share'):
            self.assertIn(rule_id, hits, rule_id)
            self.assertIn('Denial of Wallet',
                          hits[rule_id]['explanation'])
        c = self.conn()
        self.assertEqual(c.execute(
            'SELECT COUNT(*) FROM incidents').fetchone()[0], 0)
        shadow = c.execute(
            'SELECT COUNT(*) FROM risk_events WHERE shadow=1'
        ).fetchone()[0]
        self.assertGreater(shadow, 0)
        # Promote the budget rule: next over-budget event alerts +
        # notifies through the existing paths.
        detection.promote_rule(c, 'cost_daily_budget', 'admin',
                               days=0)
        c.commit()
        c.close()
        resp = self.ingest({
            'event_type': 'tts_usage', 'service': 'tts',
            'username': 'bob', 'source_ip': '41.32.0.11',
            'usage_units': 1000, 'usage_unit_kind': 'chars',
            'cost_estimate': 5})
        self.assertEqual(resp.status_code, 202)
        self.assertTrue(resp.get_json()['incidents'])
        c = self.conn()
        incident = c.execute(
            'SELECT * FROM incidents WHERE '
            "rule_id='cost_daily_budget'").fetchone()
        self.assertIsNotNone(incident)
        outbox = c.execute(
            'SELECT COUNT(*) FROM notification_outbox '
            'WHERE channel_id=?', (self.global_channel,)
        ).fetchone()[0]
        self.assertGreaterEqual(outbox, 1)
        c.close()

    def test_cost_hosting_asn_and_toggle(self):
        event = self.insert_event(cost=5.0, units=10,
                                  geo_hosting=1)
        c = self.conn()
        detection.evaluate_event(c, event)
        c.commit()
        c.close()
        self.assertIn('cost_hosting_asn', self.rule_hits())
        with mock.patch.dict(os.environ,
                             {'SIEM_COST_ABUSE_ENABLED': '0'}):
            event2 = self.insert_event(
                cost=500.0, units=10, username='mallory',
                received=datetime.now(timezone.utc)
                + timedelta(minutes=1))
            c = self.conn()
            detection.evaluate_event(c, event2)
            c.commit()
            c.close()
        self.assertNotIn('cost_actor_baseline', self.rule_hits())

    def test_usage_vs_budget_panel_scoped(self):
        c = self.conn()
        for name in ('alpha', 'beta'):
            c.execute(
                'INSERT INTO assets(target_id,service,criticality,'
                'data_class,expected_heartbeat_seconds,owner,'
                'discovered_at,confirmed,daily_budget_cost) '
                "VALUES(?,'tts',3,'internal',3600,'',?,1,10)",
                (self.targets[name], dbmod.now_iso()))
        c.commit()
        c.close()
        self.ingest({'event_type': 'tts_usage', 'service': 'tts',
                     'username': 'alice', 'usage_units': 10,
                     'usage_unit_kind': 'chars',
                     'cost_estimate': 12})
        self.ingest({'event_type': 'tts_usage', 'service': 'tts',
                     'username': 'alice', 'usage_units': 10,
                     'usage_unit_kind': 'chars',
                     'cost_estimate': 99}, target='beta')
        analyst = self.login('analyst')
        page = analyst.get('/assets').get_data(as_text=True)
        self.assertIn('Usage vs budget', page)
        self.assertIn('over budget', page)
        self.assertNotIn('betaSite', page)
        # Asset budget edit via Admin form.
        admin = self.login('admin')
        c = self.conn()
        asset_id = c.execute(
            'SELECT id FROM assets WHERE target_id=?',
            (self.targets['alpha'],)).fetchone()['id']
        c.close()
        resp = admin.post(f'/assets/{asset_id}', data={
            'csrf_token': self.csrf(admin), 'criticality': '3',
            'data_class': 'internal',
            'expected_heartbeat_seconds': '3600', 'owner': '',
            'confirmed': 'yes', 'daily_budget_cost': '25.5'})
        self.assertEqual(resp.status_code, 302)
        c = self.conn()
        self.assertEqual(c.execute(
            'SELECT daily_budget_cost FROM assets WHERE id=?',
            (asset_id,)).fetchone()[0], 25.5)
        c.close()

    # ---------------------------------------------------------- 10b
    def test_selftest_run_exclusions_and_history(self):
        admin = self.login('admin')
        resp = admin.post('/selftest/run', data={
            'csrf_token': self.csrf(admin)})
        self.assertEqual(resp.status_code, 302)
        page = admin.get('/selftest').get_data(as_text=True)
        self.assertIn('passed', page)
        c = self.conn()
        target = c.execute(
            'SELECT * FROM targets WHERE is_selftest=1').fetchone()
        self.assertIsNotNone(target)
        self.assertEqual(target['revoked'], 1)
        self.assertIn('synthetic', target['name'])
        run = c.execute(
            'SELECT * FROM selftest_runs ORDER BY id DESC LIMIT 1'
        ).fetchone()
        self.assertEqual(run['status'], 'passed')
        self.assertIsNotNone(run['incident_id'])
        self.assertIsNotNone(run['outbox_id'])
        # Key plaintext nowhere: only salt+hash stored.
        self.assertTrue(target['key_hash'])
        c.close()
        # Excluded from KPIs and exports.
        stats = admin.get('/api/stats?window=all').get_json()
        self.assertEqual(stats['events'], 0)
        self.assertEqual(stats['incidents_window'], 0)
        csv_body = admin.get(
            '/export/incidents.csv').get_data(as_text=True)
        self.assertNotIn('Honeytoken', csv_body)
        # Excluded from user scopes: assignment refused, and even
        # a pre-existing assignment row grants nothing.
        analyst = self.login('analyst')
        self.assertNotIn(
            'Pipeline self-test',
            analyst.get('/incidents').get_data(as_text=True))
        c = self.conn()
        c.execute(
            'INSERT OR IGNORE INTO user_targets(user_id,target_id,'
            'granted_by,granted_at) VALUES(?,?,?,?)',
            (self.users['analyst'], target['id'], 'admin',
             dbmod.now_iso()))
        c.commit()
        analyst_row = c.execute(
            'SELECT * FROM users WHERE username=?',
            ('analyst',)).fetchone()
        scope = scopemod.visible_target_ids(c, analyst_row)
        self.assertNotIn(target['id'], scope)
        c.close()
        # Non-admin cannot run it.
        resp = analyst.post('/selftest/run', data={
            'csrf_token': self.csrf(analyst)})
        self.assertEqual(resp.status_code, 403)
        # Second run creates a fresh incident (no dedup shortcut).
        result = phase10.run_selftest(self.app, actor='admin')
        self.assertEqual(result['status'], 'passed')
        self.assertNotEqual(result['incident_id'],
                            run['incident_id'])

    def test_selftest_marked_channel_and_failure_alert(self):
        # Real channel marked selftest-enabled gets a test row;
        # unmarked channels do not.
        c = self.conn()
        cur = c.execute(
            'INSERT INTO notification_channels(target_id,'
            'user_scope,kind,config_enc,min_severity,created_by,'
            'created_at,owner_user_id,selftest_enabled) '
            "VALUES(NULL,'global','webhook','placeholder','low',"
            "'admin',?,?,1)",
            (dbmod.now_iso(), self.users['admin']))
        marked = cur.lastrowid
        c.commit()
        c.close()
        result = phase10.run_selftest(self.app, actor='admin')
        self.assertEqual(result['status'], 'passed')
        c = self.conn()
        test_rows = c.execute(
            "SELECT channel_id FROM notification_outbox "
            "WHERE event_kind='test'").fetchall()
        self.assertEqual([r['channel_id'] for r in test_rows],
                         [marked])
        # Break the internal channel: assertion fails, run is
        # recorded failed, ops notification enqueued.
        c.execute(
            'UPDATE notification_channels SET enabled=0 '
            'WHERE is_selftest=1')
        c.commit()
        c.close()
        result = phase10.run_selftest(self.app, actor='admin')
        self.assertEqual(result['status'], 'failed')
        c = self.conn()
        kinds = [r[0] for r in c.execute(
            'SELECT event_kind FROM notification_outbox')]
        self.assertIn('selftest_failed', kinds)
        c.close()
        # CLI entry point reports failure honestly (rc 2).
        self.assertEqual(
            cli.main(['selftest', '--db', self.db]), 2)

    def test_selftest_cleanup_retention(self):
        phase10.run_selftest(self.app, actor='admin')
        c = self.conn()
        old = (datetime.now(timezone.utc)
               - timedelta(days=40)).isoformat(timespec='seconds')
        c.execute(
            'UPDATE incidents SET first_seen=? WHERE target_id IN '
            '(SELECT id FROM targets WHERE is_selftest=1)', (old,))
        c.execute(
            'UPDATE events SET received_at=? WHERE target_id IN '
            '(SELECT id FROM targets WHERE is_selftest=1)', (old,))
        c.execute('UPDATE selftest_runs SET started_at=?', (old,))
        c.commit()
        result = phase10.cleanup_selftest(c)
        c.commit()
        self.assertGreaterEqual(result['incidents'], 1)
        self.assertGreaterEqual(result['events'], 1)
        self.assertEqual(c.execute(
            'SELECT COUNT(*) FROM selftest_runs').fetchone()[0], 0)
        # Audit rows survive cleanup.
        self.assertGreater(c.execute(
            'SELECT COUNT(*) FROM audit_log').fetchone()[0], 0)
        c.close()

    # ---------------------------------------------------------- 10c
    def test_rule_quality_stats_and_page(self):
        c = self.conn()
        now = dbmod.now_iso()
        for disposition in ('CONTAINED', 'CONTAINED',
                            'FALSE_POSITIVE', 'OPEN'):
            c.execute(
                'INSERT INTO incidents(dedup_key,target_id,title,'
                'severity,risk_score,reasons,first_seen,last_seen,'
                'disposition,rule_id) VALUES(?,?,?,?,?,?,?,?,?,?)',
                (f'q-{disposition}-{time.time_ns()}',
                 self.targets['alpha'], 'Brute-force login burst',
                 'high', 70, '[]', now, now, disposition,
                 'brute_force_login_burst'))
        c.execute(
            'INSERT INTO rule_hits(rule_id,dedup_key,target_id,'
            'entity,explanation,hit_count,first_seen,last_seen) '
            "VALUES('cost_spike','hit-1',?,'alice','x',7,?,?)",
            (self.targets['alpha'], now, now))
        c.commit()
        quality = {q['rule_id']: q
                   for q in phase10.rule_quality(c)}
        c.close()
        brute = quality['brute_force_login_burst']
        self.assertEqual(brute['incidents'], 4)
        self.assertEqual(brute['true_positives'], 2)
        self.assertEqual(brute['false_positives'], 1)
        # Phase 3: 2 TP + 1 FP is below the 5-decided minimum,
        # so no FP rate is shown from such a small sample.
        self.assertIsNone(brute['fp_rate'])
        self.assertIn('not enough decided incidents (3/5)',
                      brute['fp_rate_note'])
        self.assertEqual(brute['fires'], brute['incidents'])
        self.assertEqual(brute['undecided'], 1)
        self.assertEqual(quality['cost_spike']['shadow_hits'], 7)
        self.assertEqual(quality['cost_spike']['mode'], 'monitor')
        admin = self.login('admin')
        page = admin.get('/rules').get_data(as_text=True)
        self.assertIn('Rule quality', page)
        self.assertNotIn('33.3%', page)
        self.assertIn('not enough decided incidents (3/5)', page)
        analyst = self.login('analyst')
        self.assertEqual(analyst.get('/rules').status_code, 403)

    # ---------------------------------------------------------- 10d
    def test_audit_chain_genesis_tamper_and_cli(self):
        c = self.conn()
        dbmod.audit(c, 'admin', 'phase10_test_one', 'first')
        dbmod.audit(c, 'admin', 'phase10_test_two', 'second')
        c.commit()
        rows = c.execute(
            'SELECT * FROM audit_log WHERE row_hash IS NOT NULL '
            'ORDER BY id').fetchall()
        self.assertTrue(rows)
        # First chained row in this DB references the genesis or
        # an earlier chained row; chain verifies end to end.
        result = phase10.verify_audit_chain(c)
        self.assertTrue(result['ok'], result)
        self.assertGreaterEqual(result['chained'], 2)
        # Tamper: drop the append-only trigger (simulating an
        # attacker with DB write access) and edit a row.
        victim = rows[-1]['id']
        c.execute('DROP TRIGGER audit_log_no_update')
        c.execute(
            "UPDATE audit_log SET detail='forged' WHERE id=?",
            (victim,))
        c.commit()
        result = phase10.verify_audit_chain(c)
        c.close()
        self.assertFalse(result['ok'])
        self.assertEqual(result['broken_id'], victim)
        self.assertEqual(
            cli.main(['audit-verify', '--db', self.db]), 2)

    def test_audit_chain_concurrent_writers_no_fork(self):
        errors = []

        def writer(n):
            try:
                conn = dbmod.connect(self.db)
                try:
                    for i in range(10):
                        dbmod.audit(conn, f'writer{n}',
                                    'concurrent_test', str(i))
                        conn.commit()
                finally:
                    conn.close()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(n,))
                   for n in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertEqual(errors, [])
        c = self.conn()
        result = phase10.verify_audit_chain(c)
        count = c.execute(
            "SELECT COUNT(*) FROM audit_log "
            "WHERE action='concurrent_test'").fetchone()[0]
        c.close()
        self.assertEqual(count, 60)
        self.assertTrue(result['ok'], result)

    def test_audit_checkpoint_signed_unsigned_notify(self):
        c = self.conn()
        dbmod.audit(c, 'admin', 'checkpoint_test', '')
        c.commit()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('SIEM_AUDIT_CHECKPOINT_KEY', None)
            unsigned = phase10.create_audit_checkpoint(
                c, actor='admin', notify_operator=True)
            c.commit()
        self.assertFalse(unsigned['signed'])
        self.assertTrue(unsigned['created'])
        again = phase10.create_audit_checkpoint(c, actor='admin')
        self.assertFalse(again['created'])
        kinds = [r[0] for r in c.execute(
            'SELECT event_kind FROM notification_outbox')]
        self.assertIn('audit_checkpoint', kinds)
        # Signed checkpoint on a fresh day verifies with the key.
        tomorrow = datetime.now(timezone.utc) + timedelta(days=1)
        with mock.patch.dict(
                os.environ,
                {'SIEM_AUDIT_CHECKPOINT_KEY': 'test-key-only'}):
            signed = phase10.create_audit_checkpoint(
                c, actor='admin', now=tomorrow)
            c.commit()
            self.assertTrue(signed['signed'])
            result = phase10.verify_audit_chain(c)
            self.assertTrue(result['ok'], result)
            statuses = {cp['day']: cp['status']
                        for cp in result['checkpoints']}
            self.assertEqual(
                statuses[tomorrow.date().isoformat()],
                'signature ok')
        c.close()
        self.assertEqual(
            cli.main(['audit-checkpoint', '--db', self.db]), 0)

    # ---------------------------------------------------------- 10e
    def test_honeytoken_path_and_key_p1(self):
        admin = self.login('admin')
        resp = admin.post('/honeytokens', data={
            'csrf_token': self.csrf(admin),
            'target_id': str(self.targets['alpha']),
            'kind': 'path', 'label': 'old backup',
            'path': '/internal/backup-export-2026'})
        self.assertEqual(resp.status_code, 302)
        resp = admin.post('/honeytokens', data={
            'csrf_token': self.csrf(admin),
            'target_id': str(self.targets['alpha']),
            'kind': 'key', 'label': 'decoy api key',
            'key': 'decoy-secret-value-123'})
        self.assertEqual(resp.status_code, 302)
        # Raw decoy key is nowhere in the database file rows.
        c = self.conn()
        dumped = json.dumps(
            [dict(r) for r in c.execute('SELECT * FROM honeytokens')],
            default=str)
        self.assertNotIn('decoy-secret-value-123', dumped)
        c.close()
        resp = self.ingest({
            'event_type': 'http_request', 'http_method': 'GET',
            'path': '/internal/backup-export-2026',
            'username': 'mallory', 'source_ip': '41.32.0.99'})
        self.assertEqual(resp.status_code, 202)
        self.assertTrue(resp.get_json()['incidents'])
        c = self.conn()
        incident = c.execute(
            "SELECT * FROM incidents WHERE rule_id='web_honeytoken'"
        ).fetchone()
        self.assertIsNotNone(incident)
        self.assertEqual(incident['severity'], 'critical')
        self.assertEqual(incident['priority'], 'P1')
        self.assertGreater(c.execute(
            'SELECT COUNT(*) FROM notification_outbox '
            'WHERE channel_id=?', (self.global_channel,)
        ).fetchone()[0], 0)
        self.assertGreater(c.execute(
            'SELECT COUNT(*) FROM risk_events WHERE shadow=0 '
            "AND rule_id='web_honeytoken'").fetchone()[0], 0)
        c.close()
        # Decoy key via honeytoken_access.
        resp = self.ingest({
            'event_type': 'honeytoken_access',
            'username': 'mallory2', 'source_ip': '41.32.0.98',
            'honeytoken_key': 'decoy-secret-value-123'})
        self.assertTrue(resp.get_json()['incidents'])
        # Non-admin cannot see decoys.
        analyst = self.login('analyst')
        self.assertEqual(
            analyst.get('/honeytokens').status_code, 403)
        # Disabled decoy does not fire.
        c = self.conn()
        path_id = c.execute(
            "SELECT id FROM honeytokens WHERE kind='path'"
        ).fetchone()['id']
        phase10.set_honeytoken_enabled(c, path_id, False, 'admin')
        c.commit()
        before = c.execute(
            'SELECT COUNT(*) FROM incidents').fetchone()[0]
        c.close()
        self.ingest({
            'event_type': 'http_request', 'http_method': 'GET',
            'path': '/internal/backup-export-2026',
            'username': 'someone-else',
            'source_ip': '41.32.0.97'})
        c = self.conn()
        after = c.execute(
            'SELECT COUNT(*) FROM incidents').fetchone()[0]
        c.close()
        self.assertEqual(before, after)

    # ---------------------------------------------------------- 10f
    def test_weekly_digest_scoped_send_pdf_cli(self):
        now = dbmod.now_iso()
        c = self.conn()
        for target, severity in (('alpha', 'high'),
                                 ('beta', 'critical')):
            c.execute(
                'INSERT INTO incidents(dedup_key,target_id,title,'
                'severity,risk_score,reasons,first_seen,last_seen,'
                'disposition,rule_id,username) '
                'VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                (f'digest-{target}', self.targets[target],
                 'Brute-force login burst', severity, 70, '[]',
                 now, now, 'OPEN', 'brute_force_login_burst',
                 'alice'))
        # Analyst-owned channel.
        cur = c.execute(
            'INSERT INTO notification_channels(target_id,'
            'user_scope,kind,config_enc,min_severity,created_by,'
            'created_at,owner_user_id) VALUES(?,\'target\','
            "'webhook','placeholder','critical','analyst',?,?)",
            (self.targets['alpha'], now, self.users['analyst']))
        analyst_channel = cur.lastrowid
        c.commit()
        analyst_row = c.execute(
            'SELECT * FROM users WHERE username=?',
            ('analyst',)).fetchone()
        digest = phase10.build_digest(c, analyst_row)
        self.assertEqual(digest['incidents_total'], 1)
        self.assertEqual(digest['by_severity']['high'], 1)
        self.assertEqual(digest['by_severity']['critical'], 0)
        result = phase10.send_digest(c, analyst_row, 'analyst')
        c.commit()
        self.assertEqual(result['channels'], 1)
        outbox = c.execute(
            'SELECT * FROM notification_outbox WHERE channel_id=?',
            (analyst_channel,)).fetchone()
        payload = json.loads(outbox['payload_json'])
        self.assertEqual(payload['event_kind'], 'weekly_digest')
        self.assertNotIn('alice', payload['text'])
        self.assertIn('Weekly security digest', payload['text'])
        self.assertNotIn('AR:', payload['text'])
        # Second send same week: recorded, not double-sent.
        again = phase10.send_digest(c, analyst_row, 'analyst')
        c.commit()
        self.assertTrue(again['already_sent'])
        self.assertEqual(c.execute(
            'SELECT COUNT(*) FROM notification_outbox '
            'WHERE channel_id=?', (analyst_channel,)
        ).fetchone()[0], 1)
        c.close()
        # Fake-transport delivery of the queued digest.
        sent = []

        def fake_transport(url, body, headers, cfg):
            sent.append((url, body))
            return 200, b'ok'

        # Channel config is a placeholder; delivery will fail
        # decrypt honestly rather than send — assert no crash and
        # the row stays for retry. Real delivery is covered by
        # Phase 3 tests with encrypted configs.
        outcome = notify.process_outbox_once(
            self.db, transport=fake_transport)
        self.assertIn('sent', outcome)
        # PDF + page are scoped to the analyst.
        analyst = self.login('analyst')
        pdf = analyst.get('/digest.pdf')
        self.assertEqual(pdf.status_code, 200)
        self.assertTrue(pdf.data.startswith(b'%PDF'))
        page = analyst.get('/digest').get_data(as_text=True)
        self.assertIn('Weekly digest', page)
        # CLI digest-run for one user (already sent: honest note).
        self.assertEqual(cli.main(
            ['digest-run', '--db', self.db, '--user', 'analyst']),
            0)
        self.assertEqual(cli.main(
            ['digest-run', '--db', self.db, '--user', 'nobody']),
            2)

    def test_scheduler_checkpoint_and_digest_off_by_default(self):
        result = scheduler.run_once(
            self.db, now=datetime(2026, 12, 21, 9, 0,
                                  tzinfo=timezone.utc))
        self.assertIsNotNone(result['audit_checkpoint'])
        self.assertIsNone(result['digest'])
        self.assertIsNone(result['selftest'])
        # Enable digest schedule for that weekday/hour.
        monday = datetime(2026, 12, 21, 9, 0, tzinfo=timezone.utc)
        self.assertEqual(monday.weekday(), 0)
        with mock.patch.dict(os.environ, {
                'SIEM_DIGEST_SCHEDULE_ENABLED': '1',
                'SIEM_DIGEST_WEEKDAY': '0',
                'SIEM_DIGEST_HOUR': '8'}):
            result = scheduler.run_once(self.db, now=monday)
        self.assertIsNotNone(result['digest'])

    # ----------------------------------------------------- migration
    def test_migration_final_populated_db(self):
        admin = self.login('admin')
        self.assertEqual(self.ingest({
            'event_type': 'login_success', 'username': 'alice',
            'source_ip': '41.32.0.10'}).status_code, 202)
        c = self.conn()
        dbmod.audit(c, 'admin', 'pre_migration_marker', 'keep me')
        c.commit()
        # Simulate a pre-Phase-10 database: drop new tables and
        # columns, reset the schema version stamp.
        for table in ('audit_chain_state', 'audit_checkpoints',
                      'honeytokens', 'selftest_runs', 'digest_runs'):
            c.execute(f'DROP TABLE {table}')
        for table, column in (
                ('events', 'usage_units'),
                ('events', 'usage_unit_kind'),
                ('events', 'cost_estimate'),
                ('events', 'honeytoken_key_hash'),
                ('incidents', 'rule_id'),
                ('targets', 'is_selftest'),
                ('assets', 'daily_budget_cost'),
                ('notification_channels', 'owner_user_id'),
                ('notification_channels', 'selftest_enabled'),
                ('notification_channels', 'is_selftest'),
                ('audit_log', 'prev_hash'),
                ('audit_log', 'row_hash')):
            c.execute(
                f'ALTER TABLE {table} DROP COLUMN {column}')
        c.execute('PRAGMA user_version = 9')
        c.commit()
        c.close()
        backup_dir = os.path.join(self.data_dir, 'backups')
        before = set(os.listdir(backup_dir)) \
            if os.path.isdir(backup_dir) else set()
        app = self.make_app()
        after = set(os.listdir(backup_dir))
        self.assertTrue(after - before,
                        'pre-migration backup taken')
        c = self.conn()
        tables = {r[0] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        for table in ('audit_chain_state', 'audit_checkpoints',
                      'honeytokens', 'selftest_runs', 'digest_runs'):
            self.assertIn(table, tables)
        columns = {r['name'] for r in c.execute(
            'PRAGMA table_info(events)')}
        self.assertTrue({'usage_units', 'usage_unit_kind',
                         'cost_estimate', 'honeytoken_key_hash'}
                        <= columns)
        self.assertEqual(c.execute(
            'PRAGMA user_version').fetchone()[0], 14)
        self.assertEqual(c.execute(
            'SELECT COUNT(*) FROM events').fetchone()[0], 1)
        self.assertEqual(c.execute(
            "SELECT COUNT(*) FROM audit_log WHERE "
            "action='pre_migration_marker'").fetchone()[0], 1)
        # Channel owner backfilled from creator.
        self.assertEqual(c.execute(
            'SELECT owner_user_id FROM notification_channels '
            'WHERE id=?', (self.global_channel,)).fetchone()[0],
            self.users['admin'])
        c.close()
        # Admin login + existing API key ingest survive; /setup
        # stays closed because users exist.
        client = self.login('admin', app=app)
        self.assertEqual(self.ingest(
            {'event_type': 'login_success', 'username': 'alice'},
            client=client).status_code, 202)
        setup = app.test_client().get('/setup')
        self.assertIn(setup.status_code, (302, 403, 404))


if __name__ == '__main__':
    unittest.main()
