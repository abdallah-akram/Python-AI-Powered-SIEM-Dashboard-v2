"""Phase 5 entity risk scoring (RBA-lite) tests.

Detections are fired through detection._upsert_incident (the choke
point) and through real signed ingest; no external service is ever
contacted. Points: round(risk * rule_weight * severity_multiplier
* entity_factor), default weight 0.4, so one high incident
(risk 80) = 32 user/IP points and 8 service points.
"""
import hashlib
import hmac
import json
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from werkzeug.security import generate_password_hash  # noqa: E402

from siem_dashboard import cases, create_app, detection, ops, risk  # noqa: E402
from siem_dashboard import db as dbmod  # noqa: E402
from siem_dashboard import scope as scopemod  # noqa: E402

PW = 'Synthetic-Phase5-123!'
_HASH = generate_password_hash(PW)


class Phase5Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = self.tmp.name
        self.db = os.path.join(self.data_dir, 'test.db')
        self.app = create_app({
            'DB_PATH': self.db, 'DATA_DIR': self.data_dir,
            'SECRET_KEY': 't', 'TESTING': True})
        c = dbmod.connect(self.db)
        self.users = {}
        for name, role in (('admin', 'Admin'),
                           ('analyst_a', 'Analyst'),
                           ('analyst_b', 'Analyst'),
                           ('viewer_a', 'Viewer')):
            cur = c.execute(
                'INSERT INTO users(username,password_hash,role,'
                'created_at) VALUES(?,?,?,?)',
                (name, _HASH, role, dbmod.now_iso()))
            self.users[name] = cur.lastrowid
        self.targets, self.keys = {}, {}
        for name in ('AlphaSite', 'BetaSite'):
            secret, salt = 'secret-' + name, 'salt-' + name
            key_id = 'key' + name[:5].lower()
            cur = c.execute(
                'INSERT INTO targets(name,url,key_id,key_salt,'
                'key_hash,created_at) VALUES(?,?,?,?,?,?)',
                (name, 'https://example.invalid', key_id, salt,
                 hashlib.sha256((salt + secret).encode()).hexdigest(),
                 dbmod.now_iso()))
            self.targets[name] = cur.lastrowid
            self.keys[name] = f'{key_id}.{secret}'
        for user, target in (('analyst_a', 'AlphaSite'),
                             ('viewer_a', 'AlphaSite'),
                             ('analyst_b', 'BetaSite')):
            scopemod.grant(c, self.users[user], self.targets[target],
                           'admin', dbmod.now_iso())
        c.commit()
        c.close()
        self._seq = 0

    def tearDown(self):
        # Synthetic rules registered by fire() must not leak into
        # other suites (the Phase 3 catalog test asserts the real
        # registry matches the catalog exactly).
        for rid in [r for r in detection.RULE_REGISTRY
                    if r.startswith(('phase5_', 'shadow_T'))]:
            detection.RULE_REGISTRY.pop(rid, None)
        risk._weights_cache.clear()
        risk._weights_warned.clear()
        self.tmp.cleanup()

    # helpers -------------------------------------------------------
    def conn(self):
        return dbmod.connect(self.db)

    def client_for(self, username):
        client = self.app.test_client()
        client.get('/login')
        with client.session_transaction() as sess:
            token = sess.get('csrf', '')
        resp = client.post('/login', data={
            'username': username, 'password': PW, 'csrf_token': token})
        self.assertEqual(resp.status_code, 302, username)
        return client

    def ingest(self, event_type='login_failed', username='alice',
               source_ip='41.32.0.10', target='AlphaSite', **extra):
        self._seq += 1
        payload = {'event_id': f'evt-{self._seq}-{time.time_ns()}',
                   'event_type': event_type, 'username': username,
                   'source_ip': source_ip, **extra}
        body = json.dumps(payload).encode()
        api_key = self.keys[target]
        timestamp = str(int(time.time()))
        signature = hmac.new(api_key.encode(),
                             timestamp.encode() + b'.' + body,
                             hashlib.sha256).hexdigest()
        return self.app.test_client().post(
            '/api/v2/ingest', data=body, headers={
                'X-API-Key': api_key, 'X-Timestamp': timestamp,
                'X-Signature': signature,
                'Content-Type': 'application/json'})

    def fire(self, title='Suspicious thing', severity='high',
             risk_score=80, mitre='T1110', username='alice',
             source_ip='41.32.0.10', service='frontend',
             target='AlphaSite', mode='enforce', dedup=None,
             rule_id=None):
        """One detection through the choke point."""
        self._seq += 1
        rid = rule_id or f'phase5_rule_{self._seq}'
        detection.register_rule(rid, title, default_mode=mode)
        c = self.conn()
        try:
            cur = c.execute(
                'INSERT INTO events(event_id,target_id,ts,received_at,'
                'username,source_ip,event_type) VALUES(?,?,?,?,?,?,?)',
                (f'fire-{self._seq}-{time.time_ns()}',
                 self.targets[target], dbmod.now_iso(),
                 dbmod.now_iso(), username, source_ip, 'login_failed'))
            event_pk = cur.lastrowid
            incident_id = detection._upsert_incident(
                c, dedup or f'dedup-{self._seq}-{time.time_ns()}',
                self.targets[target], title, severity, risk_score,
                ['synthetic reason'], mitre, username, source_ip,
                event_pk, 0, service=service, rule_id=rid)
            c.commit()
            return incident_id
        finally:
            c.close()

    def risk_incidents(self, username=None):
        c = self.conn()
        try:
            sql = ("SELECT * FROM incidents WHERE "
                   "method='risk_threshold'")
            params = []
            if username is not None:
                sql += ' AND username=?'
                params.append(username)
            return [dict(r) for r in c.execute(sql + ' ORDER BY id',
                                               params)]
        finally:
            c.close()

    def risk_rows(self, shadow=None):
        c = self.conn()
        try:
            sql = 'SELECT * FROM risk_events'
            params = []
            if shadow is not None:
                sql += ' WHERE shadow=?'
                params.append(shadow)
            return [dict(r) for r in c.execute(sql + ' ORDER BY id',
                                               params)]
        finally:
            c.close()

    # math / config -------------------------------------------------
    def test_decay_math_and_points_formula(self):
        self.assertEqual(risk.decayed_value(100, 0, 12), 100)
        self.assertEqual(risk.decayed_value(100, 12, 12), 50)
        self.assertEqual(risk.decayed_value(100, 24, 12), 25)
        self.assertAlmostEqual(risk.decayed_value(80, 6, 12),
                               80 * 0.5 ** 0.5)
        weights = risk.load_weights()
        # 80 * 0.4 * 1.0 (high) * 1.0 (user) = 32; service x0.25 = 8
        self.assertEqual(risk.points_for(
            'any_rule', 'high', 80, 'user', weights), 32)
        self.assertEqual(risk.points_for(
            'any_rule', 'high', 80, 'service', weights), 8)
        # critical honeytoken: 95 * 0.8 * 1.25 = 95 (< threshold)
        self.assertEqual(risk.points_for(
            'honeytoken_table_accessed', 'critical', 95, 'user',
            weights), 95)
        self.assertEqual(risk.primary_technique(
            'T1110, T1078, T1068'), 'T1110')
        self.assertEqual(risk.primary_technique(''), '')
        self.assertEqual(
            risk.extract_entities('alice', '', 'frontend'),
            [('user', 'alice'), ('service', 'frontend')])
        self.assertEqual(risk.extract_entities('', '', ''), [])

    def test_config_defaults_and_invalid_fallback(self):
        cfg = risk.resolve_config({})
        self.assertEqual(cfg['threshold'], 100)
        self.assertEqual(cfg['techniques_24h'], 3)
        self.assertEqual(cfg['half_life_hours'], 12)
        self.assertEqual(cfg['window_days'], 7)
        bad = risk.resolve_config({
            'SIEM_RISK_THRESHOLD': 'banana',
            'SIEM_RISK_HALF_LIFE_HOURS': '-5',
            'SIEM_RISK_TECHNIQUES_24H': '0'})
        self.assertEqual(bad['threshold'], 100)
        self.assertEqual(bad['half_life_hours'], 12)
        self.assertEqual(bad['techniques_24h'], 0)  # 0 disables

    def test_window_and_decay_in_entity_risk(self):
        now = datetime.now(timezone.utc)
        c = self.conn()
        for hours_ago, points in ((0, 40), (12, 40), (24, 40),
                                  (24 * 8, 500)):  # outside 7d window
            ts = (now - timedelta(hours=hours_ago)).isoformat(
                timespec='seconds')
            c.execute(
                'INSERT INTO risk_events(target_id,entity_type,'
                'entity_key,rule_id,points,mitre,ts,explanation_json,'
                'shadow) VALUES(?,?,?,?,?,?,?,?,0)',
                (self.targets['AlphaSite'], 'user', 'alice', 'r1',
                 points, 'T1110', ts, '{"title":"Old signal"}'))
        c.commit()
        detail = risk.entity_risk(c, None, 'user', 'alice', now=now)
        c.close()
        self.assertEqual(detail['score'], 40 + 20 + 10)
        self.assertEqual(len(detail['contributors']), 3)
        self.assertEqual(detail['techniques_24h'], ['T1110'])

    # threshold / techniques ---------------------------------------
    def test_threshold_crossing_opens_risk_incident(self):
        for _ in range(3):
            self.fire()  # 3 x 32 = 96 < 100, same technique
        self.assertEqual(self.risk_incidents(), [])
        self.fire()  # 128 >= 100
        incidents = self.risk_incidents(username='alice')
        self.assertEqual(len(incidents), 1)
        incident = incidents[0]
        self.assertEqual(incident['severity'], 'high')
        self.assertEqual(incident['risk_score'], 100)
        self.assertIn('Risk-Based Alerting', incident['title'])
        reasons = json.loads(incident['reasons'])
        self.assertTrue(any(
            r.startswith('Risk-Based Alerting:') for r in reasons))
        self.assertFalse(any(
            r.startswith(('EN:', 'AR:')) for r in reasons))
        self.assertTrue(any('Contributor:' in r for r in reasons))
        # The IP entity crossed too; the service (4 x 8 = 32) did not.
        self.assertEqual(len(self.risk_incidents()), 2)
        # Risk incidents never award points themselves.
        self.assertFalse(any(r['rule_id'] == 'risk_threshold'
                             for r in self.risk_rows()))
        c = self.conn()
        detail = risk.entity_risk(c, None, 'user', 'alice')
        c.close()
        self.assertEqual(detail['score'], 128)
        self.assertEqual(len(detail['contributors']), 4)
        self.assertTrue(all(x['incident_id']
                            for x in detail['contributors']))

    def test_technique_diversity_trigger(self):
        # Three medium signals, three techniques, only 3x18=54 pts.
        for mitre in ('T1110', 'T1078'):
            self.fire(severity='medium', risk_score=60, mitre=mitre)
        self.assertEqual(self.risk_incidents(), [])
        self.fire(severity='medium', risk_score=60, mitre='T1190')
        incidents = self.risk_incidents(username='alice')
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]['severity'], 'medium')
        self.assertEqual(
            set(incidents[0]['mitre'].split(', ')),
            {'T1110', 'T1078', 'T1190'})

    def test_single_multi_technique_story_does_not_self_trigger(self):
        self.fire(severity='critical', risk_score=92,
                  mitre='T1110, T1078, T1068, T1048')
        self.assertEqual(self.risk_incidents(), [])
        rows = [r for r in self.risk_rows()
                if r['entity_type'] == 'user']
        self.assertEqual([r['mitre'] for r in rows], ['T1110'])
        # Even a critical honeytoken touch (95 points) does not
        # cross the threshold by itself: the direct incident is
        # the alert, accumulation is what RBA adds.
        self.fire(title='Honeytoken table accessed',
                  severity='critical', risk_score=95, mitre='T1048',
                  username='mallory', source_ip='41.32.0.77',
                  rule_id='honeytoken_table_accessed')
        self.assertEqual(self.risk_incidents(username='mallory'), [])

    def test_service_entity_alerts_on_score_not_techniques(self):
        for mitre in ('T1110', 'T1078', 'T1190', 'T1048'):
            self.fire(severity='medium', risk_score=60, mitre=mitre,
                      username='', source_ip='')
        self.assertEqual(self.risk_incidents(), [])
        c = self.conn()
        board = risk.top_risky_entities(c, None)
        c.close()
        service = [r for r in board if r['entity_type'] == 'service']
        self.assertEqual(len(service), 1)
        self.assertEqual(service[0]['technique_count_24h'], 4)
        self.assertLess(service[0]['score'], 100)

    def test_one_open_incident_updates_not_duplicates(self):
        for _ in range(6):
            self.fire()
        incidents = self.risk_incidents(username='alice')
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]['severity'], 'critical')  # 192
        c = self.conn()
        detail = risk.entity_risk(c, None, 'user', 'alice')
        c.close()
        self.assertEqual(detail['score'], 6 * 32)

    def test_reopen_after_close(self):
        for _ in range(4):
            self.fire()
        first = self.risk_incidents(username='alice')[0]
        c = self.conn()
        c.execute("UPDATE incidents SET disposition='CONTAINED' "
                  'WHERE id=?', (first['id'],))
        c.commit()
        c.close()
        self.fire()  # still over threshold: fresh incident
        incidents = self.risk_incidents(username='alice')
        self.assertEqual(len(incidents), 2)
        self.assertEqual(incidents[0]['disposition'], 'CONTAINED')
        self.assertEqual(incidents[1]['disposition'], 'OPEN')
        self.assertNotEqual(incidents[0]['dedup_key'],
                            incidents[1]['dedup_key'])
        # FALSE_POSITIVE also closes; INVESTIGATING does not.
        c = self.conn()
        c.execute("UPDATE incidents SET disposition='INVESTIGATING' "
                  'WHERE id=?', (incidents[1]['id'],))
        c.commit()
        c.close()
        self.fire()
        self.assertEqual(len(self.risk_incidents(username='alice')), 2)

    # dedup / escalation -------------------------------------------
    def test_dedup_repeat_no_double_count_escalation_delta(self):
        dedup = 'same-story'
        self.fire(dedup=dedup, severity='medium', risk_score=60)
        # medium 60: 60*0.4*0.75 = 18 user points
        self.fire(dedup=dedup, severity='medium', risk_score=60)
        self.fire(dedup=dedup, severity='medium', risk_score=65)
        rows = [r for r in self.risk_rows()
                if r['entity_type'] == 'user']
        self.assertEqual([r['points'] for r in rows], [18])
        # Escalate to critical risk 92: base 92*0.4*1.25=46; the
        # previous stored state is medium/risk 65 = 20 points, so
        # only the 26-point delta is awarded.
        self.fire(dedup=dedup, severity='critical', risk_score=92)
        rows = [r for r in self.risk_rows()
                if r['entity_type'] == 'user']
        self.assertEqual([r['points'] for r in rows], [18, 26])
        # Repeat at critical: no further points.
        self.fire(dedup=dedup, severity='critical', risk_score=92)
        rows = [r for r in self.risk_rows()
                if r['entity_type'] == 'user']
        self.assertEqual([r['points'] for r in rows], [18, 26])

    # shadow ---------------------------------------------------------
    def test_shadow_points_capped_visible_never_alert(self):
        dedup = 'shadow-story'
        for _ in range(10):
            result = self.fire(dedup=dedup, mode='monitor',
                               rule_id='phase5_shadow_rule')
            self.assertIsNone(result)
        self.assertEqual(self.risk_incidents(), [])
        c = self.conn()
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM incidents').fetchone()['n'], 0)
        detail = risk.entity_risk(c, None, 'user', 'alice')
        board = risk.top_risky_entities(c, None)
        c.close()
        # Base 32, repeats +8 capped at 2x base = 64 shadow points.
        self.assertEqual(detail['score'], 0)
        self.assertEqual(detail['shadow_score'], 64)
        self.assertTrue(detail['shadow_contributors'])
        self.assertEqual(detail['contributors'], [])
        alice = [r for r in board if r['entity_key'] == 'alice'][0]
        self.assertEqual(alice['score'], 0)
        self.assertEqual(alice['shadow_score'], 64)
        self.assertFalse(alice['over_threshold'])
        # Overview labels shadow separately.
        page = self.client_for('admin').get('/')
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'Top risky entities', page.data)
        self.assertIn(b'shadow 64', page.data)

    def test_shadow_plus_enforce_only_enforce_counts(self):
        for mitre in ('T1110', 'T1078', 'T1190'):
            self.fire(mode='monitor', mitre=mitre,
                      rule_id=f'shadow_{mitre}')
        self.fire(mitre='T1048')  # one enforce technique only
        self.assertEqual(self.risk_incidents(), [])

    # scope ----------------------------------------------------------
    def test_scope_isolation_leaderboard_and_contributors(self):
        for _ in range(4):
            self.fire(username='alice')  # AlphaSite
        for _ in range(4):
            self.fire(username='bob', source_ip='41.32.0.99',
                      target='BetaSite')
        alpha_risk = self.risk_incidents(username='alice')[0]
        # API-level scope: analyst_a scope = Alpha only.
        c = self.conn()
        scope_a = scopemod.visible_target_ids(
            c, {'id': self.users['analyst_a'], 'role': 'Analyst'})
        board = risk.top_risky_entities(c, scope_a)
        self.assertTrue(board)
        self.assertTrue(all(
            r['target_id'] == self.targets['AlphaSite']
            for r in board))
        self.assertFalse(any(r['entity_key'] == 'bob'
                             for r in board))
        bob = risk.entity_risk(c, scope_a, 'user', 'bob')
        self.assertEqual(bob['score'], 0)
        self.assertEqual(bob['contributors'], [])
        alice = risk.entity_risk(c, scope_a, 'user', 'alice')
        self.assertEqual(alice['score'], 128)
        # Empty scope sees nothing.
        self.assertEqual(
            risk.top_risky_entities(c, frozenset()), [])
        c.close()
        # UI/API scope.
        client_a = self.client_for('analyst_a')
        stats = client_a.get('/api/stats').get_json()
        keys = {r['entity_key'] for r in stats['risk_entities']}
        self.assertIn('alice', keys)
        self.assertNotIn('bob', keys)
        page = client_a.get('/')
        self.assertIn(b'alice', page.data)
        self.assertNotIn(b'bob', page.data)
        # Risk incident detail: contributors for in-scope, 404 out.
        detail = client_a.get(f"/incidents/{alpha_risk['id']}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b'Why this score', detail.data)
        self.assertIn(b'Contributor', detail.data)
        client_b = self.client_for('analyst_b')
        self.assertEqual(
            client_b.get(f"/incidents/{alpha_risk['id']}")
            .status_code, 404)
        # Viewer (assigned) can read the leaderboard + detail.
        viewer = self.client_for('viewer_a')
        self.assertEqual(viewer.get('/').status_code, 200)
        self.assertEqual(
            viewer.get(f"/incidents/{alpha_risk['id']}")
            .status_code, 200)

    def test_overview_empty_state(self):
        page = self.client_for('admin').get('/')
        self.assertIn(b'Top risky entities', page.data)
        self.assertIn(b'No entity carries risk points yet', page.data)

    # weights --------------------------------------------------------
    def test_weights_override_and_invalid_fallback(self):
        path = os.path.join(self.data_dir, 'weights.json')
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump({'version': 2, 'default_weight': 1.0,
                       'rule_weights': {'phase5_rule_x': 0}}, fh)
        weights = risk.load_weights(path=path)
        self.assertEqual(weights['version'], 2)
        self.assertEqual(risk.points_for(
            'any', 'high', 80, 'user', weights), 80)
        self.assertEqual(risk.points_for(
            'phase5_rule_x', 'high', 80, 'user', weights), 0)
        # Invalid file -> documented defaults, no crash.
        with open(path, 'w', encoding='utf-8') as fh:
            fh.write('{not json')
        # Force a new mtime/size cache key.
        os.utime(path, (time.time() + 5, time.time() + 5))
        weights = risk.load_weights(path=path)
        self.assertEqual(weights['default_weight'], 0.4)
        # Missing file -> defaults too.
        weights = risk.load_weights(
            path=os.path.join(self.data_dir, 'nope.json'))
        self.assertEqual(weights['default_weight'], 0.4)
        # Shipped repo config matches the documented defaults.
        shipped = risk.load_weights()
        self.assertEqual(shipped['default_weight'], 0.4)
        self.assertEqual(shipped['entity_factors']['service'], 0.25)

    def test_criticality_hook_defensive(self):
        # Phase 7 wired the hook to the real assets table: only a
        # confirmed asset scales points (criticality/3, so the
        # default 3 is neutral); unknown/unconfirmed is 1.0.
        c = self.conn()
        self.assertEqual(risk.criticality_multiplier(
            c, self.targets['AlphaSite'], 'user', 'alice',
            service='frontend'), 1.0)
        asset_id = cases.discover_asset(
            c, self.targets['AlphaSite'], 'frontend')
        c.commit()
        self.assertEqual(risk.criticality_multiplier(
            c, self.targets['AlphaSite'], 'user', 'alice',
            service='frontend'), 1.0)  # unconfirmed: neutral
        cases.update_asset(
            c, asset_id, criticality=5, data_class='internal',
            expected_heartbeat_seconds=3600, owner='',
            confirmed=True, actor='admin')
        c.commit()
        self.assertAlmostEqual(risk.criticality_multiplier(
            c, self.targets['AlphaSite'], 'user', 'alice',
            service='frontend'), 5 / 3, places=3)
        self.assertEqual(risk.criticality_multiplier(
            c, self.targets['AlphaSite'], 'user', 'alice',
            service='payment'), 1.0)
        c.close()
        self.fire()  # alice: round(80*0.4*1.0*1.0*5/3) = 53
        rows = [r for r in self.risk_rows()
                if r['entity_type'] == 'user']
        self.assertEqual(rows[-1]['points'], 53)

    # notifications --------------------------------------------------
    def test_risk_incident_notifies_via_outbox(self):
        c = self.conn()
        c.execute(
            'INSERT INTO notification_channels(target_id,user_scope,'
            'kind,config_enc,min_severity,quiet_hours,enabled,'
            'created_by,created_at) VALUES(NULL,?,?,?,?,?,1,?,?)',
            ('global', 'webhook', 'encrypted-dummy', 'high', '',
             'admin', dbmod.now_iso()))
        c.commit()
        c.close()
        for _ in range(4):
            self.fire()
        risk_id = self.risk_incidents(username='alice')[0]['id']
        c = self.conn()
        rows = [dict(r) for r in c.execute(
            'SELECT * FROM notification_outbox')]
        c.close()
        payloads = [json.loads(r['payload_json']) for r in rows]
        risk_payloads = [p for p in payloads
                         if p['incident_id'] == risk_id]
        self.assertEqual(len(risk_payloads), 1)
        self.assertEqual(risk_payloads[0]['event_kind'],
                         'incident_created')
        # No usernames/IPs leak into notification payloads.
        self.assertNotIn('alice', json.dumps(risk_payloads))
        self.assertNotIn('41.32.0.10', json.dumps(risk_payloads))

    # ingest integration --------------------------------------------
    def test_ingest_brute_force_awards_points_no_risk_incident(self):
        for _ in range(5):
            resp = self.ingest()
            self.assertEqual(resp.status_code, 202)
        c = self.conn()
        incidents = [dict(r) for r in c.execute(
            'SELECT * FROM incidents')]
        detail = risk.entity_risk(c, None, 'user', 'alice')
        c.close()
        self.assertEqual(len(incidents), 1)  # direct incident only
        self.assertEqual(incidents[0]['title'],
                         'Brute-force login burst')
        self.assertGreater(detail['score'], 0)
        self.assertLess(detail['score'], 100)
        self.assertEqual(self.risk_incidents(), [])

    def test_purge_removes_expired_risk_points(self):
        self.fire()
        c = self.conn()
        old = (datetime.now(timezone.utc)
               - timedelta(days=100)).isoformat(timespec='seconds')
        c.execute('UPDATE risk_events SET ts=?', (old,))
        c.execute('UPDATE incidents SET last_seen=?', (old,))
        c.commit()
        result = ops.purge_expired(c, 90)
        remaining = c.execute(
            'SELECT COUNT(*) n FROM risk_events').fetchone()['n']
        c.close()
        self.assertTrue(result['enabled'])
        self.assertEqual(remaining, 0)

    # migration ------------------------------------------------------
    def test_migration_from_pre_phase5(self):
        self.ingest(event_type='login_success')
        c = self.conn()
        c.execute('DROP TABLE risk_events')
        c.commit()
        c.close()
        dbmod.init_db(self.db)
        backups = os.listdir(os.path.join(self.data_dir, 'backups'))
        self.assertTrue(any(b.startswith('pre-migration-')
                            for b in backups), backups)
        c = self.conn()
        tables = {r['name'] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn('risk_events', tables)
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM events').fetchone()['n'], 1)
        c.close()
        # Admin login + existing API key ingest still work, and new
        # detections write points into the migrated table.
        self.client_for('admin')
        for _ in range(5):
            resp = self.ingest()
            self.assertEqual(resp.status_code, 202)
        self.assertTrue(self.risk_rows(shadow=0))


if __name__ == '__main__':
    unittest.main()
