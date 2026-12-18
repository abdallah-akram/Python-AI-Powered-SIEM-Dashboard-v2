"""v3 Phase 1 tests: production detectors with LAB_MODE off,
production training guardrails, shadow/monitor rule mode.
All data below is synthetic fixture data."""
import json
import os
import random
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from siem_dashboard import (ai_anomaly, cli, db as dbmod,  # noqa: E402
                           detection, training)
from tests.test_dashboard import DashboardTest  # noqa: E402


class Phase1AppTest(DashboardTest):
    """LAB_MODE off (DashboardTest default) throughout."""

    def setUp(self, lab_mode=False):
        super().setUp(lab_mode=lab_mode)
        self.app.config['AI_MODEL_PATH'] = os.path.join(
            self.tmp.name, 'models', 'ai.json')
        self.app.config['MODEL_PATH'] = os.path.join(
            self.tmp.name, 'models', 'baseline.json')
        # Production defaults (2000 events / 7 days) are asserted
        # separately; success paths use reachable minimums.
        self.app.config['TRAIN_MIN_EVENTS'] = 100
        self.app.config['TRAIN_MIN_SPAN_DAYS'] = 7

    # helpers -------------------------------------------------------------
    def db_rows(self, sql, params=()):
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in conn.execute(sql, params)]
        finally:
            conn.close()

    def titles(self):
        return [r['title'] for r in self.db_rows(
            'SELECT title FROM incidents ORDER BY id')]

    def seed_live_events(self, n=240, span_days=13, synthetic=0,
                         prefix='live'):
        """Insert benign live events directly (no detection run),
        spread over the last `span_days` days."""
        users = ['sara', 'omar', 'mona', 'karim']
        now = datetime.now(timezone.utc)
        # Deterministic pseudo-random benign baseline. The old
        # perfectly correlated pattern (user/IP/hour/type locked
        # together) made baseline rows themselves look anomalous
        # to the Isolation Forest, so the 98th-percentile
        # threshold drifted with the calendar and intermittently
        # sat above the rare event the AI test must flag.
        rng = random.Random(7)
        conn = sqlite3.connect(self.db)
        try:
            for i in range(n):
                ts = (now - timedelta(
                    days=rng.randrange(span_days + 1))).replace(
                        hour=rng.randrange(9, 17),
                        minute=rng.randrange(60), second=0,
                        microsecond=0)
                if ts > now:
                    ts -= timedelta(days=1)
                stamp = ts.isoformat(timespec='seconds')
                conn.execute(
                    'INSERT INTO events(event_id,target_id,ts,'
                    'received_at,username,source_ip,event_type,outcome,'
                    'http_status,bytes_out,duration_ms,synthetic,'
                    'service) VALUES(?,1,?,?,?,?,?,?,?,?,?,?,?)',
                    (f'{prefix}-{i}', stamp, stamp, rng.choice(users),
                     rng.choice(['10.0.0.11', '10.0.0.12',
                                 '10.0.0.13', '10.0.0.14']),
                     rng.choice(['page_view'] * 4 + ['login_success']),
                     'success', 200, rng.randrange(1000, 5000),
                     rng.randrange(50, 200), synthetic, 'frontend'))
            conn.commit()
        finally:
            conn.close()

    def train_ai_via_page(self):
        resp = self.client.post('/training/ai', data={
            'csrf_token': self.csrf(self.client),
            'window_days': '14', 'confirm_poison_warning': 'yes'})
        self.assertEqual(resp.status_code, 302)
        page = self.client.get('/training')
        self.assertIn(b'AI model (Isolation Forest) trained', page.data)
        return page

    # 1. detectors execute in production (LAB_MODE off) -------------------
    def test_owasp_login_story_db_rules_run_lab_off(self):
        api_key = self.make_target()
        self.assertEqual(self.client.get('/lab').status_code, 404)
        # OWASP/flood pack: high-confidence SQL injection pattern
        resp = self.ingest(api_key, {
            'event_id': 'p1-sqli', 'event_type': 'http_request',
            'username': 'test_user', 'synthetic': True,
            'http_method': 'GET', 'path': '/item', 'http_status': 200,
            'query_params': {'id': '1 UNION SELECT password FROM users'}})
        self.assertEqual(resp.status_code, 202)
        # login story: failed burst -> success -> export
        for i in range(5):
            self.ingest(api_key, {'event_id': f'p1-f{i}',
                                  'event_type': 'login_failed',
                                  'username': 'story_user',
                                  'synthetic': True})
        self.ingest(api_key, {'event_id': 'p1-ok',
                              'event_type': 'login_success',
                              'username': 'story_user',
                              'synthetic': True})
        self.ingest(api_key, {'event_id': 'p1-exp',
                              'event_type': 'data_export',
                              'username': 'story_user',
                              'synthetic': True})
        # database rule
        self.ingest(api_key, {'event_id': 'p1-db',
                              'event_type': 'db_grant',
                              'username': 'test_user', 'db_user': 'svc',
                              'synthetic': True})
        titles = self.titles()
        self.assertIn('Web injection pattern (SQLi)', titles)
        self.assertIn('Login-to-data attack story', titles)
        self.assertIn('Database privilege GRANT', titles)

    def test_ai_inference_runs_on_ingest_lab_off(self):
        api_key = self.make_target()
        self.seed_live_events()
        self.train_ai_via_page()
        resp = self.ingest(api_key, {
            'event_id': 'p1-rare', 'event_type': 'data_export',
            'username': 'never_seen_user', 'source_ip': '203.0.113.77',
            'bytes_out': 90_000_000, 'duration_ms': 45000,
            'rows_returned': 50000,
            'timestamp': '2026-12-16T03:12:00+00:00'})
        self.assertEqual(resp.status_code, 202)
        # v4 Phase 4: ai_anomaly defaults to Monitor on a fresh
        # deployment, so inference runs on ingest but records a
        # shadow hit, not an incident.
        self.assertEqual(self.db_rows(
            "SELECT method,title FROM incidents "
            "WHERE method='ai_anomaly'"), [])
        hits = self.db_rows(
            "SELECT * FROM rule_hits WHERE rule_id='ai_anomaly'")
        self.assertEqual(len(hits), 1)
        # Backdate the monitor period and promote (Admin), then
        # the same kind of rare event creates an incident.
        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE rule_modes SET since=datetime('now','-8 days') "
            "WHERE rule_id='ai_anomaly'")
        conn.commit()
        conn.close()
        self.client.post('/rules/ai_anomaly/promote',
                         data={'csrf_token': self.csrf(self.client)})
        resp = self.ingest(api_key, {
            'event_id': 'p1-rare2', 'event_type': 'data_export',
            'username': 'never_seen_user2',
            'source_ip': '203.0.113.78',
            'bytes_out': 90_000_000, 'duration_ms': 45000,
            'rows_returned': 50000,
            'timestamp': '2026-12-16T03:12:00+00:00'})
        self.assertEqual(resp.status_code, 202)
        rows = self.db_rows(
            "SELECT method,title FROM incidents "
            "WHERE method='ai_anomaly'")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['title'],
                         'AI anomaly: unusual activity')

    def test_statistical_inference_monitor_then_promoted(self):
        api_key = self.make_target()
        self.seed_live_events()
        resp = self.client.post('/training/statistical', data={
            'csrf_token': self.csrf(self.client), 'window_days': '14',
            'confirm_poison_warning': 'yes'})
        self.assertEqual(resp.status_code, 302)
        # New incident-producing rule: monitor mode shadow hit only.
        self.ingest(api_key, {
            'event_id': 'p1-stat-rare', 'event_type': 'data_export',
            'username': 'ghost_one', 'source_ip': '203.0.113.9'})
        hits = self.db_rows(
            "SELECT * FROM rule_hits "
            "WHERE rule_id='statistical_baseline'")
        self.assertEqual(len(hits), 1)
        self.assertIn('Statistical anomaly', hits[0]['explanation'])
        self.assertEqual(self.db_rows(
            "SELECT * FROM incidents WHERE method='statistical'"), [])
        # Promotion before the monitor period: refused + audited.
        resp = self.client.post(
            '/rules/statistical_baseline/promote',
            data={'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 302)
        page = self.client.get('/rules')
        self.assertIn(b'Promotion refused', page.data)
        self.assertTrue(self.db_rows(
            "SELECT * FROM audit_log "
            "WHERE action='rule_promotion_refused'"))
        # Backdate the monitor start past the period, then promote.
        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE rule_modes SET since=datetime('now','-8 days') "
            "WHERE rule_id='statistical_baseline'")
        conn.commit()
        conn.close()
        self.client.post('/rules/statistical_baseline/promote',
                         data={'csrf_token': self.csrf(self.client)})
        mode = self.db_rows(
            "SELECT * FROM rule_modes "
            "WHERE rule_id='statistical_baseline'")[0]
        self.assertEqual(mode['mode'], 'enforce')
        self.assertEqual(mode['promoted_by'], 'admin')
        self.assertTrue(mode['promoted_at'])
        self.assertTrue(self.db_rows(
            "SELECT * FROM audit_log WHERE action='rule_promoted' "
            "AND actor='admin'"))
        # Now the same kind of rare event creates an incident.
        self.ingest(api_key, {
            'event_id': 'p1-stat-rare2', 'event_type': 'data_export',
            'username': 'ghost_two', 'source_ip': '203.0.113.10'})
        self.assertEqual(len(self.db_rows(
            "SELECT * FROM incidents WHERE method='statistical'")), 1)

    # 2. production training guardrails -----------------------------------
    def test_training_refuses_without_confirmation(self):
        self.make_target()
        self.seed_live_events()
        resp = self.client.post('/training/ai', data={
            'csrf_token': self.csrf(self.client), 'window_days': '14'})
        self.assertEqual(resp.status_code, 302)
        page = self.client.get('/training')
        self.assertIn(b'Training refused', page.data)
        self.assertIn(b'baseline-poisoning', page.data)
        self.assertFalse(os.path.exists(
            self.app.config['AI_MODEL_PATH']))
        self.assertTrue(self.db_rows(
            "SELECT * FROM audit_log "
            "WHERE action='ai_training_refused'"))

    def test_training_refuses_below_production_minimums(self):
        self.make_target()
        self.seed_live_events(n=240)
        # Restore the real production minimums.
        self.app.config['TRAIN_MIN_EVENTS'] = 2000
        self.client.post('/training/ai', data={
            'csrf_token': self.csrf(self.client), 'window_days': '14',
            'confirm_poison_warning': 'yes'})
        page = self.client.get('/training')
        self.assertIn(b'at least 2000 are required', page.data)
        self.assertFalse(os.path.exists(
            self.app.config['AI_MODEL_PATH']))

    def test_training_refuses_short_span(self):
        self.make_target()
        self.seed_live_events(n=240, span_days=0)
        self.client.post('/training/ai', data={
            'csrf_token': self.csrf(self.client), 'window_days': '14',
            'confirm_poison_warning': 'yes'})
        page = self.client.get('/training')
        self.assertIn(b'at least 7 day(s) are required', page.data)
        self.assertFalse(os.path.exists(
            self.app.config['AI_MODEL_PATH']))

    def test_training_success_metadata_exclusions_and_status(self):
        self.make_target()
        self.seed_live_events(n=240)
        self.seed_live_events(n=5, synthetic=1, prefix='synth')
        # 10 live events tied to an OPEN incident: excluded.
        self.seed_live_events(n=10, prefix='open-inc')
        conn = sqlite3.connect(self.db)
        cur = conn.execute(
            "INSERT INTO incidents(dedup_key,target_id,title,severity,"
            "risk_score,reasons,first_seen,last_seen,disposition) "
            "VALUES('p1-open',1,'Open story','high',80,'[]',"
            "datetime('now'),datetime('now'),'OPEN')")
        incident_id = cur.lastrowid
        for row in conn.execute(
                "SELECT id FROM events WHERE event_id LIKE 'open-inc-%'"):
            conn.execute('INSERT INTO incident_events VALUES(?,?)',
                         (incident_id, row[0]))
        conn.commit()
        conn.close()
        page = self.train_ai_via_page()
        self.assertIn(b'Isolation Forest', page.data)
        runs = self.db_rows('SELECT * FROM training_runs')
        self.assertEqual(len(runs), 1)
        run = runs[0]
        self.assertEqual(run['method'], 'ai')
        self.assertEqual(run['actor'], 'admin')
        self.assertEqual(run['window_days'], 14)
        self.assertEqual(run['events_considered'], 250)
        self.assertEqual(run['events_excluded'], 10)
        self.assertEqual(run['events_used'], 240)
        self.assertIsNotNone(run['threshold'])
        self.assertTrue(run['artifact_sha256'])
        features = json.loads(run['features'])
        for banned in ai_anomaly.EXCLUDED_FIELDS:
            self.assertNotIn(banned, features)
        self.assertTrue(self.db_rows(
            "SELECT * FROM audit_log WHERE action='ai_training' "
            "AND actor='admin'"))
        status = ai_anomaly.model_status(
            self.app.config['AI_MODEL_PATH'])
        self.assertEqual(status['training_events'], 240)

    def test_training_target_selection(self):
        self.make_target()
        self.seed_live_events(n=240)
        # Unknown target refuses; the real target trains.
        self.client.post('/training/ai', data={
            'csrf_token': self.csrf(self.client), 'window_days': '14',
            'target_id': '999', 'confirm_poison_warning': 'yes'})
        self.assertIn(b'does not exist',
                      self.client.get('/training').data)
        self.client.post('/training/ai', data={
            'csrf_token': self.csrf(self.client), 'window_days': '14',
            'target_id': '1', 'confirm_poison_warning': 'yes'})
        run = self.db_rows('SELECT * FROM training_runs')[0]
        self.assertEqual(run['target_id'], 1)

    def test_training_page_admin_only_and_csrf(self):
        self.login('analyst', 'Synthetic-Analyst-123!')
        self.assertEqual(self.client.get('/training').status_code, 403)
        self.assertEqual(self.client.get('/rules').status_code, 403)
        self.client.post('/logout',
                         data={'csrf_token': self.csrf(self.client)})
        self.login()
        self.assertEqual(self.client.get('/training').status_code, 200)
        page = self.client.get('/training')
        self.assertIn(b'AI model not trained yet', page.data)
        self.assertIn(b'No production training runs yet', page.data)
        resp = self.client.post('/training/ai', data={})
        self.assertEqual(resp.status_code, 400)  # CSRF

    def test_tampered_artifact_refused_on_ingest(self):
        api_key = self.make_target()
        self.seed_live_events()
        self.train_ai_via_page()
        path = self.app.config['AI_MODEL_PATH']
        with open(path, encoding='utf-8') as fh:
            data = json.load(fh)
        data['threshold'] = -999
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump(data, fh)
        # Ingest still works; the tampered model is not used.
        resp = self.ingest(api_key, {
            'event_id': 'p1-tamper', 'event_type': 'data_export',
            'username': 'never_seen_user', 'bytes_out': 90_000_000})
        self.assertEqual(resp.status_code, 202)
        self.assertEqual(self.db_rows(
            "SELECT * FROM incidents WHERE method='ai_anomaly'"), [])
        self.assertTrue(self.db_rows(
            "SELECT * FROM audit_log "
            "WHERE action='model_artifact_refused'"))
        page = self.client.get('/training')
        self.assertIn(b'artifact refused', page.data)

    def test_cli_train_ai_guardrails_and_success(self):
        self.make_target()
        self.seed_live_events()
        env = {'SIEM_TRAIN_MIN_EVENTS': '100',
               'SIEM_TRAIN_MIN_SPAN_DAYS': '7'}
        with mock.patch.dict(os.environ, env):
            # No confirmation flag: refused, no artifact.
            rc = cli.main(['train-ai', '--db', self.db,
                           '--model-path',
                           self.app.config['AI_MODEL_PATH']])
            self.assertEqual(rc, 2)
            self.assertFalse(os.path.exists(
                self.app.config['AI_MODEL_PATH']))
            rc = cli.main(['train-ai', '--db', self.db,
                           '--model-path',
                           self.app.config['AI_MODEL_PATH'],
                           '--confirm-baseline'])
            self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(
            self.app.config['AI_MODEL_PATH']))
        run = self.db_rows('SELECT * FROM training_runs')[0]
        self.assertEqual(run['actor'], 'cli')

    # 3. monitor mode -------------------------------------------------------
    def test_monitor_mode_records_hit_no_incident(self):
        api_key = self.make_target()
        # Demote an existing enforce rule to monitor (Admin + audit).
        self.client.post(
            '/rules/brute_force_login_burst/demote',
            data={'csrf_token': self.csrf(self.client)})
        self.assertTrue(self.db_rows(
            "SELECT * FROM audit_log WHERE action='rule_demoted'"))
        for i in range(6):
            self.ingest(api_key, {'event_id': f'p1-bf{i}',
                                  'event_type': 'login_failed',
                                  'username': 'victim',
                                  'synthetic': True})
        self.assertNotIn('Brute-force login burst', self.titles())
        hits = self.db_rows(
            "SELECT * FROM rule_hits "
            "WHERE rule_id='brute_force_login_burst'")
        self.assertEqual(len(hits), 1)
        self.assertGreaterEqual(hits[0]['hit_count'], 2)
        self.assertEqual(hits[0]['entity'], 'victim')
        self.assertIn('Brute-force login burst',
                      hits[0]['explanation'])
        page = self.client.get('/rules')
        self.assertIn(b'monitor', page.data)
        self.assertIn(b'Brute-force login burst', page.data)

    def test_promotion_requires_admin(self):
        self.make_target()
        self.client.post('/logout',
                         data={'csrf_token': self.csrf(self.client)})
        self.login('analyst', 'Synthetic-Analyst-123!')
        resp = self.client.post(
            '/rules/statistical_baseline/promote',
            data={'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 403)
        mode = self.db_rows(
            "SELECT mode FROM rule_modes "
            "WHERE rule_id='statistical_baseline'")[0]
        self.assertEqual(mode['mode'], 'monitor')

    def test_existing_rules_default_enforce(self):
        conn = dbmod.connect(self.db)
        try:
            for rule_id in ('brute_force_login_burst',
                            'web_injection_pattern_sqli',
                            'database_privilege_grant'):
                self.assertEqual(
                    detection.rule_mode(conn, rule_id), 'enforce',
                    rule_id)
            self.assertEqual(
                detection.rule_mode(conn, 'statistical_baseline'),
                'monitor')
            # v4 Phase 4: the ML rule also defaults to Monitor
            # on a fresh deployment (existing production models
            # are grandfathered at startup).
            self.assertEqual(
                detection.rule_mode(conn, 'ai_anomaly'), 'monitor')
            # An unregistered rule is a new rule: monitor.
            self.assertEqual(
                detection.rule_mode(conn, 'some_future_rule'),
                'monitor')
        finally:
            conn.close()


class Phase1UnitTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, 't.db')
        dbmod.init_db(self.db)
        self.conn = dbmod.connect(self.db)
        self.conn.execute(
            "INSERT INTO targets(id,name,key_id,key_salt,key_hash,"
            "created_at) VALUES(1,'t','k','s','h','2026-01-01')")
        self.conn.execute(
            "INSERT INTO events(id,event_id,target_id,ts,received_at,"
            "event_type,username,source_ip) VALUES(1,'e1',1,"
            "'2026-12-16T10:00:00+00:00','2026-12-16T10:00:00+00:00',"
            "'page_view','sara','10.0.0.11')")
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_new_registered_rule_defaults_monitor(self):
        detection.register_rule('phase1_test_rule',
                                'Phase 1 test rule')
        try:
            result = detection._upsert_incident(
                self.conn, 'dedup-p1', 1, 'Phase 1 test rule',
                'high', 80, ['because reasons'], 'T1078', 'sara',
                '10.0.0.11', 1, 0, rule_id='phase1_test_rule')
            self.conn.commit()
            self.assertIsNone(result)
            hits = self.conn.execute(
                'SELECT * FROM rule_hits '
                "WHERE rule_id='phase1_test_rule'").fetchall()
            self.assertEqual(len(hits), 1)
            self.assertEqual(self.conn.execute(
                'SELECT COUNT(*) n FROM incidents').fetchone()['n'], 0)
            # Monitor clock started at first hit.
            row = self.conn.execute(
                'SELECT * FROM rule_modes '
                "WHERE rule_id='phase1_test_rule'").fetchone()
            self.assertEqual(row['mode'], 'monitor')
            # Promotion inside the period refuses; after it, works.
            with self.assertRaises(ValueError):
                detection.promote_rule(self.conn, 'phase1_test_rule',
                                       'admin')
            self.conn.execute(
                "UPDATE rule_modes SET since=datetime('now','-8 days') "
                "WHERE rule_id='phase1_test_rule'")
            promoted = detection.promote_rule(
                self.conn, 'phase1_test_rule', 'admin')
            self.conn.commit()
            self.assertEqual(promoted['mode'], 'enforce')
            result = detection._upsert_incident(
                self.conn, 'dedup-p1', 1, 'Phase 1 test rule',
                'high', 80, ['because reasons'], 'T1078', 'sara',
                '10.0.0.11', 1, 0, rule_id='phase1_test_rule')
            self.assertIsNotNone(result)
        finally:
            detection.RULE_REGISTRY.pop('phase1_test_rule', None)

    def test_migration_adds_phase1_tables_with_backup(self):
        # Simulate a pre-Phase-1 database: drop the new tables, keep
        # a user, re-init. Tables return, data survives, and the
        # pre-migration backup mechanism fired.
        self.conn.execute(
            "INSERT INTO users(username,password_hash,role,created_at) "
            "VALUES('keeper','hash','Admin','2026-01-01')")
        for table in ('rule_hits', 'rule_modes', 'training_runs'):
            self.conn.execute(f'DROP TABLE {table}')
        self.conn.commit()
        self.conn.close()
        dbmod.init_db(self.db)
        conn = dbmod.connect(self.db)
        try:
            tables = {r['name'] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue({'rule_modes', 'rule_hits',
                             'training_runs'} <= tables)
            self.assertEqual(conn.execute(
                "SELECT username FROM users").fetchone()['username'],
                'keeper')
        finally:
            conn.close()
        backups = os.listdir(os.path.join(self.tmp.name, 'backups'))
        self.assertTrue(any(b.startswith('pre-migration-')
                            for b in backups), backups)
        self.conn = dbmod.connect(self.db)  # for tearDown

    def test_training_module_refusals(self):
        path = os.path.join(self.tmp.name, 'models', 'ai.json')
        with self.assertRaises(training.TrainingRefused):
            training.train_ai(self.conn, actor='admin',
                              model_path=path, confirmed=False)
        with self.assertRaises(training.TrainingRefused) as ctx:
            training.train_ai(self.conn, actor='admin',
                              model_path=path, confirmed=True,
                              min_count=2000, min_span=7)
        self.assertIn('not enough live events', str(ctx.exception))


# Reuse DashboardTest helpers only; do not re-run the parent suite.
for _name in list(vars(DashboardTest)):
    if _name.startswith('test_') and _name not in vars(Phase1AppTest):
        setattr(Phase1AppTest, _name, None)
del DashboardTest

if __name__ == '__main__':
    unittest.main()
