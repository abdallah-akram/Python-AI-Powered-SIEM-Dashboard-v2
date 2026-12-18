"""v4 Phase 4 tests: AI/risk/analytics honesty and isolation.

All data is synthetic fixture data. Key regression: lab training
must never modify the active production model artifact.
"""
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from siem_dashboard import (ai_anomaly, analytics, anomaly,  # noqa: E402
                           create_app, create_user,
                           db as dbmod, detection, risk, training)
from tests.test_ai_anomaly import benign_events, ANOMALY  # noqa: E402
from tests.test_dashboard import (  # noqa: E402
    ADMIN_PW, ANALYST_PW, VIEWER_PW)
import re


class DashboardTest(unittest.TestCase):
    """Slim harness (same helpers, no inherited test reruns)."""

    def setUp(self, lab_mode=False):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, 'test.db')
        self.app = create_app({'DB_PATH': self.db,
                               'SECRET_KEY': 'test-key',
                               'TESTING': True,
                               'LAB_MODE': lab_mode,
                               'INGEST_RATE_PER_MIN': 1000})
        create_user(self.db, 'admin', ADMIN_PW, 'Admin')
        create_user(self.db, 'analyst', ANALYST_PW, 'Analyst')
        create_user(self.db, 'viewer', VIEWER_PW, 'Viewer')
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def csrf(self, client):
        with client.session_transaction() as sess:
            return sess.get('csrf', '')

    def login(self, username='admin', password=ADMIN_PW,
              client=None):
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
        self.assertEqual(resp.status_code, 200)
        match = re.search(rb'([0-9a-f]{12}\.[A-Za-z0-9_-]{20,})',
                          resp.data)
        self.assertIsNotNone(match)
        return match.group(1).decode()

    def ingest(self, api_key, payload):
        body = json.dumps(payload).encode()
        ts = str(int(time.time()))
        signature = hmac.new(api_key.encode(),
                             ts.encode() + b'.' + body,
                             hashlib.sha256).hexdigest()
        return self.client.post('/api/v2/ingest', data=body,
                                headers={
                                    'X-API-Key': api_key,
                                    'X-Timestamp': ts,
                                    'X-Signature': signature,
                                    'Content-Type':
                                    'application/json'})


def file_hash(path):
    with open(path, 'rb') as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class Phase4UnitTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, 't.db')
        dbmod.init_db(self.db)
        self.conn = dbmod.connect(self.db)
        self.conn.execute(
            "INSERT INTO targets(id,name,key_id,key_salt,key_hash,"
            "created_at) VALUES(1,'t','k','s','h','2026-01-01')")
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_gate_floor_and_lowered_warning(self):
        gates = training.effective_gates(1, 0)
        self.assertEqual(gates['min_events'], 100)
        self.assertEqual(gates['min_span_days'], 1)
        self.assertTrue(gates['lowered'])
        self.assertIn('WARNING', gates['warning'])
        with mock.patch.dict(os.environ, {
                'SIEM_TRAIN_MIN_EVENTS': '1',
                'SIEM_TRAIN_MIN_SPAN_DAYS': '0'}):
            self.assertEqual(training.min_events(), 100)
            self.assertEqual(training.min_span_days(), 1)
        self.assertFalse(training.effective_gates(
            2000, 7)['lowered'])

    def test_contamination_bounded_and_shown(self):
        with mock.patch.dict(os.environ,
                             {'SIEM_AI_CONTAMINATION': '0.9'}):
            self.assertEqual(ai_anomaly.contamination_from_env(),
                             0.02)
        with mock.patch.dict(os.environ,
                             {'SIEM_AI_CONTAMINATION': '0.05'}):
            self.assertEqual(ai_anomaly.contamination_from_env(),
                             0.05)
        with self.assertRaises(ValueError):
            ai_anomaly.train(benign_events(), contamination=0.9)

    def test_model_versions_unique_and_legacy_loads(self):
        first = ai_anomaly.train(benign_events())
        second = ai_anomaly.train(benign_events())
        self.assertNotEqual(first['version'], second['version'])
        self.assertEqual(first['format_version'],
                         ai_anomaly.MODEL_VERSION)
        path = os.path.join(self.tmp.name, 'ai.json')
        # Legacy artifact: version == format, no new fields.
        legacy = dict(first)
        legacy['version'] = ai_anomaly.MODEL_VERSION
        for key in ('format_version', 'origin', 'validation',
                    'baseline_shares', 'feature_stats'):
            legacy.pop(key, None)
        legacy.pop('sha256')
        legacy['sha256'] = ai_anomaly._hash(legacy)
        ai_anomaly.save_model(legacy, path)
        status = ai_anomaly.model_status(path)
        self.assertEqual(status['version'],
                         ai_anomaly.MODEL_VERSION)
        self.assertEqual(status['origin'], 'production')
        self.assertTrue(ai_anomaly.load_model(path))

    def test_heuristic_explanation_fields(self):
        artifact = ai_anomaly.train(benign_events())
        path = os.path.join(self.tmp.name, 'ai.json')
        ai_anomaly.save_model(artifact, path)
        model = ai_anomaly.load_model(path)
        flagged = ai_anomaly.evaluate(model, [ANOMALY])
        self.assertTrue(flagged)
        explanation = flagged[0]['explanation']
        self.assertTrue(explanation['heuristic'])
        self.assertIn('not model-internal',
                      explanation['label'])
        self.assertEqual(explanation['entity']['username'],
                         'never_seen_user')
        self.assertGreater(explanation['deviation'], 0)
        self.assertTrue(explanation['contributing_features'])
        self.assertEqual(
            explanation['baseline']['training_events'], 240)

    def test_single_story_risk_cap(self):
        # The audit counterexample: 92 x 1.25 x 1.25 (x criticality)
        self.assertEqual(risk.points_for(
            'login_to_data_attack_story', 'critical', 92, 'user',
            criticality=5 / 3), 99)
        self.assertLess(risk.points_for(
            'login_to_data_attack_story', 'critical', 92, 'user'),
            100)

    def test_documented_scores_and_insufficient_posture(self):
        self.assertEqual(analytics.visibility_score(0, 0, None), 0)
        self.assertEqual(analytics.visibility_score(2, 2, 30), 100)
        self.assertEqual(analytics.visibility_score(2, 1, 600), 50)
        self.assertEqual(analytics.detection_health_score(
            10, 6, 4), 80)
        self.assertEqual(analytics.detection_health_score(
            10, 10, 0, ai_error=True), 50)
        posture = analytics.overall_posture(
            0, 'insufficient', 0, 100)
        self.assertIsNone(posture['score'])
        self.assertEqual(posture['label'],
                         'Insufficient Security Visibility')
        posture = analytics.overall_posture(20, 'good', 100, 80)
        self.assertEqual(posture['score'], 86)

    def test_drift_and_staleness(self):
        now = datetime.now(timezone.utc)
        for i in range(150):
            stamp = (now - timedelta(hours=1)).isoformat(
                timespec='seconds')
            self.conn.execute(
                'INSERT INTO events(event_id,target_id,ts,'
                'received_at,event_type,synthetic) '
                'VALUES(?,1,?,?,?,0)',
                (f'd{i}', stamp, stamp,
                 'login_failed' if i % 2 else 'page_view'))
        self.conn.commit()
        status = {
            'trained_at': (now - timedelta(days=45)).isoformat(
                timespec='seconds'),
            'baseline_shares': {'event_type': {
                'page_view': 0.9, 'login_success': 0.1}}}
        health = training.model_health(self.conn, status, now=now)
        self.assertTrue(health['stale'])
        self.assertIsNotNone(health['drift'])
        self.assertIn(health['drift_label'],
                      ('moderate shift', 'high shift'))
        # No baseline shares: honestly unavailable.
        health = training.model_health(
            self.conn, {'trained_at': now.isoformat()}, now=now)
        self.assertIsNone(health['drift'])
        self.assertIn('unavailable', health['drift_note'])

    def test_flood_baseline_adaptive_and_unavailable(self):
        now = datetime.now(timezone.utc)
        base = analytics.flood_baseline(self.conn, None, now=now)
        self.assertIsNone(base['baseline_per_min'])
        self.assertEqual(base['adaptive_threshold'],
                         base['fixed_threshold'])
        # 2 hours of HTTP telemetry at 10/min, ending 10 min ago.
        for minute in range(120):
            stamp = (now - timedelta(minutes=130 - minute)
                     ).isoformat(timespec='seconds')
            for j in range(10):
                self.conn.execute(
                    'INSERT INTO events(event_id,target_id,ts,'
                    'received_at,event_type,synthetic) '
                    'VALUES(?,1,?,?,?,0)',
                    (f'f{minute}-{j}', stamp, stamp,
                     'http_request'))
        self.conn.commit()
        base = analytics.flood_baseline(self.conn, None, now=now)
        self.assertIsNotNone(base['baseline_per_min'])
        self.assertGreaterEqual(base['adaptive_threshold'],
                                base['fixed_threshold'])

    def test_migration_v13_preserves_rows_and_backs_up(self):
        self.conn.execute(
            "INSERT INTO users(username,password_hash,role,"
            "created_at) VALUES('admin','x','Admin','2026-01-01')")
        self.conn.execute(
            "INSERT INTO incidents(dedup_key,target_id,title,"
            "severity,risk_score,reasons,first_seen,last_seen) "
            "VALUES('k',1,'Story','high',80,'[]',"
            "'2026-01-01','2026-01-01')")
        # Simulate a v12 database.
        self.conn.execute('DROP TABLE ingest_quality_counters')
        for column in ('origin', 'contamination',
                       'validation_json'):
            self.conn.execute(
                f'ALTER TABLE training_runs DROP COLUMN {column}')
        self.conn.execute('PRAGMA user_version = 12')
        self.conn.commit()
        self.conn.close()
        dbmod.init_db(self.db)
        conn = dbmod.connect(self.db)
        try:
            self.assertEqual(conn.execute(
                'PRAGMA user_version').fetchone()[0], 14)
            self.assertEqual(conn.execute(
                'SELECT COUNT(*) FROM users').fetchone()[0], 1)
            self.assertEqual(conn.execute(
                'SELECT COUNT(*) FROM targets').fetchone()[0], 1)
            self.assertEqual(conn.execute(
                'SELECT COUNT(*) FROM incidents').fetchone()[0], 1)
            tables = {r['name'] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertIn('ingest_quality_counters', tables)
        finally:
            conn.close()
        backups = os.listdir(os.path.join(self.tmp.name, 'backups'))
        self.assertTrue(any(b.startswith('pre-migration-')
                            for b in backups))
        self.conn = dbmod.connect(self.db)


class Phase4LabIsolationTest(DashboardTest):
    def setUp(self, lab_mode=True):
        super().setUp(lab_mode=lab_mode)
        self.app.config['AI_MODEL_PATH'] = os.path.join(
            self.tmp.name, 'models', 'ai.json')
        self.app.config['MODEL_PATH'] = os.path.join(
            self.tmp.name, 'models', 'baseline.json')
        self.app.config['TRAIN_MIN_EVENTS'] = 100
        self.app.config['TRAIN_MIN_SPAN_DAYS'] = 7

    def seed_events(self, n=140, synthetic=1):
        conn = sqlite3.connect(self.db)
        now = datetime.now(timezone.utc)
        users = ['sara', 'omar', 'mona', 'karim']
        for i in range(n):
            stamp = (now - timedelta(days=i % 10, hours=1)
                     ).isoformat(timespec='seconds')
            conn.execute(
                'INSERT INTO events(event_id,target_id,ts,'
                'received_at,username,source_ip,event_type,'
                'outcome,service,synthetic) '
                'VALUES(?,1,?,?,?,?,?,?,?,?)',
                (f'lab-{i}', stamp, stamp, users[i % 4],
                 f'10.0.0.{11 + i % 4}',
                 'page_view' if i % 5 else 'login_success',
                 'success', 'frontend', synthetic))
        conn.commit()
        conn.close()

    def test_lab_training_cannot_modify_production_model(self):
        self.make_target()
        # Existing production artifacts with known hashes.
        prod_ai = ai_anomaly.train(benign_events(),
                                   origin='production')
        ai_anomaly.save_model(
            prod_ai, self.app.config['AI_MODEL_PATH'])
        prod_stat = anomaly.train(benign_events(),
                                  origin='production')
        anomaly.save_model(prod_stat, self.app.config['MODEL_PATH'])
        before_ai = file_hash(self.app.config['AI_MODEL_PATH'])
        before_stat = file_hash(self.app.config['MODEL_PATH'])
        self.seed_events()
        csrf = self.csrf(self.client)
        for action in ('retrain_ai', 'retrain'):
            resp = self.client.post(
                f'/api/lab/{action}',
                data={'csrf_token': csrf,
                      'confirm_poison_warning': 'yes'})
            self.assertEqual(resp.status_code, 200, resp.data)
        # Regression: production artifacts byte-identical.
        self.assertEqual(
            file_hash(self.app.config['AI_MODEL_PATH']), before_ai)
        self.assertEqual(
            file_hash(self.app.config['MODEL_PATH']), before_stat)
        lab_ai = training.lab_path_for(
            self.app.config['AI_MODEL_PATH'])
        lab_stat = training.lab_path_for(
            self.app.config['MODEL_PATH'])
        self.assertNotEqual(os.path.abspath(lab_ai),
                            os.path.abspath(
                                self.app.config['AI_MODEL_PATH']))
        self.assertEqual(
            ai_anomaly.model_status(lab_ai)['origin'], 'lab')
        self.assertEqual(
            training.statistical_status(lab_stat)[0]['origin'],
            'lab')

    def test_promotion_refuses_synthetic_lab_model(self):
        self.make_target()
        self.seed_events(synthetic=1)
        csrf = self.csrf(self.client)
        self.client.post('/api/lab/retrain_ai', data={
            'csrf_token': csrf, 'confirm_poison_warning': 'yes'})
        resp = self.client.post(
            '/training/promote-lab-ai',
            data={'csrf_token': csrf, 'confirm_promotion': 'yes'})
        self.assertEqual(resp.status_code, 302)
        page = self.client.get('/training')
        self.assertIn(b'Promotion refused', page.data)
        self.assertIn(b'synthetic', page.data)
        self.assertFalse(os.path.exists(
            self.app.config['AI_MODEL_PATH']))
        conn = sqlite3.connect(self.db)
        audit = conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action="
            "'ai_model_promotion_refused'").fetchone()[0]
        conn.close()
        self.assertGreaterEqual(audit, 1)

    def test_promotion_validated_success_and_role_gate(self):
        self.make_target()
        # Lab artifact whose recorded validation proves gates.
        validation = training.validate_dataset(
            benign_events(), synthetic_events=0,
            incident_tied_events=0)
        validation['span_days'] = 10
        lab = ai_anomaly.train(benign_events(), origin='lab',
                               validation=validation)
        ai_anomaly.save_model(lab, training.lab_path_for(
            self.app.config['AI_MODEL_PATH']))
        # Analyst cannot promote.
        self.client.post('/logout',
                         data={'csrf_token': self.csrf(self.client)})
        self.login('analyst', 'Synthetic-Analyst-123!')
        resp = self.client.post(
            '/training/promote-lab-ai',
            data={'csrf_token': self.csrf(self.client),
                  'confirm_promotion': 'yes'})
        self.assertEqual(resp.status_code, 403)
        self.client.post('/logout',
                         data={'csrf_token': self.csrf(self.client)})
        self.login()
        resp = self.client.post(
            '/training/promote-lab-ai',
            data={'csrf_token': self.csrf(self.client),
                  'confirm_promotion': 'yes'})
        self.assertEqual(resp.status_code, 302)
        status = ai_anomaly.model_status(
            self.app.config['AI_MODEL_PATH'])
        self.assertEqual(status['origin'], 'production')
        self.assertEqual(status['version'], lab['version'])
        self.assertEqual(status['promoted_by'], 'admin')
        # Rule state untouched by artifact promotion.
        conn = dbmod.connect(self.db)
        try:
            self.assertEqual(
                detection.rule_mode(conn, 'ai_anomaly'), 'monitor')
            audit = conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE action="
                "'ai_model_promoted_from_lab'").fetchone()[0]
            self.assertGreaterEqual(audit, 1)
        finally:
            conn.close()


class Phase4AnalyticsAppTest(DashboardTest):
    def setUp(self, lab_mode=False):
        super().setUp(lab_mode=lab_mode)
        self.app.config['AI_MODEL_PATH'] = os.path.join(
            self.tmp.name, 'models', 'ai.json')
        self.app.config['MODEL_PATH'] = os.path.join(
            self.tmp.name, 'models', 'baseline.json')

    def test_data_quality_counters_and_scoped_analytics(self):
        api_key = self.make_target()
        # Accepted with missing fields + late timestamp.
        self.ingest(api_key, {
            'event_id': 'q1', 'event_type': 'page_view',
            'timestamp': '2020-01-01T00:00:00+00:00'})
        # Duplicate delivery.
        self.ingest(api_key, {
            'event_id': 'q1', 'event_type': 'page_view'})
        # Unknown event type + invalid timestamp + missing id.
        self.ingest(api_key, {'event_id': 'q2',
                              'event_type': 'mystery_type'})
        self.ingest(api_key, {'event_id': 'q3',
                              'event_type': 'page_view',
                              'timestamp': 'not-a-time'})
        self.ingest(api_key, {'event_type': 'page_view'})
        # Invalid JSON (signed raw body).
        body = b'{not json'
        ts = str(int(time.time()))
        signature = hmac.new(api_key.encode(),
                             ts.encode() + b'.' + body,
                             hashlib.sha256).hexdigest()
        self.client.post('/api/v2/ingest', data=body, headers={
            'X-API-Key': api_key, 'X-Timestamp': ts,
            'X-Signature': signature,
            'Content-Type': 'application/json'})
        conn = dbmod.connect(self.db)
        try:
            quality = analytics.data_quality(conn, None)
        finally:
            conn.close()
        by_kind = {k['kind']: k for k in quality['kinds']}
        self.assertEqual(by_kind['accepted']['total'], 1)
        self.assertEqual(by_kind['duplicate']['total'], 1)
        self.assertEqual(
            by_kind['unknown_event_type']['details'][0]['detail'],
            'mystery_type')
        self.assertEqual(by_kind['invalid_timestamp']['total'], 1)
        self.assertEqual(by_kind['late_arriving']['total'], 1)
        parse_details = {d['detail']
                         for d in by_kind['parse_error']['details']}
        self.assertIn('invalid_json', parse_details)
        missing = {d['detail']
                   for d in by_kind['missing_field']['details']}
        self.assertTrue({'username', 'event_id'} <= missing)
        self.assertIn('start at this deployment',
                      quality['history_note'])
        page = self.client.get('/analytics')
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'Data quality', page.data)
        self.assertIn(b'Precision, recall and F1 are unavailable',
                      page.data)
        # Analyst assigned the target sees scoped analytics;
        # Viewer is refused.
        conn = sqlite3.connect(self.db)
        analyst_id = conn.execute(
            "SELECT id FROM users WHERE username='analyst'"
        ).fetchone()[0]
        conn.execute(
            'INSERT INTO user_targets(user_id,target_id,granted_by,'
            'granted_at) VALUES(?,1,?,?)',
            (analyst_id, 'admin', '2026-01-01'))
        conn.commit()
        conn.close()
        self.client.post('/logout',
                         data={'csrf_token': self.csrf(self.client)})
        self.login('analyst', 'Synthetic-Analyst-123!')
        page = self.client.get('/analytics')
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'assigned targets only', page.data)
        self.client.post('/logout',
                         data={'csrf_token': self.csrf(self.client)})
        self.login('viewer', 'Synthetic-Viewer-123!')
        self.assertEqual(self.client.get('/analytics').status_code,
                         403)

    def test_detection_quality_verdicts_and_latency(self):
        self.make_target()
        conn = sqlite3.connect(self.db)
        now = datetime.now(timezone.utc).isoformat(
            timespec='seconds')
        verdicts = (['confirmed_security_incident'] * 3
                    + ['false_positive'] * 2
                    + ['benign_true_positive', ''])
        for i, verdict in enumerate(verdicts):
            conn.execute(
                'INSERT INTO incidents(dedup_key,target_id,title,'
                'severity,risk_score,reasons,first_seen,last_seen,'
                'rule_id,method,resolution_classification,'
                'first_evidence_at,detected_at,status) '
                'VALUES(?,1,?,?,?,?,?,?,?,?,?,?,?,?)',
                (f'dq{i}', 'Story', 'high', 80, '[]', now, now,
                 'brute_force_login_burst', 'rule-based', verdict,
                 now, now, 'CLOSED' if verdict else 'NEW'))
        conn.commit()
        conn.close()
        page = self.client.get('/analytics')
        self.assertIn(b'brute_force_login_burst', page.data)
        conn = dbmod.connect(self.db)
        try:
            quality = analytics.detection_quality(conn, None)
        finally:
            conn.close()
        self.assertEqual(quality['totals']['confirmed'], 3)
        self.assertEqual(quality['totals']['false_positive'], 2)
        self.assertEqual(
            quality['totals']['benign_true_positive'], 1)
        self.assertEqual(quality['totals']['undecided'], 1)
        self.assertFalse(quality['precision_recall']['available'])
        self.assertEqual(len(quality['trend']), 14)

    def test_overview_scores_previous_period_and_posture(self):
        api_key = self.make_target()
        self.ingest(api_key, {'event_id': 'now1',
                              'event_type': 'page_view',
                              'username': 'sara', 'synthetic': True})
        conn = sqlite3.connect(self.db)
        prev = (datetime.now(timezone.utc)
                - timedelta(minutes=90)).isoformat(
                    timespec='seconds')
        conn.execute(
            'INSERT INTO events(event_id,target_id,ts,received_at,'
            'event_type,synthetic) VALUES(?,1,?,?,?,1)',
            ('prev1', prev, prev, 'page_view'))
        conn.commit()
        conn.close()
        page = self.client.get('/?window=1h')
        self.assertIn(b'Incident Risk', page.data)
        self.assertIn(b'Security Visibility', page.data)
        self.assertIn(b'Detection Health', page.data)
        self.assertIn(b'Overall Posture', page.data)
        self.assertIn(b'Previous period: 1 events', page.data)
        data = self.client.get('/api/stats?window=1h').get_json()
        self.assertEqual(data['chart_previous_total'], 1)
        self.assertIn('posture', data)
        self.assertIn('score', data['visibility'])
        self.assertIn('score', data['detection_health'])

    def test_insufficient_visibility_withholds_posture(self):
        self.login()
        page = self.client.get('/')
        self.assertIn(b'Insufficient Security Visibility',
                      page.data)
        data = self.client.get('/api/stats').get_json()
        self.assertIsNone(data['posture']['score'])
        self.assertEqual(data['posture']['label'],
                         'Insufficient Security Visibility')

    def test_training_page_shows_gates_hash_and_lab(self):
        self.make_target()
        self.app.config['TRAIN_MIN_EVENTS'] = 1
        self.app.config['TRAIN_MIN_SPAN_DAYS'] = 0
        page = self.client.get('/training')
        self.assertIn(b'WARNING: production training gates are '
                      b'lowered', page.data)
        self.assertIn(b'absolute floor 100 / 1', page.data)
        self.assertIn(b'Lab model candidates', page.data)
        self.assertIn(b'Monitor', page.data)


class Phase4GrandfatherTest(unittest.TestCase):
    def test_existing_production_ai_grandfathered_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, 't.db')
            dbmod.init_db(db)
            conn = dbmod.connect(db)
            conn.execute(
                "INSERT INTO targets(id,name,key_id,key_salt,"
                "key_hash,created_at) VALUES(1,'t','k','s','h',"
                "'2026-01-01')")
            conn.execute(
                "INSERT INTO incidents(dedup_key,target_id,title,"
                "severity,risk_score,reasons,first_seen,last_seen,"
                "method,rule_id) VALUES('k',1,'AI','high',80,"
                "'[]','2026-01-01','2026-01-01','ai_anomaly',"
                "'ai_anomaly')")
            conn.commit()
            conn.close()
            app = create_app({'DB_PATH': db, 'SECRET_KEY': 'x',
                              'TESTING': True})
            conn = dbmod.connect(db)
            try:
                self.assertEqual(
                    detection.rule_mode(conn, 'ai_anomaly'),
                    'enforce')
            finally:
                conn.close()
            self.assertIsNotNone(app)

    def test_fresh_deployment_stays_monitor_after_training(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, 't.db')
            ai_path = os.path.join(tmp, 'models', 'ai.json')
            create_app({'DB_PATH': db, 'SECRET_KEY': 'x',
                        'TESTING': True, 'AI_MODEL_PATH': ai_path})
            # Model trained after Phase 4 first startup.
            ai_anomaly.save_model(
                ai_anomaly.train(benign_events()), ai_path)
            create_app({'DB_PATH': db, 'SECRET_KEY': 'x',
                        'TESTING': True, 'AI_MODEL_PATH': ai_path})
            conn = dbmod.connect(db)
            try:
                self.assertEqual(
                    detection.rule_mode(conn, 'ai_anomaly'),
                    'monitor')
            finally:
                conn.close()


if __name__ == '__main__':
    unittest.main()
