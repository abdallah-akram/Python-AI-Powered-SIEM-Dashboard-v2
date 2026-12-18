"""v4 Phase 3 detection & investigation tests.

All data below is synthetic fixture data.
"""
import hashlib
import hmac
import json
import re
import time
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from siem_dashboard import (cases, catalog, create_app,  # noqa: E402
                           create_user, detection, phase10)
from siem_dashboard import db as dbmod  # noqa: E402

ADMIN_PW = 'Synthetic-Admin-123!'
ANALYST_PW = 'Synthetic-Analyst-123!'
VIEWER_PW = 'Synthetic-Viewer-123!'


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')


class Phase3Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, 'test.db')
        self.app = create_app({'DB_PATH': self.db,
                               'SECRET_KEY': 'test-key',
                               'TESTING': True, 'LAB_MODE': False,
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

    def login(self, username='admin', pw=None):
        self.client.get('/login')
        return self.client.post('/login', data={
            'username': username, 'password': pw or ADMIN_PW,
            'csrf_token': self.csrf(self.client)})

    def make_target(self):
        self.login()
        resp = self.client.post('/targets', data={
            'name': 'Synthetic Site',
            'url': 'https://example.invalid',
            'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 200)
        match = re.search(rb'([0-9a-f]{12}\.[A-Za-z0-9_-]{20,})',
                          resp.data)
        self.assertIsNotNone(match, 'API key shown once')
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

    def conn(self):
        return dbmod.connect(self.db)

    def rows(self, sql, params=()):
        c = self.conn()
        try:
            return [dict(r) for r in c.execute(sql, params)]
        finally:
            c.close()

    def one(self, sql, params=()):
        found = self.rows(sql, params)
        return found[0] if found else None

    def target_id(self):
        return self.one('SELECT id FROM targets ORDER BY id')['id']

    def seed_incident(self, dedup='seed-1', **kw):
        now = iso(datetime.now(timezone.utc))
        c = self.conn()
        cur = c.execute(
            'INSERT INTO incidents(dedup_key,target_id,title,'
            'severity,risk_score,reasons,mitre,method,category,'
            'username,source_ip,first_seen,last_seen,disposition,'
            'status,rule_id,synthetic,priority,detected_at) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (dedup, kw.get('target_id'), kw.get('title', 'Seed'),
             kw.get('severity', 'high'), 70, '[]',
             kw.get('mitre', 'T1110'), 'rule-based',
             kw.get('category', 'A07'), 'alice', '203.0.113.9',
             now, now, kw.get('disposition', 'OPEN'),
             kw.get('status', 'NEW'),
             kw.get('rule_id', 'brute_force_login_burst'),
             kw.get('synthetic', 0), 'P2', now))
        c.commit()
        incident_id = cur.lastrowid
        c.close()
        return incident_id

    # Catalog ----------------------------------------------------------
    def test_catalog_matches_registry_exactly(self):
        self.assertEqual(set(detection.RULE_REGISTRY),
                         set(catalog.CATALOG))
        self.assertEqual(len(catalog.CATALOG), 73)
        for rule_id, entry in catalog.CATALOG.items():
            for field in ('rule_id', 'name', 'description',
                          'severity', 'category', 'mitre',
                          'telemetry_types', 'required_fields',
                          'conditions', 'thresholds', 'window',
                          'correlation', 'cooldown',
                          'fp_considerations', 'owasp_state'):
                self.assertIn(field, entry, (rule_id, field))
            self.assertTrue(entry['description'], rule_id)
            self.assertTrue(entry['conditions'], rule_id)
            self.assertIn(entry['owasp_state'],
                          catalog.OWASP_STATE_LABELS)
        # Table-driven rules: catalog mirrors the code tables
        # (matched by title, the same mapping detection uses).
        by_name = {e['name']: e for e in catalog.CATALOG.values()}
        for event_type, spec in detection.DB_RULES.items():
            title, severity, _risk, mitre, _reason = spec
            entry = by_name[title]
            self.assertEqual(entry['severity'], severity, title)
            self.assertEqual(entry['mitre'], mitre, title)
            self.assertEqual(
                entry['category'],
                detection.DB_CATEGORY[event_type], title)
        for category, spec in detection.WEB_RULES.items():
            title, severity, _risk, owasp, mitre = spec
            entry = by_name[title]
            self.assertEqual(entry['severity'], severity, title)
            self.assertEqual(entry['category'], owasp, title)
            self.assertEqual(entry['mitre'], mitre, title)
        self.assertEqual(catalog.TECHNIQUE_TACTIC['T1496'],
                         'Impact')
        self.assertEqual(catalog.TECHNIQUE_TACTIC['T1562.001'],
                         'Defense Evasion')
        self.assertTrue(catalog.CATALOG['risk_threshold']['locked'])

    # Rule states --------------------------------------------------------
    def test_disabled_rule_does_not_fire(self):
        api_key = self.make_target()
        c = self.conn()
        detection.set_rule_state(c, 'web_injection_pattern_sqli', 'Disabled',
                                 'admin')
        c.commit(); c.close()
        resp = self.ingest(api_key, {
            'event_id': 'p3-sqli-off', 'event_type': 'http_request',
            'username': 'alice', 'http_method': 'GET',
            'path': '/item', 'http_status': 200,
            'query_params': {'id': '1 UNION SELECT password '
                                   'FROM users'}})
        self.assertEqual(resp.status_code, 202)
        self.assertEqual(self.rows(
            "SELECT * FROM incidents "
            "WHERE rule_id='web_injection_pattern_sqli'"), [])
        self.assertEqual(self.rows(
            "SELECT * FROM rule_hits "
            "WHERE rule_id='web_injection_pattern_sqli'"), [])
        self.assertEqual(self.rows(
            "SELECT * FROM risk_events "
            "WHERE rule_id='web_injection_pattern_sqli'"), [])
        audit = self.one(
            "SELECT * FROM audit_log "
            "WHERE action='rule_state_changed'")
        self.assertIn('web_injection_pattern_sqli', audit['detail'])
        self.assertIn('enforce->disabled', audit['detail'])

    def test_rule_state_guards_and_monitor_period(self):
        c = self.conn()
        with self.assertRaises(ValueError):
            detection.set_rule_state(c, 'risk_threshold',
                                     'Disabled', 'admin')
        with self.assertRaises(ValueError):
            detection.set_rule_state(c, 'no_such_rule',
                                     'Disabled', 'admin')
        with self.assertRaises(ValueError):
            detection.set_rule_state(c, 'web_injection_pattern_sqli',
                                     'Enabled', 'admin')
        # Monitor rule cannot be enabled before its period ends,
        # even via disable -> enable.
        monitor = [r for r, spec in detection.RULE_REGISTRY.items()
                   if spec['default_mode'] == 'monitor'][0]
        detection.set_rule_state(c, monitor, 'Disabled', 'admin')
        with self.assertRaises(ValueError):
            detection.set_rule_state(c, monitor, 'Enabled',
                                     'admin')
        result = detection.set_rule_state(c, monitor, 'Monitor',
                                          'admin')
        self.assertEqual(result['state_label'], 'Monitor')
        c.commit(); c.close()

    def test_rule_state_route_admin_only_and_audited(self):
        self.login('analyst', ANALYST_PW)
        resp = self.client.post(
            '/rules/web_injection_pattern_sqli/state',
            data={'state': 'Disabled',
                  'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 403)
        self.client.post('/logout',
                         data={'csrf_token': self.csrf(self.client)})
        self.login()
        resp = self.client.post(
            '/rules/web_injection_pattern_sqli/state',
            data={'state': 'Disabled',
                  'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 302)
        page = self.client.get('/rules').get_data(as_text=True)
        self.assertIn('Disabled', page)
        self.assertIn('Insufficient Telemetry', page)
        self.assertIn('SQL Injection', page)

    # Telemetry ----------------------------------------------------------
    def test_insufficient_telemetry_login_only(self):
        api_key = self.make_target()
        for i in range(2):
            self.ingest(api_key, {
                'event_id': f'p3-login-{i}',
                'event_type': 'login_failed',
                'username': 'alice', 'source_ip': '203.0.113.9'})
        c = self.conn()
        rules = {r['rule_id']: r
                 for r in detection.list_rules(c)}
        c.close()
        self.assertEqual(
            rules['brute_force_login_burst']['telemetry_state'],
            'available')
        for blind in ('web_injection_pattern_sqli',
                      'payment_gateway_webhook_signature_verification_failed',
                      'bulk_database_export', 'storage_bucket_made_public'):
            self.assertEqual(rules[blind]['telemetry_state'],
                             'insufficient', blind)
            self.assertTrue(rules[blind]['telemetry_missing'])
        # Overview OWASP panel: web/payment categories blind,
        # A02/A06 not visible in logs, A08 not contradicted.
        self.login()
        page = self.client.get('/').get_data(as_text=True)
        self.assertIn('Insufficient Telemetry', page)
        self.assertIn('not visible in logs', page)
        self.assertNotIn(
            'Software and Data Integrity Failures cannot be seen',
            page)

    # Correlation --------------------------------------------------------
    def test_session_request_correlation_and_hashing(self):
        api_key = self.make_target()
        payload = {
            'event_type': 'http_request', 'username': 'alice',
            'http_method': 'GET', 'path': '/item',
            'http_status': 200,
            'query_params': {'id': '1 UNION SELECT password '
                                   'FROM users'}}
        for i, session in enumerate(('sess-a', 'sess-a', 'sess-b')):
            resp = self.ingest(api_key, dict(
                payload, event_id=f'p3-corr-{i}',
                session_id=session, request_id=f'req-{i}'))
            self.assertEqual(resp.status_code, 202)
        events = self.rows(
            'SELECT session_id_hash, request_id FROM events '
            'ORDER BY id')
        self.assertEqual(
            events[0]['session_id_hash'],
            hashlib.sha256(b'sess-a').hexdigest())
        self.assertNotIn('sess-a',
                         str(events))
        self.assertEqual(events[0]['request_id'], 'req-0')
        incidents = self.rows(
            "SELECT * FROM incidents "
            "WHERE rule_id='web_injection_pattern_sqli' ORDER BY id")
        # Same session groups, different session splits; request
        # ids do not split.
        self.assertEqual(len(incidents), 2)
        self.assertIn('session', incidents[0]['grouping_explanation'])
        self.assertIn('req-1',
                      incidents[0]['grouping_explanation'])
        self.assertEqual(incidents[0]['owasp_state'], 'attempt')

    def test_absent_session_request_preserves_dedup(self):
        api_key = self.make_target()
        for i in range(3):
            resp = self.ingest(api_key, {
                'event_id': f'p3-plain-{i}',
                'event_type': 'http_request', 'username': 'alice',
                'http_method': 'GET', 'path': '/item',
                'http_status': 403,
                'query_params': {'id': '1 UNION SELECT password '
                                       'FROM users'}})
            self.assertEqual(resp.status_code, 202)
        incidents = self.rows(
            "SELECT * FROM incidents "
            "WHERE rule_id='web_injection_pattern_sqli'")
        self.assertEqual(len(incidents), 1)
        self.assertIn('Same target',
                      incidents[0]['grouping_explanation'])

    def test_resolved_reopens_closed_fresh_generation(self):
        api_key = self.make_target()
        payload = {
            'event_type': 'http_request', 'username': 'alice',
            'http_method': 'GET', 'path': '/item',
            'http_status': 200,
            'query_params': {'id': '1 UNION SELECT password '
                                   'FROM users'}}
        self.ingest(api_key, dict(payload, event_id='p3-gen-1'))
        first = self.one(
            "SELECT * FROM incidents "
            "WHERE rule_id='web_injection_pattern_sqli'")
        c = self.conn()
        row = c.execute('SELECT * FROM incidents WHERE id=?',
                        (first['id'],)).fetchone()
        cases.apply_transition(
            c, row, 'RESOLVED', 'analyst',
            classification='benign_true_positive',
            explanation='known scanner test')
        c.commit(); c.close()
        # Repeat matching Resolved reopens the same incident.
        self.ingest(api_key, dict(payload, event_id='p3-gen-2'))
        reopened = self.one(
            'SELECT * FROM incidents WHERE id=?', (first['id'],))
        self.assertEqual(reopened['status'], 'INVESTIGATING')
        self.assertEqual(reopened['reopened_count'], 1)
        # Resolve + close, then repeat opens a fresh generation
        # and leaves the closed verdict untouched.
        c = self.conn()
        row = c.execute('SELECT * FROM incidents WHERE id=?',
                        (first['id'],)).fetchone()
        cases.apply_transition(
            c, row, 'RESOLVED', 'analyst',
            classification='false_positive',
            explanation='test traffic')
        row = c.execute('SELECT * FROM incidents WHERE id=?',
                        (first['id'],)).fetchone()
        cases.apply_transition(c, row, 'CLOSED', 'analyst')
        c.commit(); c.close()
        self.ingest(api_key, dict(payload, event_id='p3-gen-3'))
        incidents = self.rows(
            "SELECT * FROM incidents "
            "WHERE rule_id='web_injection_pattern_sqli' ORDER BY id")
        self.assertEqual(len(incidents), 2)
        self.assertEqual(incidents[0]['status'], 'CLOSED')
        self.assertEqual(
            incidents[0]['resolution_classification'],
            'false_positive')
        self.assertEqual(incidents[1]['status'], 'NEW')
        self.assertIn('fresh incident',
                      incidents[1]['grouping_explanation'])

    # Lifecycle ----------------------------------------------------------
    def test_lifecycle_guards_classification_and_reopen(self):
        self.make_target()
        incident_id = self.seed_incident(
            target_id=self.target_id())
        c = self.conn()
        analyst_id = c.execute(
            "SELECT id FROM users WHERE username='analyst'"
        ).fetchone()['id']
        c.execute(
            'INSERT INTO user_targets(user_id,target_id,'
            'granted_by,granted_at) VALUES(?,?,?,?)',
            (analyst_id, self.target_id(), 'admin',
             iso(datetime.now(timezone.utc))))
        c.commit(); c.close()
        self.login('analyst', ANALYST_PW)

        def triage(**data):
            data['csrf_token'] = self.csrf(self.client)
            return self.client.post(
                f'/incidents/{incident_id}/triage', data=data)

        def status():
            return self.one(
                'SELECT status, acked_at, resolved_at, closed_at,'
                ' resolution_classification, reopened_count '
                'FROM incidents WHERE id=?', (incident_id,))

        # Invalid jump New -> Closed refused, status unchanged.
        triage(status='CLOSED',
               classification='false_positive',
               explanation='nope')
        self.assertEqual(status()['status'], 'NEW')
        # Resolve without classification/explanation refused.
        triage(status='RESOLVED')
        self.assertEqual(status()['status'], 'NEW')
        triage(status='ACKNOWLEDGED')
        self.assertEqual(status()['status'], 'ACKNOWLEDGED')
        acked_at = status()['acked_at']
        self.assertTrue(acked_at)
        triage(status='INVESTIGATING')
        triage(status='RESOLVED',
               classification='benign_true_positive',
               explanation='approved admin work')
        row = status()
        self.assertEqual(row['status'], 'RESOLVED')
        self.assertEqual(row['resolution_classification'],
                         'benign_true_positive')
        self.assertTrue(row['resolved_at'])
        triage(status='CLOSED')
        row = status()
        self.assertEqual(row['status'], 'CLOSED')
        self.assertTrue(row['closed_at'])
        # Reopen needs a reason.
        triage(status='INVESTIGATING')
        self.assertEqual(status()['status'], 'CLOSED')
        triage(status='INVESTIGATING',
               explanation='new evidence arrived')
        row = status()
        self.assertEqual(row['status'], 'INVESTIGATING')
        self.assertEqual(row['reopened_count'], 1)
        self.assertIsNone(row['resolved_at'])
        self.assertIsNone(row['closed_at'])
        self.assertEqual(row['acked_at'], acked_at)

    def test_assignment_notification_and_audit_history(self):
        self.make_target()
        incident_id = self.seed_incident(
            target_id=self.target_id())
        other = self.seed_incident(dedup='seed-12',
                                   target_id=self.target_id())
        self.assertNotEqual(incident_id, other)
        c = self.conn()
        # A channel so the outbox has somewhere to route.
        c.execute(
            'INSERT INTO notification_channels(kind,config_enc,'
            'min_severity,enabled,created_by,created_at) '
            'VALUES(?,?,?,?,?,?)',
            ('webhook', 'synthetic-encrypted', 'low', 1, 'admin',
             iso(datetime.now(timezone.utc))))
        analyst_id = c.execute(
            "SELECT id FROM users WHERE username='analyst'"
        ).fetchone()['id']
        c.execute(
            'INSERT INTO user_targets(user_id,target_id,'
            'granted_by,granted_at) VALUES(?,?,?,?)',
            (analyst_id, self.target_id(), 'admin',
             iso(datetime.now(timezone.utc))))
        c.commit(); c.close()
        self.login()
        resp = self.client.post(
            f'/incidents/{incident_id}/assign',
            data={'assignee_id': str(analyst_id),
                  'csrf_token': self.csrf(self.client)})
        self.assertEqual(resp.status_code, 302)
        outbox = self.rows(
            "SELECT * FROM notification_outbox "
            "WHERE event_kind='incident_assigned'")
        self.assertTrue(outbox)
        self.assertIn('analyst', outbox[0]['payload_json'])
        c = self.conn()
        history = cases.incident_audit(c, incident_id)
        c.close()
        self.assertTrue(any(
            h['action'] == 'incident_assigned' for h in history))
        self.assertFalse(any(
            f'incident={other}' in (h['detail'] or '')
            for h in history))
        page = self.client.get(
            f'/incidents/{incident_id}').get_data(as_text=True)
        self.assertIn('Audit history for this incident', page)
        self.assertIn('Case timeline', page)
        self.assertNotIn('<h2>Timeline</h2>', page)
        self.assertNotIn('<h2>History</h2>', page)
        self.assertIn('Identification and Authentication Failures',
                      page)

    # OWASP / MITRE --------------------------------------------------------
    def test_owasp_states_honest(self):
        self.assertEqual(catalog.owasp_state_for(
            'web_injection_pattern_sqli', web_confidence='high',
            http_status=200), 'attempt')
        self.assertEqual(catalog.owasp_state_for(
            'web_injection_pattern_sqli', web_confidence='low',
            http_status=200), 'suspicious')
        self.assertEqual(catalog.owasp_state_for(
            'login_to_data_attack_story'), 'confirmed')
        self.assertEqual(catalog.owasp_state_for(
            'scanner_probing_404_burst'), 'suspicious')
        api_key = self.make_target()
        self.ingest(api_key, {
            'event_id': 'p3-owasp-1', 'event_type': 'http_request',
            'username': 'alice', 'http_method': 'GET',
            'path': '/item', 'http_status': 200,
            'query_params': {'id': '1 UNION SELECT password '
                                   'FROM users'}})
        incident = self.one(
            "SELECT * FROM incidents "
            "WHERE rule_id='web_injection_pattern_sqli'")
        self.assertEqual(incident['owasp_state'], 'attempt')
        self.login()
        page = self.client.get('/incidents').get_data(as_text=True)
        self.assertIn('Injection', page)
        self.assertIn('Attempt', page)

    def test_mitre_coverage_synthetic_and_tested(self):
        self.make_target()
        target = self.target_id()
        self.seed_incident(dedup='m1', target_id=target,
                           mitre='T1110')
        self.seed_incident(dedup='m2', target_id=target,
                           mitre='T1110', synthetic=1)
        self.seed_incident(dedup='m3', target_id=target,
                           mitre='T1496', synthetic=1)
        c = self.conn()
        coverage = {r['technique']: r
                    for r in catalog.mitre_coverage(c)}
        c.close()
        self.assertEqual(coverage['T1110']['observed'], 1)
        self.assertEqual(coverage['T1110']['synthetic_observed'],
                         1)
        self.assertTrue(coverage['T1110']['last_observed'])
        self.assertEqual(coverage['T1496']['tactic'], 'Impact')
        self.assertEqual(coverage['T1496']['observed'], 0)
        self.assertEqual(coverage['T1562.001']['tactic'],
                         'Defense Evasion')
        self.assertFalse(coverage['T1110']['tested'])
        self.assertIn('no self-test evidence',
                      coverage['T1110']['tested_label'])
        self.assertTrue(coverage['T1110']['rules'])
        self.login()
        page = self.client.get('/mitre').get_data(as_text=True)
        self.assertIn('Coverage by technique', page)
        self.assertIn('T1496', page)
        self.assertIn('no self-test evidence', page)

    # Quality --------------------------------------------------------------
    def test_quality_fires_and_fp_minimum_sample(self):
        self.make_target()
        target = self.target_id()
        now = iso(datetime.now(timezone.utc))
        c = self.conn()
        # 4 TP + 1 FP decided -> rate shown at the minimum.
        for i in range(5):
            classification = ('false_positive' if i == 0 else
                              'confirmed_security_incident')
            c.execute(
                'INSERT INTO incidents(dedup_key,target_id,title,'
                'severity,risk_score,reasons,first_seen,last_seen,'
                'disposition,status,resolution_classification,'
                'rule_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                (f'q3-{i}', target, 'Seed', 'high', 70, '[]',
                 now, now, 'CONTAINED', 'CLOSED', classification,
                 'brute_force_login_burst'))
        # Benign counted separately.
        c.execute(
            'INSERT INTO incidents(dedup_key,target_id,title,'
            'severity,risk_score,reasons,first_seen,last_seen,'
            'disposition,status,resolution_classification,'
            'rule_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
            ('q3-benign', target, 'Seed', 'high', 70, '[]',
             now, now, 'CONTAINED', 'CLOSED',
             'benign_true_positive', 'brute_force_login_burst'))
        c.execute(
            'INSERT INTO rule_hits(rule_id,dedup_key,target_id,'
            'entity,explanation,hit_count,first_seen,last_seen) '
            "VALUES('cost_spike','hit-a',?,'alice','x',9,?,?)",
            (target, now, now))
        c.commit()
        quality = {q['rule_id']: q
                   for q in phase10.rule_quality(c)}
        c.close()
        brute = quality['brute_force_login_burst']
        self.assertEqual(brute['true_positives'], 4)
        self.assertEqual(brute['false_positives'], 1)
        self.assertEqual(brute['benign_true_positives'], 1)
        self.assertEqual(brute['fp_rate'], 20.0)
        cost = quality['cost_spike']
        self.assertEqual(cost['shadow_stories'], 1)
        self.assertEqual(cost['shadow_hits'], 9)
        self.assertEqual(cost['fires'], 1)


class Phase3MigrationTest(unittest.TestCase):
    def test_migration_preserves_admin_target_key_incidents(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, 'old.db')
        app = create_app({'DB_PATH': db_path,
                          'SECRET_KEY': 'test-key',
                          'TESTING': True, 'LAB_MODE': True,
                          'INGEST_RATE_PER_MIN': 1000})
        create_user(db_path, 'admin', ADMIN_PW, 'Admin')
        client = app.test_client()
        client.get('/login')
        with client.session_transaction() as sess:
            token = sess.get('csrf', '')
        client.post('/login', data={
            'username': 'admin', 'password': ADMIN_PW,
            'csrf_token': token})
        with client.session_transaction() as sess:
            token = sess.get('csrf', '')
        resp = client.post('/targets', data={
            'name': 'Synthetic Site',
            'url': 'https://example.invalid',
            'csrf_token': token})
        self.assertEqual(resp.status_code, 200)
        # Simulate a pre-Phase-3 (v11) database: legacy
        # dispositions in place, v12 columns/indexes dropped,
        # schema version reset.
        now = iso(datetime.now(timezone.utc))
        c = dbmod.connect(db_path)
        target = c.execute('SELECT id FROM targets').fetchone()['id']
        legacy = [
            ('OPEN', None), ('OPEN', now), ('INVESTIGATING', now),
            ('CONTAINED', now), ('FALSE_POSITIVE', now)]
        for i, (disposition, acked) in enumerate(legacy):
            c.execute(
                'INSERT INTO incidents(dedup_key,target_id,title,'
                'severity,risk_score,reasons,first_seen,last_seen,'
                'disposition,acked_at,resolved_at,detected_at) '
                'VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                (f'legacy-{i}', target, 'Legacy', 'high', 70,
                 '[]', now, now, disposition, acked,
                 now if disposition in ('CONTAINED',
                                        'FALSE_POSITIVE')
                 else None, now))
        for index in ('idx_incidents_status_severity',
                      'idx_events_session_received',
                      'idx_events_request_received'):
            c.execute(f'DROP INDEX IF EXISTS {index}')
        for table, column in (
                ('incidents', 'status'),
                ('incidents', 'resolution_classification'),
                ('incidents', 'resolution_explanation'),
                ('incidents', 'closed_at'),
                ('incidents', 'grouping_explanation'),
                ('incidents', 'owasp_state'),
                ('events', 'session_id_hash'),
                ('events', 'request_id'),
                ('rule_modes', 'disabled'),
                ('rule_modes', 'state_changed_by'),
                ('rule_modes', 'state_changed_at'),
                ('triage_history', 'status'),
                ('triage_history', 'classification')):
            c.execute(f'ALTER TABLE {table} DROP COLUMN {column}')
        c.execute('PRAGMA user_version=11')
        c.commit(); c.close()
        # Reopen: migration + backfill run with backup flow.
        dbmod.init_db(db_path)
        c = dbmod.connect(db_path)
        version = c.execute('PRAGMA user_version').fetchone()[0]
        self.assertEqual(version, 14)
        rows = c.execute(
            'SELECT disposition, status, '
            'resolution_classification, closed_at '
            'FROM incidents ORDER BY id').fetchall()
        self.assertEqual(
            [(r['status'], r['resolution_classification'])
             for r in rows],
            [('NEW', ''), ('ACKNOWLEDGED', ''),
             ('INVESTIGATING', ''),
             ('CLOSED', 'confirmed_security_incident'),
             ('CLOSED', 'false_positive')])
        self.assertTrue(rows[3]['closed_at'])
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM users').fetchone()['n'], 1)
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM targets').fetchone()['n'], 1)
        key = c.execute(
            'SELECT key_id, key_hash FROM targets').fetchone()
        self.assertTrue(key['key_id'] and key['key_hash'])
        c.close()
        backups = list(Path(tmp.name).rglob('*.db*'))
        self.assertTrue(any('backup' in p.name.lower()
                            or 'pre' in p.name.lower()
                            for p in backups), backups)


if __name__ == '__main__':
    unittest.main()
