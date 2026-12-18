"""Phase 7 case management-lite, SLA, assets and silence tests.

Scope model: analyst_a/viewer_a see AlphaSite only, analyst_b
sees BetaSite only, admin sees all. No external service is ever
contacted; notifications are asserted in the outbox only.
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

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from werkzeug.security import generate_password_hash  # noqa: E402

from siem_dashboard import cases, create_app, detection, risk  # noqa: E402
from siem_dashboard import db as dbmod  # noqa: E402
from siem_dashboard import scope as scopemod  # noqa: E402

PW = 'Synthetic-Phase7-123!'
_HASH = generate_password_hash(PW)
NOW = datetime.now(timezone.utc)


def iso(**delta):
    return (NOW - timedelta(**delta)).isoformat(timespec='seconds')


class Phase7Test(unittest.TestCase):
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
        cases.set_runtime_config({})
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
            'username': username, 'password': PW,
            'csrf_token': token})
        self.assertEqual(resp.status_code, 302, username)
        return client

    @staticmethod
    def csrf(client):
        with client.session_transaction() as sess:
            return sess['csrf']

    def ingest(self, client, payload, target='AlphaSite'):
        self._seq += 1
        payload = {'event_id': f'p7-{self._seq}-{time.time_ns()}',
                   **payload}
        body = json.dumps(payload).encode()
        key = self.keys[target]
        ts = str(int(time.time()))
        sig = hmac.new(key.encode(), ts.encode() + b'.' + body,
                       hashlib.sha256).hexdigest()
        return client.post('/api/v2/ingest', data=body, headers={
            'X-API-Key': key, 'X-Timestamp': ts, 'X-Signature': sig,
            'Content-Type': 'application/json'})

    def seed_incident(self, target='AlphaSite', severity='high',
                      disposition='OPEN', username='alice',
                      source_ip='41.32.0.10', service='frontend',
                      title='Seeded incident', **extra):
        self._seq += 1
        cols = {
            'priority': cases.priority_for_severity(severity),
            'detected_at': iso(hours=2),
            'first_evidence_at': iso(hours=2),
            'sla_ack_due': iso(hours=1),
            'sla_resolve_due': iso(hours=-22),
        }
        cols.update(extra)
        c = self.conn()
        cur = c.execute(
            'INSERT INTO incidents(dedup_key,target_id,title,'
            'severity,risk_score,reasons,mitre,method,username,'
            'source_ip,first_seen,last_seen,disposition,service,'
            'priority,detected_at,first_evidence_at,sla_ack_due,'
            'sla_resolve_due,acked_at,contained_at,resolved_at,'
            'reopened_count,assignee_id,evidence_snapshot,asset_id) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (f'seed-{self._seq}-{time.time_ns()}',
             self.targets[target], title, severity, 70, '[]',
             'T1110', 'rule-based', username, source_ip,
             cols['detected_at'], cols['detected_at'], disposition,
             service, cols['priority'], cols['detected_at'],
             cols['first_evidence_at'], cols['sla_ack_due'],
             cols['sla_resolve_due'], cols.get('acked_at'),
             cols.get('contained_at'), cols.get('resolved_at'),
             cols.get('reopened_count', 0),
             cols.get('assignee_id'),
             cols.get('evidence_snapshot'), cols.get('asset_id')))
        c.commit()
        incident_id = cur.lastrowid
        c.close()
        return incident_id

    def incident(self, incident_id):
        c = self.conn()
        row = c.execute('SELECT * FROM incidents WHERE id=?',
                        (incident_id,)).fetchone()
        c.close()
        return row

    def add_channel(self, target='AlphaSite'):
        c = self.conn()
        cur = c.execute(
            'INSERT INTO notification_channels(target_id,'
            'user_scope,kind,config_enc,min_severity,created_by,'
            'created_at) VALUES(?,?,?,?,?,?,?)',
            (self.targets[target], 'target', 'webhook', 'enc',
             'low', 'admin', dbmod.now_iso()))
        c.commit()
        c.close()
        return cur.lastrowid

    # creation fields / SLA dues ------------------------------------
    def test_new_incident_case_fields_and_snapshot(self):
        client = self.app.test_client()
        resp = self.ingest(client, {
            'event_type': 'honeytoken_access', 'username': 'alice',
            'source_ip': '41.32.0.10', 'table_name': 'honeytoken_x',
            'evidence': 'touched token=should-not-appear'})
        self.assertEqual(resp.status_code, 202)
        incident_id = resp.get_json()['incidents'][0]
        row = self.incident(incident_id)
        self.assertEqual(row['severity'], 'critical')
        self.assertEqual(row['priority'], 'P1')
        self.assertTrue(row['detected_at'])
        self.assertTrue(row['first_evidence_at'])
        detected = cases.parse_ts(row['detected_at'])
        self.assertEqual(
            cases.parse_ts(row['sla_ack_due']) - detected,
            timedelta(minutes=15))
        self.assertEqual(
            cases.parse_ts(row['sla_resolve_due']) - detected,
            timedelta(hours=4))
        snapshot = json.loads(row['evidence_snapshot'])
        self.assertEqual(len(snapshot['event_ids']), 1)
        self.assertEqual(snapshot['events'][0]['event_type'],
                         'honeytoken_access')
        self.assertNotIn('should-not-appear',
                         row['evidence_snapshot'])
        self.assertIsNone(row['acked_at'])
        self.assertEqual(row['reopened_count'], 0)

    def test_sla_defaults_and_env_config(self):
        cfg = cases.resolve_config({
            'SIEM_SLA_HIGH_ACK_MINUTES': '30',
            'SIEM_SILENCE_MULTIPLIER': '5'})
        self.assertEqual(cfg['sla']['critical'],
                         {'ack_minutes': 15,
                          'resolve_minutes': 240})
        self.assertEqual(cfg['sla']['medium']['resolve_minutes'],
                         4320)
        self.assertEqual(cfg['sla']['low']['ack_minutes'], 1440)
        self.assertEqual(cfg['sla']['high']['ack_minutes'], 30)
        self.assertEqual(cfg['silence_multiplier'], 5.0)
        bad = cases.resolve_config(
            {'SIEM_SLA_HIGH_ACK_MINUTES': 'nope'})
        self.assertEqual(bad['sla']['high']['ack_minutes'], 60)

    def test_disposition_stamps_and_reopen_counting(self):
        # Phase 3 lifecycle through the legacy disposition shim:
        # INVESTIGATING -> Investigating, CONTAINED -> Resolved
        # (confirmed), OPEN from resolved -> reopen to
        # Investigating (never back to unacknowledged New),
        # FALSE_POSITIVE -> Resolved (false positive).
        incident_id = self.seed_incident()
        client = self.client_for('analyst_a')
        expect = {
            'INVESTIGATING': ('INVESTIGATING', ''),
            'CONTAINED': ('RESOLVED',
                          'confirmed_security_incident'),
            'OPEN': ('INVESTIGATING', ''),
            'FALSE_POSITIVE': ('RESOLVED', 'false_positive'),
        }
        for disposition in ('INVESTIGATING', 'CONTAINED', 'OPEN',
                            'FALSE_POSITIVE'):
            resp = client.post(
                f'/incidents/{incident_id}/triage', data={
                    'disposition': disposition, 'notes': 'step',
                    'csrf_token': self.csrf(client)})
            self.assertEqual(resp.status_code, 302)
            row = self.incident(incident_id)
            status, classification = expect[disposition]
            self.assertEqual(row['status'], status)
            self.assertEqual(row['resolution_classification'],
                             classification)
            if disposition == 'INVESTIGATING':
                self.assertTrue(row['acked_at'])
                self.assertIsNone(row['resolved_at'])
            elif disposition == 'CONTAINED':
                self.assertTrue(row['contained_at'])
                self.assertTrue(row['resolved_at'])
                self.assertEqual(row['resolution_explanation'],
                                 'step')
            elif disposition == 'OPEN':
                self.assertEqual(row['reopened_count'], 1)
                self.assertIsNone(row['resolved_at'])
                self.assertIsNone(row['contained_at'])
                self.assertTrue(row['acked_at'])  # first ack kept
            else:
                self.assertTrue(row['resolved_at'])
                self.assertEqual(row['reopened_count'], 1)
        c = self.conn()
        history = c.execute(
            'SELECT disposition, status, classification '
            'FROM triage_history WHERE incident_id=? ORDER BY id',
            (incident_id,)).fetchall()
        self.assertEqual([h['status'] for h in history],
                         ['INVESTIGATING', 'RESOLVED',
                          'INVESTIGATING', 'RESOLVED'])
        self.assertEqual(
            [h['classification'] for h in history],
            ['', 'confirmed_security_incident', '',
             'false_positive'])
        # legacy mirror still written for old filters/exports
        self.assertEqual([h['disposition'] for h in history],
                         ['INVESTIGATING', 'CONTAINED',
                          'INVESTIGATING', 'FALSE_POSITIVE'])
        c.close()

    def test_priority_derivation_and_edit(self):
        for severity, priority in (('critical', 'P1'),
                                   ('high', 'P2'),
                                   ('medium', 'P3'), ('low', 'P4')):
            self.assertEqual(
                cases.priority_for_severity(severity), priority)
        incident_id = self.seed_incident(severity='medium')
        self.assertEqual(self.incident(incident_id)['priority'],
                         'P3')
        client = self.client_for('analyst_a')
        resp = client.post(f'/incidents/{incident_id}/priority',
                           data={'priority': 'P1',
                                 'csrf_token': self.csrf(client)})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.incident(incident_id)['priority'],
                         'P1')
        resp = client.post(f'/incidents/{incident_id}/priority',
                           data={'priority': 'P9',
                                 'csrf_token': self.csrf(client)})
        self.assertEqual(self.incident(incident_id)['priority'],
                         'P1')
        viewer = self.client_for('viewer_a')
        resp = viewer.post(f'/incidents/{incident_id}/priority',
                           data={'priority': 'P4',
                                 'csrf_token': self.csrf(viewer)})
        self.assertEqual(resp.status_code, 403)
        # CSRF + out-of-scope
        resp = client.post(f'/incidents/{incident_id}/priority',
                           data={'priority': 'P2'})
        self.assertEqual(resp.status_code, 400)
        other = self.client_for('analyst_b')
        resp = other.post(f'/incidents/{incident_id}/priority',
                          data={'priority': 'P2',
                                'csrf_token': self.csrf(other)})
        self.assertEqual(resp.status_code, 404)

    # notes ----------------------------------------------------------
    def test_notes_immutable_scoped_and_in_timelines(self):
        incident_id = self.seed_incident()
        analyst = self.client_for('analyst_a')
        resp = analyst.post(f'/incidents/{incident_id}/notes',
                            data={'body': 'Checked with owner.',
                                  'csrf_token': self.csrf(analyst)})
        self.assertEqual(resp.status_code, 302)
        c = self.conn()
        note = c.execute('SELECT * FROM incident_notes').fetchone()
        self.assertEqual(note['author'], 'analyst_a')
        with self.assertRaises(sqlite3.IntegrityError):
            c.execute('UPDATE incident_notes SET body=?',
                      ('edited',))
        c.rollback()
        with self.assertRaises(sqlite3.IntegrityError):
            c.execute('DELETE FROM incident_notes')
        c.rollback()
        audit = c.execute(
            "SELECT COUNT(*) n FROM audit_log WHERE "
            "action='incident_note_added'").fetchone()['n']
        self.assertEqual(audit, 1)
        c.close()
        # Viewer reads, cannot write; out-of-scope analyst 404.
        viewer = self.client_for('viewer_a')
        page = viewer.get(f'/incidents/{incident_id}')
        self.assertIn(b'Checked with owner.', page.data)
        resp = viewer.post(f'/incidents/{incident_id}/notes',
                           data={'body': 'viewer note',
                                 'csrf_token': self.csrf(viewer)})
        self.assertEqual(resp.status_code, 403)
        other = self.client_for('analyst_b')
        resp = other.post(f'/incidents/{incident_id}/notes',
                          data={'body': 'cross-scope',
                                'csrf_token': self.csrf(other)})
        self.assertEqual(resp.status_code, 404)
        # Incident timeline + entity timeline both carry the note.
        page = analyst.get(f'/incidents/{incident_id}')
        self.assertIn(b'Case timeline', page.data)
        entity = analyst.get('/entities/user/alice')
        self.assertIn(b'Checked with owner.', entity.data)
        self.assertIn(b'Case note by analyst_a', entity.data)
        entity_b = other.get('/entities/user/alice')
        self.assertNotIn(b'Checked with owner.', entity_b.data)

    def test_assignment_scope_check(self):
        incident_id = self.seed_incident()
        analyst = self.client_for('analyst_a')
        # analyst_b cannot see AlphaSite: refused, stays unassigned.
        resp = analyst.post(
            f'/incidents/{incident_id}/assign', data={
                'assignee_id': str(self.users['analyst_b']),
                'csrf_token': self.csrf(analyst)})
        self.assertEqual(resp.status_code, 302)
        self.assertIsNone(self.incident(incident_id)['assignee_id'])
        # Viewer cannot be assignee either.
        analyst.post(f'/incidents/{incident_id}/assign', data={
            'assignee_id': str(self.users['viewer_a']),
            'csrf_token': self.csrf(analyst)})
        self.assertIsNone(self.incident(incident_id)['assignee_id'])
        # Assigned analyst and Admin both work; unassign works.
        analyst.post(f'/incidents/{incident_id}/assign', data={
            'assignee_id': str(self.users['analyst_a']),
            'csrf_token': self.csrf(analyst)})
        self.assertEqual(self.incident(incident_id)['assignee_id'],
                         self.users['analyst_a'])
        analyst.post(f'/incidents/{incident_id}/assign', data={
            'assignee_id': str(self.users['admin']),
            'csrf_token': self.csrf(analyst)})
        self.assertEqual(self.incident(incident_id)['assignee_id'],
                         self.users['admin'])
        analyst.post(f'/incidents/{incident_id}/assign', data={
            'assignee_id': '',
            'csrf_token': self.csrf(analyst)})
        self.assertIsNone(self.incident(incident_id)['assignee_id'])
        c = self.conn()
        actions = [r['action'] for r in c.execute(
            'SELECT action FROM audit_log ORDER BY id')]
        self.assertIn('incident_assigned', actions)
        self.assertIn('incident_unassigned', actions)
        c.close()

    def test_links_scoped_and_suggestions(self):
        first = self.seed_incident(title='First case')
        second = self.seed_incident(title='Second case')
        beta = self.seed_incident(target='BetaSite',
                                  title='Beta case')
        analyst = self.client_for('analyst_a')
        page = analyst.get(f'/incidents/{first}')
        self.assertIn(b'Same-entity suggestions', page.data)
        self.assertIn(b'Second case', page.data)
        self.assertNotIn(b'Beta case', page.data)
        # Cross-scope link refused without confirming existence.
        analyst.post(f'/incidents/{first}/links', data={
            'other_id': str(beta),
            'csrf_token': self.csrf(analyst)})
        c = self.conn()
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM incident_links'
        ).fetchone()['n'], 0)
        c.close()
        analyst.post(f'/incidents/{first}/links', data={
            'other_id': str(second),
            'csrf_token': self.csrf(analyst)})
        page = analyst.get(f'/incidents/{second}')
        self.assertIn(b'First case', page.data)
        analyst.post(f'/incidents/{second}/links/{first}/delete',
                     data={'csrf_token': self.csrf(analyst)})
        c = self.conn()
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM incident_links'
        ).fetchone()['n'], 0)
        actions = [r['action'] for r in c.execute(
            'SELECT action FROM audit_log')]
        self.assertIn('incident_linked', actions)
        self.assertIn('incident_unlinked', actions)
        c.close()

    # SLA breach + metrics -------------------------------------------
    def test_sla_breach_notify_dedup_and_badge(self):
        self.add_channel()
        incident_id = self.seed_incident(
            severity='critical', detected_at=iso(hours=5),
            sla_ack_due=iso(hours=4), sla_resolve_due=iso(hours=1))
        c = self.conn()
        result = cases.check_sla_breaches(c)
        c.commit()
        self.assertEqual(result['ack_breaches'], 1)
        self.assertEqual(result['resolve_breaches'], 1)
        rows = c.execute(
            "SELECT payload_json FROM notification_outbox WHERE "
            "event_kind='sla_breach'").fetchall()
        self.assertEqual(len(rows), 2)
        self.assertIn('SLA breached', rows[0]['payload_json'])
        # Deduped: a second check enqueues nothing new.
        result = cases.check_sla_breaches(c)
        c.commit()
        self.assertEqual(result['notifications'], 0)
        self.assertEqual(c.execute(
            "SELECT COUNT(*) n FROM notification_outbox WHERE "
            "event_kind='sla_breach'").fetchone()['n'], 2)
        c.close()
        analyst = self.client_for('analyst_a')
        self.assertIn(b'SLA breached',
                      analyst.get('/incidents').data)
        self.assertIn(b'SLA breached',
                      analyst.get(f'/incidents/{incident_id}').data)
        # Acknowledged in time + resolved in time: no breach.
        ok_id = self.seed_incident(
            disposition='CONTAINED', acked_at=iso(hours=2),
            resolved_at=iso(hours=1), sla_ack_due=iso(hours=1),
            sla_resolve_due=iso(minutes=30))
        state = cases.sla_state(self.incident(ok_id))
        self.assertFalse(state['breached'])

    def test_metrics_math_and_empty_state(self):
        c = self.conn()
        empty = cases.metrics(c, None)
        self.assertIsNone(empty['mtta_hours'])
        self.assertIsNone(empty['mttr_hours'])
        self.assertEqual(empty['sla_breach_count'], 0)
        c.close()
        admin = self.client_for('admin')
        self.assertIn(b'not enough data yet', admin.get('/').data)
        # MTTA: 1h and 3h -> 2h. MTTR: 4h and 8h -> 6h.
        self.seed_incident(detected_at=iso(hours=10),
                           acked_at=iso(hours=9),
                           resolved_at=iso(hours=6),
                           disposition='CONTAINED',
                           sla_ack_due=iso(hours=9),
                           sla_resolve_due=iso(hours=5))
        self.seed_incident(detected_at=iso(hours=10),
                           acked_at=iso(hours=7),
                           resolved_at=iso(hours=2),
                           disposition='FALSE_POSITIVE',
                           sla_ack_due=iso(hours=6),
                           sla_resolve_due=iso(hours=1))
        self.seed_incident(detected_at=iso(minutes=30),
                           sla_ack_due=iso(minutes=-30),
                           sla_resolve_due=iso(hours=-5))
        self.seed_incident(target='BetaSite',
                           detected_at=iso(days=9),
                           sla_ack_due=iso(days=8),
                           sla_resolve_due=iso(days=2))
        c = self.conn()
        alpha = cases.metrics(c, frozenset(
            [self.targets['AlphaSite']]))
        self.assertEqual(alpha['mtta_hours'], 2.0)
        self.assertEqual(alpha['mttr_hours'], 6.0)
        self.assertEqual(alpha['open_n'], 1)
        self.assertEqual(alpha['open_by_age'][0]['n'], 1)
        self.assertEqual(alpha['unassigned_open'], 1)
        everything = cases.metrics(c, None)
        self.assertEqual(everything['open_n'], 2)
        self.assertEqual(everything['open_by_age'][-1]['n'], 1)
        self.assertGreaterEqual(everything['sla_breach_count'], 1)
        c.close()

    # export ----------------------------------------------------------
    def test_case_export_json_pdf_scope(self):
        incident_id = self.seed_incident(title='Export case')
        analyst = self.client_for('analyst_a')
        analyst.post(f'/incidents/{incident_id}/notes', data={
            'body': 'Export note body',
            'csrf_token': self.csrf(analyst)})
        resp = analyst.get(f'/incidents/{incident_id}/export.json')
        self.assertEqual(resp.status_code, 200)
        payload = json.loads(resp.data)
        self.assertEqual(payload['case']['id'], incident_id)
        self.assertEqual(payload['notes'][0]['body'],
                         'Export note body')
        self.assertTrue(any(item['kind'] == 'note'
                            for item in payload['timeline']))
        self.assertFalse(payload['evidence_is_creation_snapshot'])
        resp = analyst.get(f'/incidents/{incident_id}/export.pdf')
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.data.startswith(b'%PDF'))
        self.assertIn(b'Export note body', resp.data)
        other = self.client_for('analyst_b')
        self.assertEqual(
            other.get(f'/incidents/{incident_id}/export.json')
            .status_code, 404)
        viewer = self.client_for('viewer_a')
        self.assertEqual(
            viewer.get(f'/incidents/{incident_id}/export.json')
            .status_code, 403)
        c = self.conn()
        actions = [r['action'] for r in c.execute(
            'SELECT action FROM audit_log')]
        self.assertIn('case_export_json', actions)
        self.assertIn('case_export_pdf', actions)
        c.close()

    def test_existing_incident_current_evidence_label(self):
        incident_id = self.seed_incident()
        analyst = self.client_for('analyst_a')
        page = analyst.get(f'/incidents/{incident_id}')
        self.assertIn(b'current evidence (no creation snapshot)',
                      page.data)

    # assets ----------------------------------------------------------
    def test_asset_discovery_confirm_and_warning(self):
        client = self.app.test_client()
        resp = self.ingest(client, {
            'event_type': 'payment_transaction',
            'service': 'payment', 'outcome': 'success',
            'username': 'alice', 'source_ip': '41.32.0.10'})
        self.assertEqual(resp.status_code, 202)
        c = self.conn()
        asset = c.execute('SELECT * FROM assets').fetchone()
        self.assertEqual(asset['service'], 'payment')
        self.assertEqual(asset['confirmed'], 0)
        self.assertEqual(asset['criticality'], 3)
        asset_id = asset['id']
        c.close()
        analyst = self.client_for('analyst_a')
        self.assertIn(b'unconfirmed asset',
                      analyst.get('/').data)
        page = analyst.get('/assets')
        self.assertIn(b'unconfirmed', page.data)
        # Analyst cannot confirm; Admin can (audited).
        resp = analyst.post(f'/assets/{asset_id}', data={
            'criticality': '5', 'data_class': 'payment',
            'expected_heartbeat_seconds': '300', 'owner': 'team',
            'confirmed': 'yes',
            'csrf_token': self.csrf(analyst)})
        self.assertEqual(resp.status_code, 403)
        admin = self.client_for('admin')
        resp = admin.post(f'/assets/{asset_id}', data={
            'criticality': '5', 'data_class': 'payment',
            'expected_heartbeat_seconds': '300', 'owner': 'team',
            'confirmed': 'yes',
            'csrf_token': self.csrf(admin)})
        self.assertEqual(resp.status_code, 302)
        c = self.conn()
        asset = c.execute('SELECT * FROM assets WHERE id=?',
                          (asset_id,)).fetchone()
        self.assertEqual(asset['confirmed'], 1)
        self.assertEqual(asset['criticality'], 5)
        self.assertEqual(asset['confirmed_by'], 'admin')
        self.assertIn('asset_confirmed', [r['action'] for r in
                      c.execute('SELECT action FROM audit_log')])
        # Scoped: analyst_b does not see AlphaSite assets.
        c.close()
        other = self.client_for('analyst_b')
        self.assertNotIn(b'Payment gateway',
                         other.get('/assets').data)

    def test_criticality_multiplier_effect_on_risk_points(self):
        c = self.conn()
        asset_id = cases.discover_asset(
            c, self.targets['AlphaSite'], 'database')
        c.commit()
        # Unconfirmed: neutral.
        self.assertEqual(risk.criticality_multiplier(
            c, self.targets['AlphaSite'], 'user', 'alice',
            service='database'), 1.0)
        cases.update_asset(
            c, asset_id, criticality=5, data_class='pii',
            expected_heartbeat_seconds=300, owner='team',
            confirmed=True, actor='admin')
        c.commit()
        self.assertAlmostEqual(risk.criticality_multiplier(
            c, self.targets['AlphaSite'], 'user', 'alice',
            service='database'), 5 / 3, places=3)
        result = risk.award(
            c, rule_id='database_privilege_grant',
            title='Database privilege GRANT', severity='high',
            risk_score=75, mitre='T1068',
            target_id=self.targets['AlphaSite'], username='alice',
            source_ip='', service='database', incident_id=None,
            shadow=False, dedup_key='crit-test')
        c.commit()
        user_points = [a for a in result['awarded']
                       if a['entity_type'] == 'user'][0]['points']
        # round(75 * 0.4 * 1.0 * 1.0 * 5/3) = 50 (neutral: 30).
        self.assertEqual(user_points, 50)
        explanation = json.loads(c.execute(
            "SELECT explanation_json FROM risk_events WHERE "
            "entity_type='user'").fetchone()['explanation_json'])
        self.assertAlmostEqual(
            explanation['criticality_multiplier'], 5 / 3, places=3)
        c.close()

    def test_severity_floor_and_toggle(self):
        c = self.conn()
        asset_id = cases.discover_asset(
            c, self.targets['AlphaSite'], 'database')
        cases.update_asset(
            c, asset_id, criticality=5, data_class='internal',
            expected_heartbeat_seconds=300, owner='',
            confirmed=True, actor='admin')
        c.commit()
        c.close()
        client = self.app.test_client()
        # db_revoke is medium by default; floor raises to high.
        resp = self.ingest(client, {
            'event_type': 'db_revoke', 'username': 'alice',
            'source_ip': '41.32.0.10', 'db_user': 'app'})
        incident_id = resp.get_json()['incidents'][0]
        self.assertEqual(self.incident(incident_id)['severity'],
                         'high')
        # Toggle off: same rule on BetaSite (no asset) and a fresh
        # AlphaSite story stay medium when the floor is disabled.
        cases.set_runtime_config(
            {'SIEM_ASSET_SEVERITY_FLOOR': '0'})
        resp = self.ingest(client, {
            'event_type': 'db_alter', 'username': 'bob',
            'source_ip': '41.32.0.11', 'db_user': 'app'})
        incident_id = resp.get_json()['incidents'][0]
        self.assertEqual(self.incident(incident_id)['severity'],
                         'medium')

    # silence ---------------------------------------------------------
    def _confirmed_asset(self, service='payment', heartbeat=60,
                         criticality=4, target='AlphaSite',
                         last_event_hours=2):
        c = self.conn()
        asset_id = cases.discover_asset(
            c, self.targets[target], service,
            now=NOW - timedelta(hours=last_event_hours))
        cases.update_asset(
            c, asset_id, criticality=criticality,
            data_class='payment',
            expected_heartbeat_seconds=heartbeat, owner='team',
            confirmed=True, actor='admin',
            now=NOW - timedelta(hours=last_event_hours))
        # One old event so last activity is real, not baseline.
        self._seq += 1
        stamp = iso(hours=last_event_hours)
        c.execute(
            'INSERT INTO events(event_id,target_id,ts,received_at,'
            'username,source_ip,event_type,service) '
            'VALUES(?,?,?,?,?,?,?,?)',
            (f'silence-seed-{self._seq}', self.targets[target],
             stamp, stamp, '', '', 'payment_transaction', service))
        c.commit()
        c.close()
        return asset_id

    def _promote_silence(self):
        c = self.conn()
        detection.ensure_rule_modes(c)
        c.execute("UPDATE rule_modes SET since=? WHERE "
                  "rule_id='source_silent'", (iso(days=8),))
        c.commit()
        detection.promote_rule(c, 'source_silent', 'admin')
        c.commit()
        c.close()

    def test_silence_monitor_then_enforce_open_and_dedup(self):
        self.add_channel()
        asset_id = self._confirmed_asset()
        c = self.conn()
        # Monitor default: shadow hit, no incident, no notify.
        result = cases.check_silence(c, now=NOW)
        c.commit()
        self.assertEqual(result['shadow_hits'], 1)
        self.assertEqual(result['opened'], [])
        self.assertEqual(c.execute(
            "SELECT COUNT(*) n FROM incidents WHERE "
            "method='source_silent'").fetchone()['n'], 0)
        hit = c.execute(
            "SELECT * FROM rule_hits WHERE rule_id='source_silent'"
        ).fetchone()
        self.assertIsNotNone(hit)
        c.close()
        self._promote_silence()
        c = self.conn()
        result = cases.check_silence(c, now=NOW)
        c.commit()
        self.assertEqual(len(result['opened']), 1)
        incident = self.incident(result['opened'][0])
        self.assertEqual(incident['asset_id'], asset_id)
        self.assertEqual(incident['severity'], 'high')
        self.assertEqual(incident['category'], 'A09')
        self.assertIn('Source silent', incident['title'])
        reasons = json.loads(incident['reasons'])
        self.assertIn('Source silent', ' '.join(reasons))
        self.assertFalse(any(r.startswith(('EN:', 'AR:')) for r in reasons))
        # Notification enqueued through the normal choke point.
        self.assertGreaterEqual(c.execute(
            "SELECT COUNT(*) n FROM notification_outbox WHERE "
            "event_kind='incident_created'").fetchone()['n'], 1)
        # Dedup: still silent, still one open incident.
        result = cases.check_silence(
            c, now=NOW + timedelta(hours=1))
        c.commit()
        self.assertEqual(result['opened'], [])
        self.assertEqual(c.execute(
            "SELECT COUNT(*) n FROM incidents WHERE "
            "method='source_silent' AND disposition IN "
            "('OPEN','INVESTIGATING')").fetchone()['n'], 1)
        c.close()

    def test_silence_auto_resolve_on_resumed_activity(self):
        self._confirmed_asset()
        self._promote_silence()
        c = self.conn()
        opened = cases.check_silence(c, now=NOW)['opened']
        c.commit()
        c.close()
        self.assertEqual(len(opened), 1)
        # A fresh event through ingest auto-resolves with a note.
        client = self.app.test_client()
        resp = self.ingest(client, {
            'event_type': 'payment_transaction',
            'service': 'payment', 'outcome': 'success',
            'username': 'alice', 'source_ip': '41.32.0.10'})
        self.assertEqual(resp.status_code, 202)
        row = self.incident(opened[0])
        self.assertEqual(row['disposition'], 'CONTAINED')
        self.assertTrue(row['resolved_at'])
        c = self.conn()
        notes = cases.list_notes(c, opened[0])
        self.assertTrue(any('Auto-resolved' in n['body']
                            for n in notes))
        c.close()

    def test_maintenance_window_suppresses_silence(self):
        self._confirmed_asset()
        self._promote_silence()
        admin = self.client_for('admin')
        resp = admin.post('/assets/maintenance', data={
            'target_id': str(self.targets['AlphaSite']),
            'service': 'payment',
            'starts_at': iso(hours=1),
            'ends_at': (NOW + timedelta(hours=2)).isoformat(
                timespec='seconds'),
            'reason': 'planned deploy',
            'csrf_token': self.csrf(admin)})
        self.assertEqual(resp.status_code, 302)
        c = self.conn()
        result = cases.check_silence(c, now=NOW)
        c.commit()
        self.assertEqual(result['opened'], [])
        self.assertEqual(result['suppressed_maintenance'], 1)
        # After the window, silence opens again.
        result = cases.check_silence(
            c, now=NOW + timedelta(hours=3))
        c.commit()
        self.assertEqual(len(result['opened']), 1)
        c.close()
        # Analyst cannot create windows.
        analyst = self.client_for('analyst_a')
        resp = analyst.post('/assets/maintenance', data={
            'target_id': str(self.targets['AlphaSite']),
            'service': '', 'starts_at': iso(hours=1),
            'ends_at': iso(hours=-1), 'reason': 'x',
            'csrf_token': self.csrf(analyst)})
        self.assertEqual(resp.status_code, 403)

    def test_unconfirmed_asset_never_silence_alerts(self):
        c = self.conn()
        cases.discover_asset(c, self.targets['AlphaSite'],
                             'payment',
                             now=NOW - timedelta(days=2))
        c.commit()
        result = cases.check_silence(c, now=NOW)
        c.commit()
        self.assertEqual(result['checked'], 0)
        self.assertEqual(result['opened'], [])
        c.close()

    def test_cases_check_cli(self):
        from siem_dashboard import cli
        self._confirmed_asset()
        self.assertEqual(
            cli.main(['cases-check', '--db', self.db]), 0)

    # migration -------------------------------------------------------
    def test_migration_backfills_and_preserves_key_and_data(self):
        # Populate: incident with triage history + event + asset
        # discovery source, then strip Phase 7 schema to simulate
        # a pre-Phase-7 database and reopen.
        client = self.app.test_client()
        resp = self.ingest(client, {
            'event_type': 'login_failed', 'username': 'alice',
            'source_ip': '41.32.0.10', 'service': 'frontend'})
        self.assertEqual(resp.status_code, 202)
        incident_id = self.seed_incident(
            severity='critical', disposition='CONTAINED',
            detected_at=iso(days=2), sla_ack_due=None,
            sla_resolve_due=None)
        c = self.conn()
        # seed_incident wrote case fields; blank them to look old.
        c.execute(
            'UPDATE incidents SET detected_at=NULL, '
            'first_evidence_at=NULL, sla_ack_due=NULL, '
            'sla_resolve_due=NULL, acked_at=NULL, '
            'contained_at=NULL, resolved_at=NULL, '
            'reopened_count=0, evidence_snapshot=NULL WHERE id=?',
            (incident_id,))
        for disposition, when in (
                ('INVESTIGATING', iso(days=2, hours=-1)),
                ('CONTAINED', iso(days=1)),
                ('OPEN', iso(hours=20)),
                ('CONTAINED', iso(hours=10))):
            c.execute(
                'INSERT INTO triage_history(incident_id,analyst,'
                'disposition,notes,created_at) VALUES(?,?,?,?,?)',
                (incident_id, 'analyst_a', disposition, '', when))
        c.execute('DROP INDEX idx_incidents_assignee')
        c.execute('DROP INDEX idx_incidents_asset')
        c.execute('DROP TABLE incident_notes')
        c.execute('DROP TABLE incident_links')
        c.execute('DROP TABLE maintenance_windows')
        c.execute('DROP TABLE assets')
        for column in ('assignee_id', 'priority',
                       'first_evidence_at', 'detected_at',
                       'acked_at', 'contained_at', 'resolved_at',
                       'sla_ack_due', 'sla_resolve_due',
                       'reopened_count', 'evidence_snapshot',
                       'asset_id'):
            c.execute(
                f'ALTER TABLE incidents DROP COLUMN {column}')
        c.commit()
        c.close()
        backups_before = set(os.listdir(
            os.path.join(self.data_dir, 'backups'))) \
            if os.path.isdir(os.path.join(
                self.data_dir, 'backups')) else set()
        app2 = create_app({'DB_PATH': self.db,
                           'DATA_DIR': self.data_dir,
                           'SECRET_KEY': 't', 'TESTING': True})
        backups_after = set(os.listdir(
            os.path.join(self.data_dir, 'backups')))
        self.assertTrue(backups_after - backups_before,
                        'pre-migration backup must be taken')
        row = self.incident(incident_id)
        self.assertEqual(row['priority'], 'P1')
        self.assertEqual(row['detected_at'], row['first_seen'])
        self.assertTrue(row['first_evidence_at'])
        self.assertTrue(row['acked_at'])
        self.assertTrue(row['contained_at'])
        self.assertTrue(row['resolved_at'])
        self.assertEqual(row['reopened_count'], 1)
        detected = cases.parse_ts(row['detected_at'])
        self.assertEqual(cases.parse_ts(row['sla_ack_due'])
                         - detected, timedelta(minutes=15))
        c = self.conn()
        tables = {r['name'] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({'incident_notes', 'incident_links',
                         'assets', 'maintenance_windows'} <= tables)
        # Asset discovered from the stored frontend event.
        asset = c.execute(
            "SELECT * FROM assets WHERE service='frontend'"
        ).fetchone()
        self.assertIsNotNone(asset)
        self.assertEqual(asset['confirmed'], 0)
        # Existing user + event survive; existing key ingests.
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM users').fetchone()['n'], 4)
        self.assertGreaterEqual(c.execute(
            'SELECT COUNT(*) n FROM events').fetchone()['n'], 1)
        c.close()
        client2 = app2.test_client()
        resp = self.ingest(client2, {
            'event_type': 'login_success', 'username': 'alice',
            'source_ip': '41.32.0.10'})
        self.assertEqual(resp.status_code, 202)
        admin = self.client_for('admin')
        self.assertEqual(admin.get('/').status_code, 200)


if __name__ == '__main__':
    unittest.main()
