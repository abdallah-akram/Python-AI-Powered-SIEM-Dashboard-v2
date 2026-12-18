"""v4 Phase 2 UI/UX tests. All data below is synthetic."""
import json
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from siem_dashboard import create_app, create_user  # noqa: E402
from siem_dashboard import db as dbmod  # noqa: E402
from siem_dashboard import detection  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ADMIN_PW = 'Synthetic-Admin-123!'
VIEWER_PW = 'Synthetic-Viewer-123!'


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')


class Phase2Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, 'test.db')
        self.app = create_app({
            'DB_PATH': self.db, 'SECRET_KEY': 'test-key',
            'TESTING': True, 'LAB_MODE': True,
            'INGEST_RATE_PER_MIN': 1000,
            'OVERVIEW_REFRESH_SECONDS': 20,
        })
        create_user(self.db, 'admin', ADMIN_PW, 'Admin')
        create_user(self.db, 'viewer', VIEWER_PW, 'Viewer')

    def tearDown(self):
        self.tmp.cleanup()

    def login(self, username='admin', password=ADMIN_PW):
        client = self.app.test_client()
        client.get('/login')
        with client.session_transaction() as sess:
            token = sess.get('csrf', '')
        resp = client.post('/login', data={
            'username': username, 'password': password,
            'csrf_token': token})
        self.assertEqual(resp.status_code, 302)
        return client

    def conn(self):
        return dbmod.connect(self.db)

    def add_target(self, c, name='Synthetic Site'):
        cur = c.execute(
            'INSERT INTO targets(name,url,key_id,key_salt,key_hash,'
            'created_at) VALUES(?,?,?,?,?,?)',
            (name, 'https://example.invalid', 'key-' + name[:4].lower(),
             'salt', 'hash', iso(datetime.now(timezone.utc))))
        return cur.lastrowid

    def add_event(self, c, target_id, when, event_id, **kw):
        c.execute(
            'INSERT INTO events(event_id,target_id,ts,received_at,'
            'username,source_ip,event_type,outcome,synthetic,service,'
            'web_category) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
            (event_id, target_id, iso(when), iso(when),
             kw.get('username', 'alice'), kw.get('source_ip', '203.0.113.9'),
             kw.get('event_type', 'login_failed'),
             kw.get('outcome', 'failed'), kw.get('synthetic', 1),
             kw.get('service', ''), kw.get('web_category', '')))

    def add_incident(self, c, target_id, when, dedup, **kw):
        cur = c.execute(
            'INSERT INTO incidents(dedup_key,target_id,title,severity,'
            'risk_score,reasons,mitre,method,username,source_ip,'
            'first_seen,last_seen,disposition,synthetic,category,'
            'service,priority,detected_at) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (dedup, target_id, kw.get('title', 'Brute Force'),
             kw.get('severity', 'critical'), kw.get('risk_score', 90),
             kw.get('reasons', '[]'), kw.get('mitre', 'T1110'),
             kw.get('method', 'rule-based'), kw.get('username', 'alice'),
             kw.get('source_ip', '203.0.113.9'), iso(when), iso(when),
             kw.get('disposition', 'OPEN'), kw.get('synthetic', 1),
             kw.get('category', ''), kw.get('service', ''),
             kw.get('priority', 'P1'), iso(when)))
        return cur.lastrowid

    # Overview aggregation + visibility -------------------------------
    def test_overview_aggregation_and_good_visibility(self):
        now = datetime.now(timezone.utc)
        c = self.conn()
        target = self.add_target(c)
        self.add_event(c, target, now - timedelta(seconds=30), 'e1')
        self.add_event(c, target, now - timedelta(seconds=20), 'e2',
                       event_type='login_success', outcome='success')
        self.add_event(c, target, now - timedelta(days=3), 'e-old')
        self.add_incident(c, target, now - timedelta(minutes=5), 'i1')
        self.add_incident(c, target, now - timedelta(minutes=4), 'i2',
                          severity='high', disposition='INVESTIGATING',
                          title='Password Spraying', mitre='T1110.003',
                          synthetic=0)
        self.add_incident(c, target, now - timedelta(days=3), 'i-old',
                          severity='low', disposition='CONTAINED')
        c.commit(); c.close()
        client = self.login()
        data = client.get('/api/stats?window=24h').get_json()
        self.assertEqual(data['events'], 2)
        self.assertEqual(data['events_all'], 3)
        self.assertEqual(data['incidents_window'], 2)
        self.assertEqual(data['open_incidents'], 1)
        self.assertEqual(data['active_incidents'], 2)
        self.assertEqual(data['critical_active'], 1)
        self.assertEqual(data['visibility']['state'], 'good')
        self.assertEqual(data['visibility']['connected'], 1)
        self.assertIn(data['detection_health']['state'],
                      ('active', 'monitor-only', 'degraded'))
        self.assertEqual(data['top_ips'][0]['name'], '203.0.113.9')
        self.assertEqual(data['top_users'][0]['name'], 'alice')
        page = client.get('/').get_data(as_text=True)
        self.assertIn('<h1>Overview</h1>', page)
        self.assertIn('data-refresh-seconds="20"', page)
        self.assertIn('/entities/ip/203.0.113.9', page)
        self.assertIn('/entities/user/alice', page)
        self.assertIn('severity=critical', page)
        self.assertIn('mitre=T1110', page)
        self.assertNotIn('spark_flat', page)

    def test_insufficient_visibility_no_targets_and_stale(self):
        client = self.login()
        data = client.get('/api/stats').get_json()
        self.assertEqual(data['visibility']['state'], 'insufficient')
        self.assertEqual(data['visibility']['label'],
                         'Insufficient Security Visibility')
        self.assertIn('Insufficient Security Visibility',
                      client.get('/').get_data(as_text=True))
        # Registered target with only stale telemetry is still blind.
        now = datetime.now(timezone.utc)
        c = self.conn(); target = self.add_target(c)
        self.add_event(c, target, now - timedelta(hours=2), 'stale')
        c.commit(); c.close()
        data = client.get('/api/stats').get_json()
        self.assertEqual(data['visibility']['state'], 'insufficient')
        self.assertEqual(data['risk']['score'], 0)

    def test_partial_visibility(self):
        now = datetime.now(timezone.utc)
        c = self.conn()
        t1 = self.add_target(c, 'Alpha Site')
        self.add_target(c, 'Beta Site')
        self.add_event(c, t1, now - timedelta(seconds=10), 'fresh')
        c.commit(); c.close()
        data = self.login().get('/api/stats').get_json()
        self.assertEqual(data['visibility']['state'], 'partial')
        self.assertEqual(data['visibility']['connected'], 1)
        self.assertEqual(data['visibility']['targets'], 2)

    def test_heatmap_timezone_offset(self):
        # 23:30 UTC Monday is 01:30 Tuesday at UTC+02:00.
        now = datetime.now(timezone.utc)
        monday = (now - timedelta(days=now.weekday())).replace(
            hour=23, minute=30, second=0, microsecond=0)
        if monday > now:
            monday -= timedelta(days=7)
        c = self.conn(); target = self.add_target(c)
        self.add_event(c, target, monday, 'heat')
        c.commit(); c.close()
        client = self.login()
        utc = client.get('/?window=all&heat_tz=utc').get_data(as_text=True)
        plus2 = client.get(
            '/?window=all&heat_tz=%2B02:00').get_data(as_text=True)
        self.assertIn('Mon 23:00 UTC', utc)
        self.assertIn('Tue 1:00 UTC+02:00', plus2)
        self.assertIn('local time', utc)

    def test_incident_disposition_and_mitre_filters(self):
        now = datetime.now(timezone.utc)
        c = self.conn(); target = self.add_target(c)
        self.add_incident(c, target, now, 'f1', title='Keep Me')
        self.add_incident(c, target, now, 'f2', title='Other Technique',
                          mitre='T1078', disposition='CONTAINED')
        c.commit(); c.close()
        client = self.login()
        page = client.get(
            '/incidents?disposition=OPEN&mitre=T1110').get_data(as_text=True)
        self.assertIn('Keep Me', page)
        self.assertNotIn('Other Technique', page)
        # Invalid technique is ignored, not injected.
        page = client.get(
            "/incidents?mitre=T1110'OR'1").get_data(as_text=True)
        self.assertIn('Keep Me', page)

    # Navigation / landing pages / errors ------------------------------
    def test_grouped_nav_admin_and_viewer(self):
        admin = self.login().get('/').get_data(as_text=True)
        for group in ('Monitor', 'Investigate', 'Detect', 'Manage',
                      'System'):
            self.assertIn(f'aria-label="{group}"', admin)
        for label in ('Overview', 'Events', 'Incidents', 'Entities',
                      'Cases', 'Threat Intelligence',
                      'Detection Rules', 'AI Anomaly Detection',
                      'MITRE ATT&amp;CK', 'Targets', 'Assets',
                      'Users and Roles', 'Data Sources', 'Enrichment',
                      'Notifications', 'Audit Logs', 'System Health'):
            self.assertIn(f'aria-label="{label}"', admin, label)
        # Shell duplication removed.
        self.assertIn('Only monitor sites you own', admin)  # v3 banner restored 2026-12-18, exact-design request
        self.assertEqual(admin.count('<h1>Overview</h1>'), 1)
        viewer = self.login('viewer', VIEWER_PW).get(
            '/').get_data(as_text=True)
        self.assertIn('aria-label="Entities"', viewer)
        self.assertNotIn('aria-label="Detection Rules"', viewer)
        self.assertNotIn('aria-label="Users and Roles"', viewer)
        self.assertNotIn('aria-label="Audit Logs"', viewer)

    def test_landing_pages_and_error_templates(self):
        client = self.login()
        for path, heading in (
                ('/entities', 'Entities'), ('/cases', 'Cases'),
                ('/threat-intelligence', 'Threat Intelligence'),
                ('/mitre', 'MITRE ATT&amp;CK'),
                ('/data-sources', 'Data Sources')):
            resp = client.get(path)
            self.assertEqual(resp.status_code, 200, path)
            self.assertIn(heading, resp.get_data(as_text=True))
        resp = client.get('/entities?type=ip&key=203.0.113.9')
        self.assertEqual(resp.status_code, 302)
        self.assertIn('/entities/ip/203.0.113.9', resp.headers['Location'])
        resp = client.get('/definitely-not-a-page')
        self.assertEqual(resp.status_code, 404)
        self.assertIn('404 · Not found', resp.get_data(as_text=True))
        resp = client.get('/api/definitely-not-a-route')
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.get_json(), {'error': 'not found'})
        # 500 handler renders the same template family.
        with self.app.test_request_context('/boom'):
            from flask import abort
            try:
                abort(500)
            except Exception as exc:
                handler = next(iter(self.app.error_handler_spec[None][500].values()))
                body, code = handler(exc)
                self.assertEqual(code, 500)
                self.assertIn('Something went wrong', body)

    # Notifications form ------------------------------------------------
    def test_notifications_kind_conditional_form(self):
        page = self.login().get('/notifications').get_data(as_text=True)
        self.assertIn('id="channel-kind"', page)
        for kind in ('telegram', 'webhook', 'email'):
            self.assertIn(f'data-kind="{kind}"', page)
        self.assertIn('notifications.js', page)
        js = (ROOT / 'siem_dashboard/static/notifications.js').read_text()
        self.assertIn('field.disabled = !active', js)
        self.assertIn('section.hidden = !active', js)

    # English-only + historical records ---------------------------------
    def test_english_only_source_and_docs(self):
        arabic = re.compile(
            '[' + chr(0x600) + '-' + chr(0x6FF) + ']')
        offenders = []
        roots = [ROOT / 'siem_dashboard', ROOT / 'README.md',
                 ROOT / 'DESIGN.md', ROOT / 'SECURITY.md']
        docs = [p for p in (ROOT / 'docs').glob('*.md')
                if p.name not in ('PLAN_V3.md', 'DECISIONS.md',
                                  'PART1_COMPLIANCE.md')]
        for root in roots:
            paths = root.rglob('*') if root.is_dir() else [root]
            for path in paths:
                if path.is_file() and path.suffix in (
                        '.py', '.html', '.js', '.css', '.md'):
                    if arabic.search(path.read_text(
                            encoding='utf-8', errors='ignore')):
                        offenders.append(str(path.relative_to(ROOT)))
        for path in docs:
            if arabic.search(path.read_text(
                    encoding='utf-8', errors='ignore')):
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [])
        self.assertEqual(list((ROOT / 'docs').glob('*_AR.md')), [])

    def test_historical_bilingual_reasons_presented_english(self):
        arabic_word = chr(0x627) + chr(0x644) + chr(0x633) + chr(0x644)
        reasons = ['EN: Five failed logins.',
                   'AR: ' + arabic_word]
        self.assertEqual(detection.present_reasons(reasons),
                         ['Five failed logins.'])
        text = 'EN: Source silent; AR: ' + arabic_word
        self.assertEqual(detection.present_text(text), 'Source silent')
        # Stored data itself is untouched by presentation helpers.
        self.assertEqual(reasons[1], 'AR: ' + arabic_word)

    # Schema ------------------------------------------------------------
    def test_schema_v13_indexes(self):
        c = sqlite3.connect(self.db)
        version = c.execute('PRAGMA user_version').fetchone()[0]
        indexes = {r[1] for r in c.execute(
            "SELECT type,name FROM sqlite_master WHERE type='index'")}
        c.close()
        self.assertEqual(version, 14)
        for name in ('idx_events_received_at', 'idx_events_type_received',
                     'idx_incidents_first_seen',
                     'idx_incidents_disposition_severity',
                     'idx_incidents_status_severity',
                     'idx_events_session_received',
                     'idx_events_request_received'):
            self.assertIn(name, indexes)


if __name__ == '__main__':
    unittest.main()
