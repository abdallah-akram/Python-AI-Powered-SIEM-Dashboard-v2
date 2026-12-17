"""Phase 2 per-user target scoping tests. Synthetic fixtures only.

Users A and B are assigned different targets; every data route is
checked that B's data never reaches A (and vice versa), out-of-scope
incident access is 404, exports/SSE/aggregates are scoped, a user
with no assignment sees an explicit empty state, Admin sees all, and
a pre-Phase-2 database migrates without losing the admin, target,
API key or events.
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

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from werkzeug.security import generate_password_hash  # noqa: E402

from siem_dashboard import create_app  # noqa: E402
from siem_dashboard import db as dbmod  # noqa: E402
from siem_dashboard import scope as scopemod  # noqa: E402

PW = 'Synthetic-Phase2-123!'
_HASH = generate_password_hash(PW)
NOW = '2026-12-17T12:00:00+00:00'


class Phase2Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, 'test.db')
        self.app = create_app({'DB_PATH': self.db, 'SECRET_KEY': 't',
                               'TESTING': True})
        c = dbmod.connect(self.db)
        self.users = {}
        for name, role in (('admin', 'Admin'), ('analyst_a', 'Analyst'),
                           ('analyst_b', 'Analyst'),
                           ('analyst_none', 'Analyst'),
                           ('viewer_none', 'Viewer')):
            cur = c.execute(
                'INSERT INTO users(username,password_hash,role,'
                'created_at) VALUES(?,?,?,?)',
                (name, _HASH, role, NOW))
            self.users[name] = cur.lastrowid
        self.targets = {}
        self.keys = {}
        for name in ('AlphaSite', 'BetaSite'):
            secret = f'secret-{name}'
            salt = 'salt-' + name
            key_id = 'key' + name[:5].lower()
            cur = c.execute(
                'INSERT INTO targets(name,url,key_id,key_salt,key_hash,'
                'created_at) VALUES(?,?,?,?,?,?)',
                (name, 'https://example.invalid', key_id, salt,
                 hashlib.sha256((salt + secret).encode()).hexdigest(),
                 NOW))
            self.targets[name] = cur.lastrowid
            self.keys[name] = f'{key_id}.{secret}'
        scopemod.grant(c, self.users['analyst_a'],
                       self.targets['AlphaSite'], 'admin', NOW)
        scopemod.grant(c, self.users['analyst_b'],
                       self.targets['BetaSite'], 'admin', NOW)
        self.events, self.incidents = {}, {}
        for name, user, ip in (('AlphaSite', 'alice_alpha',
                                '203.0.113.10'),
                               ('BetaSite', 'bob_beta',
                                '203.0.113.20')):
            cur = c.execute(
                'INSERT INTO events(event_id,target_id,ts,received_at,'
                'username,source_ip,event_type,synthetic) '
                'VALUES(?,?,?,?,?,?,?,1)',
                (f'evt-{name}', self.targets[name], NOW,
                 dbmod.now_iso(), user, ip, 'login_failed'))
            self.events[name] = cur.lastrowid
            cur = c.execute(
                'INSERT INTO incidents(dedup_key,target_id,title,'
                'severity,risk_score,reasons,username,source_ip,'
                'first_seen,last_seen,synthetic) '
                'VALUES(?,?,?,?,?,?,?,?,?,?,1)',
                (f'dedup-{name}', self.targets[name],
                 f'Incident on {name}', 'high', 80, '[]', user, ip,
                 dbmod.now_iso(), dbmod.now_iso()))
            self.incidents[name] = cur.lastrowid
            c.execute('INSERT INTO incident_events VALUES(?,?)',
                      (self.incidents[name], self.events[name]))
            c.execute(
                'INSERT INTO rule_hits(rule_id,dedup_key,target_id,'
                'entity,explanation,first_seen,last_seen) '
                'VALUES(?,?,?,?,?,?,?)',
                ('shadow_rule', f'hit-{name}', self.targets[name],
                 user, f'would raise on {name}', NOW, NOW))
        # Legacy NULL-target incident: Admin-only.
        cur = c.execute(
            'INSERT INTO incidents(dedup_key,target_id,title,severity,'
            'risk_score,reasons,first_seen,last_seen) '
            'VALUES(?,?,?,?,?,?,?,?)',
            ('dedup-null', None, 'Legacy null target incident', 'low',
             10, '[]', NOW, NOW))
        self.null_incident = cur.lastrowid
        c.commit()
        c.close()

    def tearDown(self):
        self.tmp.cleanup()

    # helpers -------------------------------------------------------
    def client_for(self, username):
        client = self.app.test_client()
        client.get('/login')
        with client.session_transaction() as sess:
            token = sess.get('csrf', '')
        resp = client.post('/login', data={
            'username': username, 'password': PW,
            'csrf_token': token})
        self.assertEqual(resp.status_code, 302, username)
        return client

    def csrf(self, client):
        with client.session_transaction() as sess:
            return sess.get('csrf', '')

    # route registry ------------------------------------------------
    def test_every_route_declared_in_registry(self):
        endpoints = {r.endpoint for r in self.app.url_map.iter_rules()
                     if r.endpoint != 'static'}
        self.assertEqual(endpoints, set(scopemod.ROUTE_POLICIES),
                         'new route without a role+scope policy in '
                         'scope.ROUTE_POLICIES')
        for rule in self.app.url_map.iter_rules():
            if rule.endpoint == 'static':
                continue
            policy = scopemod.ROUTE_POLICIES[rule.endpoint]
            self.assertIn(policy['scope'],
                          ('scoped', 'admin', 'self', 'public',
                           'api-key'))
            if 'POST' in rule.methods and \
                    policy['roles'] != 'api-key':
                self.assertTrue(policy['csrf'],
                                f'{rule.endpoint} POST without CSRF')

    def test_scope_helpers_fail_closed(self):
        self.assertEqual(scopemod.clause('target_id', frozenset()),
                         ('1=0', []))
        self.assertEqual(scopemod.clause('target_id', None),
                         ('1=1', []))
        self.assertFalse(scopemod.can_see(frozenset({1}), None))
        self.assertTrue(scopemod.can_see(None, None))
        self.assertFalse(scopemod.can_see(frozenset(), 1))

    # isolation across every data route -----------------------------
    def test_analyst_a_sees_only_alpha_everywhere(self):
        a = self.client_for('analyst_a')
        for path in ('/', '/?window=all', '/incidents', '/events',
                     '/targets'):
            body = a.get(path).data
            self.assertIn(b'AlphaSite', body, path)
            self.assertNotIn(b'BetaSite', body, path)
            self.assertNotIn(b'bob_beta', body, path)
            self.assertNotIn(b'203.0.113.20', body, path)
        # Search/filter cannot reach across the scope boundary.
        for path in ('/incidents?q=bob_beta',
                     f"/incidents?target_id={self.targets['BetaSite']}",
                     '/events?username=bob_beta',
                     f"/events?target_id={self.targets['BetaSite']}"):
            body = a.get(path).data
            # (the filter form echoes the typed username; that is
            # the searcher's own input, not leaked data)
            self.assertNotIn(b'203.0.113.20', body, path)
            self.assertNotIn(b'Incident on BetaSite', body, path)
            self.assertIn(b'0 incident(s)' if 'incidents' in path
                          else b'0 event(s)', body, path)
        # Aggregates / KPIs / facets.
        stats = a.get('/api/stats?window=all').get_json()
        self.assertEqual(stats['events'], 1)
        self.assertEqual(stats['events_all'], 1)
        self.assertEqual(stats['open_incidents'], 1)
        self.assertEqual(stats['targets'], 1)
        self.assertNotIn('bob_beta', json.dumps(stats))
        self.assertNotIn('BetaSite', json.dumps(stats))
        self.assertIsNone(stats['ingest']['dropped'])
        self.assertIsNone(stats['ingest']['parse_errors'])
        # Health detail: scoped targets, counters Admin-only.
        health = a.get('/api/health/detail').get_json()
        self.assertEqual([t['name'] for t in health['targets']],
                         ['AlphaSite'])
        self.assertIsNone(health['counters'])
        # SSE snapshot counts are scoped.
        snap = a.get('/api/stream?once=1').data
        self.assertIn(b'"events": 1', snap)
        self.assertIn(b'"incidents": 1', snap)
        self.assertIn(b'"open_incidents": 1', snap)
        # Exports contain no Beta data.
        csv_body = a.get('/export/incidents.csv').data
        self.assertIn(b'alice_alpha', csv_body)
        self.assertNotIn(b'bob_beta', csv_body)
        self.assertNotIn(b'Legacy null', csv_body)
        pdf_body = a.get('/export/incidents.pdf').data
        self.assertIn(b'Incident on AlphaSite', pdf_body)
        self.assertNotIn(b'BetaSite', pdf_body)
        # Targets page shows no key material at all.
        body = a.get('/targets').data
        self.assertNotIn(b'keyalpha', body)
        self.assertNotIn(b'Key ID', body)

    def test_out_of_scope_incident_is_404_not_403(self):
        a = self.client_for('analyst_a')
        beta = self.incidents['BetaSite']
        self.assertEqual(a.get(f'/incidents/{beta}').status_code, 404)
        self.assertEqual(
            a.get(f'/incidents/{self.null_incident}').status_code, 404)
        resp = a.post(f'/incidents/{beta}/triage', data={
            'disposition': 'CONTAINED',
            'csrf_token': self.csrf(a)})
        self.assertEqual(resp.status_code, 404)
        c = dbmod.connect(self.db)
        disp = c.execute('SELECT disposition FROM incidents WHERE id=?',
                         (beta,)).fetchone()['disposition']
        c.close()
        self.assertEqual(disp, 'OPEN')  # unchanged
        # In-scope detail + triage still work.
        alpha = self.incidents['AlphaSite']
        self.assertEqual(a.get(f'/incidents/{alpha}').status_code, 200)
        resp = a.post(f'/incidents/{alpha}/triage', data={
            'disposition': 'INVESTIGATING',
            'csrf_token': self.csrf(a)})
        self.assertEqual(resp.status_code, 302)

    def test_analyst_b_symmetric_and_admin_sees_all(self):
        b = self.client_for('analyst_b')
        body = b.get('/incidents').data
        self.assertIn(b'BetaSite', body)
        self.assertNotIn(b'AlphaSite', body)
        self.assertEqual(
            b.get(f"/incidents/{self.incidents['AlphaSite']}")
            .status_code, 404)
        admin = self.client_for('admin')
        body = admin.get('/incidents').data
        self.assertIn(b'AlphaSite', body)
        self.assertIn(b'BetaSite', body)
        self.assertIn(b'Legacy null target incident', body)
        stats = admin.get('/api/stats?window=all').get_json()
        self.assertEqual(stats['events'], 2)
        self.assertEqual(stats['targets'], 2)
        self.assertIsNotNone(stats['ingest']['dropped'])
        health = admin.get('/api/health/detail').get_json()
        self.assertEqual(len(health['targets']), 2)
        self.assertIsNotNone(health['counters'])
        self.assertIn(b'"events": 2',
                      admin.get('/api/stream?once=1').data)
        # Rules page shadow hits: Admin sees both targets' hits.
        rules = admin.get('/rules').data
        self.assertIn(b'would raise on AlphaSite', rules)
        self.assertIn(b'would raise on BetaSite', rules)

    def test_no_assignment_sees_nothing_explicitly(self):
        for name in ('analyst_none', 'viewer_none'):
            client = self.client_for(name)
            for path in ('/', '/incidents', '/events', '/targets'):
                resp = client.get(path)
                self.assertEqual(resp.status_code, 200, (name, path))
                self.assertIn(b'No targets assigned', resp.data,
                              (name, path))
                self.assertNotIn(b'AlphaSite', resp.data, (name, path))
                self.assertNotIn(b'BetaSite', resp.data, (name, path))
            stats = client.get('/api/stats?window=all').get_json()
            self.assertEqual(
                (stats['events'], stats['open_incidents'],
                 stats['targets']), (0, 0, 0))
            snap = client.get('/api/stream?once=1').data
            self.assertIn(b'"events": 0', snap)
            self.assertIn(b'"incidents": 0', snap)
            self.assertEqual(
                client.get(f"/incidents/{self.incidents['AlphaSite']}")
                .status_code, 404)
        analyst = self.client_for('analyst_none')
        self.assertNotIn(b'alice_alpha',
                         analyst.get('/export/incidents.csv').data)
        self.assertNotIn(b'AlphaSite',
                         analyst.get('/export/incidents.pdf').data)

    def test_admin_only_routes_stay_admin_only(self):
        a = self.client_for('analyst_a')
        for path in ('/users', '/audit-log', '/training', '/rules'):
            self.assertEqual(a.get(path).status_code, 403, path)
        beta = self.targets['BetaSite']
        for path in ('/targets', f'/targets/{beta}/rotate',
                     f'/targets/{beta}/revoke', '/users'):
            resp = a.post(path, data={'name': 'Nope',
                                      'csrf_token': self.csrf(a)})
            self.assertEqual(resp.status_code, 403, path)
        c = dbmod.connect(self.db)
        row = c.execute('SELECT revoked,key_id FROM targets WHERE id=?',
                        (beta,)).fetchone()
        c.close()
        self.assertEqual(row['revoked'], 0)
        self.assertEqual(row['key_id'], 'keybetas')

    # assignment management ------------------------------------------
    def test_assign_unassign_via_users_page_audited(self):
        admin = self.client_for('admin')
        page = admin.get('/users').data
        self.assertIn(b'Assign BetaSite', page)
        self.assertIn(b'AlphaSite', page)
        data = {'action': 'assign_target',
                'user_id': self.users['analyst_a'],
                'target_id': self.targets['BetaSite']}
        # CSRF required.
        self.assertEqual(admin.post('/users', data=data).status_code,
                         400)
        data['csrf_token'] = self.csrf(admin)
        self.assertEqual(admin.post('/users', data=data).status_code,
                         302)
        # Duplicate assign is a no-op, not a duplicate row.
        admin.post('/users', data=data)
        a = self.client_for('analyst_a')
        self.assertIn(b'BetaSite', a.get('/incidents').data)
        # Unassign restores isolation.
        data['action'] = 'unassign_target'
        admin.post('/users', data=data)
        self.assertNotIn(b'BetaSite', a.get('/incidents').data)
        # Unknown target 404s.
        data.update(action='assign_target', target_id=99999)
        self.assertEqual(admin.post('/users', data=data).status_code,
                         404)
        c = dbmod.connect(self.db)
        actions = [r['action'] for r in c.execute(
            'SELECT action FROM audit_log ORDER BY id')]
        count = c.execute(
            'SELECT COUNT(*) n FROM user_targets WHERE user_id=?',
            (self.users['analyst_a'],)).fetchone()['n']
        c.close()
        self.assertIn('target_assign_target', actions)
        self.assertIn('target_unassign_target', actions)
        self.assertEqual(count, 1)  # only AlphaSite remains

    def test_new_user_created_by_admin_has_no_targets(self):
        admin = self.client_for('admin')
        resp = admin.post('/users', data={
            'action': 'create', 'username': 'fresh_analyst',
            'password': PW, 'role': 'Analyst',
            'csrf_token': self.csrf(admin)})
        self.assertEqual(resp.status_code, 302)
        fresh = self.client_for('fresh_analyst')
        self.assertIn(b'No targets assigned',
                      fresh.get('/incidents').data)
        self.assertNotIn(b'AlphaSite', fresh.get('/').data)

    # migration -------------------------------------------------------
    def test_migration_from_pre_phase2_db(self):
        # Simulate a pre-Phase-2 deployment: same data, no
        # user_targets table. Reopening must add it (with the
        # pre-migration backup) and keep admin/target/key/events.
        c = dbmod.connect(self.db)
        c.execute('DROP TABLE user_targets')
        c.commit()
        c.close()
        app2 = create_app({'DB_PATH': self.db, 'SECRET_KEY': 't',
                           'TESTING': True})
        backups = os.listdir(os.path.join(self.tmp.name, 'backups'))
        self.assertTrue(any(b.startswith('pre-migration-')
                            for b in backups), backups)
        c = dbmod.connect(self.db)
        tables = {r['name'] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn('user_targets', tables)
        self.assertEqual(c.execute(
            'SELECT COUNT(*) n FROM events').fetchone()['n'], 2)
        c.close()
        client = app2.test_client()
        client.get('/login')
        with client.session_transaction() as sess:
            token = sess.get('csrf', '')
        resp = client.post('/login', data={
            'username': 'admin', 'password': PW, 'csrf_token': token})
        self.assertEqual(resp.status_code, 302)
        self.assertIn(b'AlphaSite', client.get('/incidents').data)
        # Existing API key still ingests (202), unknown service value
        # still falls back instead of rejecting.
        body = json.dumps({
            'event_id': 'evt-after-migration',
            'event_type': 'login_success', 'username': 'alice_alpha',
            'service': 'unknown-legacy-value'}).encode()
        ts = str(int(time.time()))
        sig = hmac.new(self.keys['AlphaSite'].encode(),
                       ts.encode() + b'.' + body,
                       hashlib.sha256).hexdigest()
        resp = client.post('/api/v2/ingest', data=body, headers={
            'X-API-Key': self.keys['AlphaSite'], 'X-Timestamp': ts,
            'X-Signature': sig, 'Content-Type': 'application/json'})
        self.assertEqual(resp.status_code, 202)


if __name__ == '__main__':
    unittest.main()
