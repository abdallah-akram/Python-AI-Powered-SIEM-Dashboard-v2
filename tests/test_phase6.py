"""Phase 6 entity pages, pivoting, saved searches, mini query
syntax tests.

Scope model under test: analyst_a/viewer_a see AlphaSite only,
analyst_b sees BetaSite only, admin sees all. Entity pages for an
out-of-scope entity must look exactly like a nonexistent entity.
No external service is ever contacted.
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

from siem_dashboard import create_app, entities  # noqa: E402
from siem_dashboard import db as dbmod  # noqa: E402
from siem_dashboard import scope as scopemod  # noqa: E402

PW = 'Synthetic-Phase6-123!'
_HASH = generate_password_hash(PW)
NOW = datetime.now(timezone.utc)


def iso(**delta):
    return (NOW - timedelta(**delta)).isoformat(timespec='seconds')


class Phase6Test(unittest.TestCase):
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
        entities.set_runtime_config({})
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

    def seed_event(self, username='alice', source_ip='41.32.0.10',
                   event_type='login_failed', service='frontend',
                   target='AlphaSite', received=None, **extra):
        self._seq += 1
        received = received or iso(hours=1)
        cols = {'geo_country': '', 'geo_asn': None,
                'geo_asn_org': '', 'geo_is_hosting': None,
                'web_category': '', 'web_pattern': '',
                'synthetic': 0}
        cols.update(extra)
        c = self.conn()
        cur = c.execute(
            'INSERT INTO events(event_id,target_id,ts,received_at,'
            'username,source_ip,event_type,service,geo_country,'
            'geo_asn,geo_asn_org,geo_is_hosting,web_category,'
            'web_pattern,synthetic) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'
            '?,?,?)',
            (f'seed-{self._seq}-{time.time_ns()}',
             self.targets[target], received, received, username,
             source_ip, event_type, service, cols['geo_country'],
             cols['geo_asn'], cols['geo_asn_org'],
             cols['geo_is_hosting'], cols['web_category'],
             cols['web_pattern'], cols['synthetic']))
        c.commit()
        row_id = cur.lastrowid
        c.close()
        return row_id

    def seed_incident(self, title='Brute force — many password '
                      'guesses', username='alice',
                      source_ip='41.32.0.10', severity='high',
                      service='frontend', target='AlphaSite',
                      category='A07', disposition='OPEN',
                      method='rule-based', first=None, last=None):
        self._seq += 1
        first = first or iso(hours=2)
        last = last or iso(hours=1)
        c = self.conn()
        cur = c.execute(
            'INSERT INTO incidents(dedup_key,target_id,title,'
            'severity,risk_score,reasons,method,username,source_ip,'
            'first_seen,last_seen,disposition,category,service) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (f'dedup-{self._seq}-{time.time_ns()}',
             self.targets[target], title, severity, 80, '[]',
             method, username, source_ip, first, last, disposition,
             category, service))
        c.commit()
        row_id = cur.lastrowid
        c.close()
        return row_id

    def seed_risk(self, entity_type='user', entity_key='alice',
                  points=32, target='AlphaSite', ts=None,
                  shadow=0, incident_id=None):
        c = self.conn()
        cur = c.execute(
            'INSERT INTO risk_events(target_id,entity_type,'
            'entity_key,rule_id,points,mitre,ts,incident_id,'
            'explanation_json,shadow) VALUES(?,?,?,?,?,?,?,?,?,?)',
            (self.targets[target], entity_type, entity_key,
             'login_burst', points, 'T1110', ts or iso(minutes=30),
             incident_id,
             json.dumps({'title': 'Login burst — many failed '
                                  'logins'}),
             shadow))
        c.commit()
        row_id = cur.lastrowid
        c.close()
        return row_id

    def seed_alpha_beta(self):
        self.seed_event(username='alice', received=iso(hours=3))
        self.seed_event(username='alice', received=iso(hours=1),
                        event_type='login_success')
        self.seed_event(username='alice2', received=iso(hours=1))
        self.seed_incident()
        self.seed_event(username='bob_beta',
                        source_ip='41.32.0.99', target='BetaSite',
                        received=iso(hours=1))
        self.seed_incident(title='Beta only incident',
                           username='bob_beta',
                           source_ip='41.32.0.99', target='BetaSite')

    def ingest(self, target='AlphaSite'):
        self._seq += 1
        payload = {'event_id': f'ing-{self._seq}-{time.time_ns()}',
                   'event_type': 'login_success',
                   'username': 'alice', 'source_ip': '41.32.0.10'}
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

    def create_saved(self, client, name='mine', kind='events',
                     query='user:alice', shared=False):
        data = {'csrf_token': self.csrf(client), 'name': name,
                'kind': kind, 'query': query}
        if shared:
            data['shared'] = 'yes'
        return client.post('/saved-searches', data=data)

    def saved_rows(self):
        c = self.conn()
        try:
            return [dict(r) for r in c.execute(
                'SELECT * FROM saved_searches ORDER BY id')]
        finally:
            c.close()

    # query syntax --------------------------------------------------
    def test_parse_valid_aliases_quotes_and_compile_params(self):
        filters = entities.parse_query(
            'user:alice ip:41.32.0.10 type:login_failed '
            'service:frontend after:-24h', 'events')
        self.assertEqual([f['field'] for f in filters],
                         ['user', 'ip', 'type', 'service', 'after'])
        clauses, params = entities.compile_filters(filters, 'events')
        joined = ' '.join(clauses)
        self.assertNotIn('alice', joined)  # values are bound only
        self.assertIn('alice', params)
        self.assertIn('e.username=?', joined)
        # aliases + quoted value with a space + contains
        filters = entities.parse_query(
            'username:"alice smith" source_ip:41.32.0.10',
            'incidents')
        self.assertEqual(filters[0]['value'], 'alice smith')
        filters = entities.parse_query('user:~ali', 'events')
        self.assertEqual(filters[0]['op'], 'contains')
        # severity comparisons compile to an allowlisted IN list
        filters = entities.parse_query('severity:>=high',
                                       'incidents')
        clauses, params = entities.compile_filters(
            filters, 'incidents')
        self.assertEqual(params, ['high', 'critical'])
        self.assertIn('IN (?,?)', clauses[0])
        # relative time resolves at compile time (saved searches
        # stay relative); canonical round-trip
        query = entities.filters_to_query(entities.parse_query(
            'user:"alice smith" severity:>=high after:-24h',
            'incidents'))
        self.assertEqual(
            entities.parse_query(query, 'incidents'),
            entities.parse_query(
                'user:"alice smith" severity:>=high after:-24h',
                'incidents'))
        self.assertFalse(entities.is_query_syntax('alice failed'))
        self.assertTrue(entities.is_query_syntax('user:alice'))
        self.assertTrue(entities.is_query_syntax('bogus:1'))

    def test_parse_errors_no_partial_execution(self):
        bad = [
            ('bogus:1', 'events'), ('user:alice stray', 'events'),
            ('severity:>=high', 'events'),  # events have none
            ('severity:banana', 'incidents'),
            ('category:A03', 'events'),  # incident category
            ('category:sqli', 'incidents'),  # web pattern
            ('ip:not-an-ip', 'events'),
            ('service:unknownsvc', 'events'),
            ('after:tomorrow', 'events'),
            ('user:"unclosed', 'events'),
            ('user:', 'events'),
            ('disposition:MAYBE', 'incidents'),
            ('type:login;drop', 'events'),
            ('user:>alice', 'events'),  # compare only severity
        ]
        for text, kind in bad:
            with self.assertRaises(entities.QueryError,
                                   msg=text):
                entities.parse_query(text, kind)
        # UI: an invalid query shows the error and zero rows, even
        # though a valid first term would have matched.
        self.seed_alpha_beta()
        client = self.client_for('admin')
        resp = client.get('/events?q=user:alice bogus:1')
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'Unknown search field', resp.data)
        self.assertIn(b'Nothing was run', resp.data)
        self.assertNotIn(b'>login_success</a>', resp.data)

    def test_injection_attempts_are_literal_or_errors(self):
        self.seed_alpha_beta()
        client = self.client_for('admin')
        attempts = [
            "user:\"alice' OR 1=1 --\"",
            'user:"alice\\" OR \\"1\\"=\\"1"',
            "alice' OR 1=1 --",          # plain text
            "user:alice';DROP",          # unquoted junk value
            'user:alice%20OR%201=1',
            'text:"%_"',                 # wildcards stay literal
            'user:مستخدم',              # unicode value
        ]
        for q in attempts:
            resp = client.get('/events', query_string={'q': q})
            self.assertEqual(resp.status_code, 200, q)
            # Never the whole table: bob_beta must not appear.
            self.assertNotIn(b'bob_beta', resp.data, q)
        # Plain-text % is escaped: only a literal-% username hits.
        self.seed_event(username='a%b')
        resp = client.get('/events', query_string={'q': '%'})
        self.assertIn(b'a%b', resp.data)
        self.assertNotIn(b'bob_beta', resp.data)
        # Tables intact after all attempts.
        c = self.conn()
        self.assertGreaterEqual(
            c.execute('SELECT COUNT(*) n FROM events')
            .fetchone()['n'], 5)
        c.close()
        # Tampered saved-search JSON cannot smuggle SQL either:
        # validation rejects unknown fields/operators outright.
        for payload in (
                [{'field': 'user; DROP TABLE events', 'op': 'eq',
                  'value': 'alice'}],
                [{'field': 'user', 'op': 'eq; DELETE',
                  'value': 'alice'}],
                [{'field': 'user', 'op': 'eq',
                  'value': "alice' OR 1=1"}]):
            if 'OR' in str(payload):
                # A quoted literal is a legal exact-match value;
                # compiled SQL must bind it, not contain it.
                filters = entities.validate_filters(payload,
                                                    'events')
                clauses, params = entities.compile_filters(
                    filters, 'events')
                self.assertNotIn('OR 1=1', ' '.join(clauses))
                self.assertIn("alice' OR 1=1", params)
            else:
                with self.assertRaises(entities.QueryError):
                    entities.validate_filters(payload, 'events')

    def test_query_and_plain_search_scope_isolation(self):
        self.seed_alpha_beta()
        beta = self.client_for('analyst_b')
        for path in ('/events?q=user:alice', '/events?q=alice',
                     '/incidents?q=user:alice',
                     '/incidents?q=alice',
                     '/events?q=target:AlphaSite',
                     '/incidents?q=severity:>=low'):
            resp = beta.get(path)
            self.assertEqual(resp.status_code, 200, path)
            self.assertNotIn(b'/entities/user/alice', resp.data,
                             path)
            self.assertNotIn(b'>AlphaSite</a>', resp.data, path)
        resp = beta.get('/events?q=user:bob_beta')
        self.assertIn(b'bob_beta', resp.data)
        # Exact user: does not substring-match alice2.
        admin = self.client_for('admin')
        resp = admin.get('/events?q=user:alice')
        self.assertNotIn(b'alice2', resp.data)
        resp = admin.get('/events?q=user:~alice')
        self.assertIn(b'alice2', resp.data)
        # after:/before: windows
        resp = admin.get('/events?q=user:alice after:-2h')
        self.assertIn(b'>login_success</a>', resp.data)
        self.assertNotIn(b'>login_failed</a>', resp.data)
        resp = admin.get('/events?q=user:alice before:-2h')
        self.assertIn(b'>login_failed</a>', resp.data)

    # entity pages --------------------------------------------------
    def test_entity_page_header_risk_peers_timeline_geo(self):
        self.seed_event(received=iso(hours=5), geo_country='EG',
                        geo_asn=64500, geo_asn_org='Example Net',
                        geo_is_hosting=1)
        self.seed_event(received=iso(hours=1),
                        event_type='login_success',
                        service='graphql')
        incident_id = self.seed_incident()
        self.seed_risk(incident_id=incident_id)
        self.seed_risk(points=10, shadow=1)
        c = self.conn()
        c.execute(
            'INSERT INTO ip_reputation(ip,source,score,categories,'
            'fetched_at,expires_at) VALUES(?,?,?,?,?,?)',
            ('41.32.0.10', 'local-list:blocklist', 100,
             '["blocklist"]', iso(hours=1), iso(hours=-24)))
        c.commit()
        c.close()
        client = self.client_for('analyst_a')
        resp = client.get('/entities/user/alice')
        self.assertEqual(resp.status_code, 200)
        for marker in (b'First seen', b'Last seen',
                       b'why this score', b'Login burst',
                       b'Shadow (monitor-mode) points',
                       b'Active incidents', b'Brute force',
                       b'Peers', b'41.32.0.10', b'Timeline',
                       b'entity page'):
            self.assertIn(marker, resp.data, marker)
        resp = client.get('/entities/ip/41.32.0.10')
        for marker in (b'Country:', b'EG', b'AS64500',
                       b'hosting/cloud network',
                       b'Reputation (local-list:blocklist)',
                       b'alice'):
            self.assertIn(marker, resp.data, marker)
        resp = client.get('/entities/service/frontend')
        self.assertIn(b'alice', resp.data)
        # Private IP: honest unavailable, never looked up.
        self.seed_event(username='carol', source_ip='192.168.1.5')
        resp = client.get('/entities/ip/192.168.1.5')
        self.assertIn(b'private/reserved', resp.data)
        self.assertIn(b'never looked up', resp.data)

    def test_entity_scope_isolation_and_no_existence_oracle(self):
        self.seed_alpha_beta()
        beta = self.client_for('analyst_b')
        out_of_scope = beta.get('/entities/user/alice')
        nonexistent = beta.get('/entities/user/never_seen_user')
        self.assertEqual(out_of_scope.status_code, 200)
        self.assertEqual(nonexistent.status_code, 200)
        for resp in (out_of_scope, nonexistent):
            self.assertIn(b'No data for this user', resp.data)
            self.assertNotIn(b'AlphaSite', resp.data)
            self.assertNotIn(b'Brute force', resp.data)
            self.assertNotIn(b'Timeline', resp.data)
        # Same empty-state wording in both cases.
        marker = b'looks exactly the same whether'
        self.assertIn(marker, out_of_scope.data)
        self.assertIn(marker, nonexistent.data)
        # Shared service name: each side sees only its own peers.
        resp = beta.get('/entities/service/frontend')
        self.assertIn(b'bob_beta', resp.data)
        self.assertNotIn(b'alice', resp.data)
        alpha = self.client_for('analyst_a')
        resp = alpha.get('/entities/service/frontend')
        self.assertIn(b'alice', resp.data)
        self.assertNotIn(b'bob_beta', resp.data)
        # Unknown service / malformed IP: same honest empty state.
        for path in ('/entities/service/notaservice',
                     '/entities/ip/not-an-ip'):
            resp = alpha.get(path)
            self.assertEqual(resp.status_code, 200, path)
            self.assertIn(b'No data for this', resp.data, path)
        # Unauthenticated: login redirect, no data.
        resp = self.app.test_client().get('/entities/user/alice')
        self.assertEqual(resp.status_code, 302)

    def test_timeline_keyset_pagination_stable_under_inserts(self):
        # Interleaved kinds, several sharing one timestamp (ties
        # broken by kind rank + id, so the order is total).
        base = iso(hours=1)
        self.seed_event(received=iso(hours=3))
        self.seed_incident(first=base, last=base)
        self.seed_event(received=base)
        self.seed_risk(ts=base)
        self.seed_event(received=iso(minutes=30))
        self.seed_incident(title='Second incident',
                           first=iso(minutes=10),
                           last=iso(minutes=10))
        self.seed_risk(ts=iso(minutes=5))
        c = self.conn()
        scope = frozenset({self.targets['AlphaSite']})
        page1, cursor = entities.timeline(
            c, scope, 'user', 'alice', limit=3)
        self.assertEqual(len(page1), 3)
        self.assertIsNotNone(cursor)
        # A newer insert between pages must not shift page 2.
        self.seed_event(received=iso(minutes=1),
                        event_type='login_success')
        page2, cursor2 = entities.timeline(
            c, scope, 'user', 'alice', cursor=cursor, limit=3)
        page3, cursor3 = entities.timeline(
            c, scope, 'user', 'alice', cursor=cursor2, limit=3)
        c.close()
        seen = [(i['kind'], i['id'])
                for i in page1 + page2 + page3]
        self.assertEqual(len(seen), 7)          # insert excluded
        self.assertEqual(len(set(seen)), 7)     # no duplicates
        self.assertIsNone(cursor3)
        stamps = [i['ts'] for i in page1 + page2 + page3]
        self.assertEqual(stamps, sorted(stamps, reverse=True))
        # Scope: Beta scope sees none of Alice's timeline.
        c = self.conn()
        items, _ = entities.timeline(
            c, frozenset({self.targets['BetaSite']}),
            'user', 'alice', limit=10)
        self.assertEqual(items, [])
        c.close()
        # Tampered cursor: clear error, UI shows it.
        with self.assertRaises(entities.QueryError):
            entities.decode_cursor('not-a-cursor!!')
        client = self.client_for('analyst_a')
        resp = client.get('/entities/user/alice?cursor=junk')
        self.assertIn(b'not valid', resp.data)

    def test_pivot_links_produce_filtered_views(self):
        self.seed_alpha_beta()
        client = self.client_for('analyst_a')
        resp = client.get('/entities/user/alice')
        for marker in (b'/events?q=user:alice',
                       b'/incidents?q=user:alice',
                       b'/entities/ip/41.32.0.10',
                       b'/entities/service/frontend',
                       b'category:A07', b'severity:high',
                       b'status:NEW'):
            self.assertIn(marker, resp.data, marker)
        # Following pivots yields exactly the filtered rows.
        resp = client.get('/incidents?q=category:A07')
        self.assertIn(b'Brute force', resp.data)
        resp = client.get('/incidents?q=category:A03')
        self.assertNotIn(b'Brute force', resp.data)
        resp = client.get('/incidents?q=type:rule-based')
        self.assertIn(b'Brute force', resp.data)
        resp = client.get(
            f"/events?q=target:{self.targets['AlphaSite']}")
        self.assertIn(b'alice', resp.data)
        self.assertNotIn(b'bob_beta', resp.data)
        resp = client.get('/events?q=service:frontend '
                          'type:login_failed')
        self.assertIn(b'>login_failed</a>', resp.data)
        self.assertNotIn(b'>login_success</a>', resp.data)
        # List pages link field values back to entity pages.
        resp = client.get('/events')
        self.assertIn(b'/entities/user/alice', resp.data)
        resp = client.get('/incidents')
        self.assertIn(b'/entities/ip/41.32.0.10', resp.data)

    # saved searches ------------------------------------------------
    def test_saved_search_crud_owner_only_and_audit(self):
        self.seed_alpha_beta()
        alpha = self.client_for('analyst_a')
        resp = self.create_saved(alpha, name='alice fails',
                                 query='user:alice '
                                       'type:login_failed')
        self.assertEqual(resp.status_code, 302)
        rows = self.saved_rows()
        self.assertEqual(len(rows), 1)
        search_id = rows[0]['id']
        payload = json.loads(rows[0]['filter_json'])
        self.assertEqual(payload['kind'], 'events')
        self.assertEqual(payload['query'],
                         'user:alice type:login_failed')
        resp = alpha.get('/events')
        self.assertIn(b'alice fails', resp.data)
        # Run redirects into the scoped search box.
        resp = alpha.get(f'/saved-searches/{search_id}/run')
        self.assertEqual(resp.status_code, 302)
        self.assertIn('q=user:alice', resp.headers['Location'])
        # Edit (owner) then delete (owner); audit rows exist.
        resp = alpha.post(
            f'/saved-searches/{search_id}/edit',
            data={'csrf_token': self.csrf(alpha),
                  'name': 'alice all', 'kind': 'events',
                  'query': 'user:alice'})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.saved_rows()[0]['name'],
                         'alice all')
        # CSRF is required.
        resp = alpha.post(f'/saved-searches/{search_id}/delete',
                          data={})
        self.assertEqual(resp.status_code, 400)
        resp = alpha.post(
            f'/saved-searches/{search_id}/delete',
            data={'csrf_token': self.csrf(alpha)})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.saved_rows(), [])
        c = self.conn()
        actions = [r['action'] for r in c.execute(
            'SELECT action FROM audit_log WHERE action LIKE '
            "'saved_search%' ORDER BY id")]
        c.close()
        self.assertEqual(actions, ['saved_search_create',
                                   'saved_search_update',
                                   'saved_search_delete'])
        # Invalid query / out-of-scope target are refused, not
        # stored.
        self.create_saved(alpha, name='bad', query='bogus:1')
        self.create_saved(alpha, name='beta',
                          query='target:BetaSite')
        self.create_saved(alpha, name='beta id',
                          query=f"target:{self.targets['BetaSite']}")
        self.assertEqual(self.saved_rows(), [])
        # Viewer cannot create.
        viewer = self.client_for('viewer_a')
        resp = self.create_saved(viewer, name='viewer search')
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(self.saved_rows(), [])

    def test_saved_search_sharing_scope_rules(self):
        self.seed_alpha_beta()
        alpha = self.client_for('analyst_a')
        beta = self.client_for('analyst_b')
        viewer = self.client_for('viewer_a')
        admin = self.client_for('admin')
        # Shared, target-filtered to Alpha: Alpha-scope users see
        # it, Beta-scope analyst does not (no intersection), and
        # its existence is a 404 for them.
        self.create_saved(alpha, name='alpha shared',
                          query='user:alice target:AlphaSite',
                          shared=True)
        shared_id = self.saved_rows()[-1]['id']
        self.assertIn(b'alpha shared', viewer.get('/events').data)
        self.assertNotIn(b'alpha shared', beta.get('/events').data)
        self.assertEqual(
            beta.get(f'/saved-searches/{shared_id}/run')
            .status_code, 404)
        # Visible-but-not-owner edit/delete: 403, row unchanged.
        resp = viewer.post(
            f'/saved-searches/{shared_id}/delete',
            data={'csrf_token': self.csrf(viewer)})
        self.assertEqual(resp.status_code, 403)  # Viewer role gate
        other_alpha = self.client_for('admin')
        resp = other_alpha.post(
            f'/saved-searches/{shared_id}/delete',
            data={'csrf_token': self.csrf(other_alpha)})
        self.assertEqual(resp.status_code, 403)  # owner-only
        self.assertEqual(len(self.saved_rows()), 1)
        # Private search: invisible to everyone else (404).
        self.create_saved(alpha, name='alpha private',
                          query='user:alice')
        private_id = self.saved_rows()[-1]['id']
        self.assertNotIn(b'alpha private',
                         viewer.get('/events').data)
        self.assertEqual(
            viewer.get(f'/saved-searches/{private_id}/run')
            .status_code, 404)
        # Shared with no target filter: visibility follows the
        # owner's scope intersection (Alpha owner -> Beta cannot
        # see it).
        self.create_saved(alpha, name='alpha open shared',
                          query='type:login_failed', shared=True)
        self.assertNotIn(b'alpha open shared',
                         beta.get('/events').data)
        # Admin-shared, no target filter: both sides see it, but
        # running it returns only the viewer's own scope.
        self.create_saved(admin, name='everyone fails',
                          query='type:login_failed', shared=True)
        everyone_id = self.saved_rows()[-1]['id']
        self.assertIn(b'everyone fails', beta.get('/events').data)
        resp = beta.get(f'/saved-searches/{everyone_id}/run',
                        follow_redirects=True)
        self.assertIn(b'/entities/user/bob_beta', resp.data)
        self.assertNotIn(b'/entities/user/alice', resp.data)
        resp = alpha.get(f'/saved-searches/{everyone_id}/run',
                         follow_redirects=True)
        self.assertIn(b'/entities/user/alice', resp.data)
        self.assertNotIn(b'/entities/user/bob_beta', resp.data)

    def test_saved_search_limit_and_config(self):
        cfg = entities.resolve_config({})
        self.assertEqual(cfg['timeline_page_size'], 25)
        self.assertEqual(cfg['peer_limit'], 10)
        self.assertEqual(cfg['saved_search_max'], 50)
        bad = entities.resolve_config({
            'SIEM_ENTITY_TIMELINE_PAGE_SIZE': 'banana',
            'SIEM_ENTITY_PEER_LIMIT': '9999'})
        self.assertEqual(bad['timeline_page_size'], 25)
        self.assertEqual(bad['peer_limit'], 10)
        entities.set_runtime_config(
            {'SIEM_SAVED_SEARCH_MAX_PER_USER': '1'})
        alpha = self.client_for('analyst_a')
        self.create_saved(alpha, name='one')
        self.create_saved(alpha, name='two')
        self.assertEqual(len(self.saved_rows()), 1)

    # migration + indexes -------------------------------------------
    def test_migration_indexes_and_saved_searches(self):
        self.seed_alpha_beta()
        self.assertEqual(self.ingest().status_code, 202)
        c = self.conn()
        c.execute('DROP TABLE saved_searches')
        for index in ('idx_events_username_received',
                      'idx_events_source_ip_received',
                      'idx_events_service_received',
                      'idx_events_target_received',
                      'idx_incidents_target_first',
                      'idx_incidents_username_first',
                      'idx_incidents_source_ip_first',
                      'idx_incidents_service_first'):
            c.execute(f'DROP INDEX {index}')
        c.commit()
        c.close()
        dbmod.init_db(self.db)
        backups = os.listdir(os.path.join(self.data_dir,
                                          'backups'))
        self.assertTrue(any(b.startswith('pre-migration-')
                            for b in backups), backups)
        c = self.conn()
        tables = {r['name'] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        indexes = {r['name'] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        events = c.execute('SELECT COUNT(*) n FROM events') \
            .fetchone()['n']
        c.close()
        self.assertIn('saved_searches', tables)
        self.assertTrue(dbmod.EXPECTED_INDEXES <= indexes,
                        dbmod.EXPECTED_INDEXES - indexes)
        self.assertGreaterEqual(events, 5)  # data survived
        self.client_for('admin')            # login survived
        self.assertEqual(self.ingest().status_code, 202)
        # Index-only upgrade also goes through the backup: remove
        # backups, drop one index, reopen.
        backup_dir = os.path.join(self.data_dir, 'backups')
        for name in os.listdir(backup_dir):
            os.remove(os.path.join(backup_dir, name))
        c = self.conn()
        c.execute('DROP INDEX idx_events_username_received')
        c.commit()
        c.close()
        dbmod.init_db(self.db)
        self.assertTrue(os.listdir(backup_dir))

    def test_explain_query_plan_uses_entity_indexes(self):
        for i in range(300):
            self.seed_event(username=f'user{i % 30}',
                            source_ip=f'41.0.0.{i % 60}',
                            received=iso(hours=1))
            self.seed_incident(username=f'user{i % 30}',
                               source_ip=f'41.0.0.{i % 60}')
        c = self.conn()
        c.execute('ANALYZE')
        cases = [
            ('SELECT * FROM events e WHERE e.username=? '
             'ORDER BY e.received_at DESC, e.id DESC LIMIT 25',
             ('user7',), 'idx_events_username_received'),
            ('SELECT * FROM events e WHERE e.source_ip=? '
             'ORDER BY e.received_at DESC, e.id DESC LIMIT 25',
             ('41.0.0.7',), 'idx_events_source_ip_received'),
            ('SELECT * FROM events e WHERE e.service=? '
             'ORDER BY e.received_at DESC, e.id DESC LIMIT 25',
             ('frontend',), ('idx_events_service_received',
                           'idx_events_received_at',
                           # v4 Phase 5 keyset index; SQLite may
                           # legitimately prefer it for ordering.
                           'idx_events_received_id')),
            ('SELECT * FROM events e WHERE e.target_id=? '
             'ORDER BY e.received_at DESC, e.id DESC LIMIT 25',
             (self.targets['AlphaSite'],),
             ('idx_events_target_received',
              'idx_events_received_at',
              'idx_events_received_id')),
            ('SELECT * FROM incidents i WHERE i.target_id=? '
             'ORDER BY i.first_seen DESC, i.id DESC LIMIT 25',
             (self.targets['AlphaSite'],),
             ('idx_incidents_target_first',
              'idx_incidents_first_seen')),
            ('SELECT * FROM incidents i WHERE i.username=? '
             'ORDER BY i.first_seen DESC, i.id DESC LIMIT 25',
             ('user7',), 'idx_incidents_username_first'),
            ('SELECT * FROM incidents i WHERE i.source_ip=? '
             'ORDER BY i.first_seen DESC, i.id DESC LIMIT 25',
             ('41.0.0.7',), 'idx_incidents_source_ip_first'),
            ('SELECT * FROM incidents i WHERE i.service=? '
             'ORDER BY i.first_seen DESC, i.id DESC LIMIT 25',
             ('frontend',), ('idx_incidents_service_first',
                           'idx_incidents_first_seen')),
        ]
        for sql, params, index in cases:
            plan = ' | '.join(
                r['detail'] for r in c.execute(
                    'EXPLAIN QUERY PLAN ' + sql, params))
            # v4 added idx_events_received_at for overview windows;
            # for all-rows predicates (one target/service in this fixture)
            # SQLite may legitimately pick
            # it to satisfy ORDER BY received_at. Either is an
            # index plan, never a bare table scan.
            expected = index if isinstance(index, tuple) else (index,)
            self.assertTrue(any(name in plan for name in expected),
                            f'{sql} {params} expected={expected} plan={plan}')
        c.close()


if __name__ == '__main__':
    unittest.main()
