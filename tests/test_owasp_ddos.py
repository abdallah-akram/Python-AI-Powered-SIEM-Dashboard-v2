"""OWASP + DDoS detection pack tests. Synthetic fixtures only.

No scanning, no real target: pattern strings are sent as log-shaped
fixtures to our own ingest, exactly like scripts/mock_owasp_sender.py.
"""
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from siem_dashboard import db as dbmod, detection  # noqa: E402
from siem_dashboard.webdetect import classify, normalize_http  # noqa: E402
from tests.test_dashboard import DashboardTest  # noqa: E402


class ClassifierTest(unittest.TestCase):
    def check(self, payload, category, confidence='high'):
        web = normalize_http(payload)
        self.assertEqual(web['web_category'], category, payload)
        self.assertEqual(web['web_confidence'], confidence, payload)
        return web

    def test_each_category_high_confidence(self):
        self.check({'path': '/item', 'query_params': {
            'id': '1 UNION SELECT password FROM users'}}, 'sqli')
        self.check({'path': '/c', 'query_params': {
            't': '<script>alert(1)</script>'}}, 'xss')
        self.check({'path': '/c', 'query_params': {
            't': '<img src=x onerror=alert(1)>'}}, 'xss')
        self.check({'path': '/files/../../etc/passwd'}, 'traversal')
        self.check({'path': '/fetch', 'query_params': {
            'url': 'http://169.254.169.254/latest/meta-data/'}}, 'ssrf')
        self.check({'path': '/fetch', 'query_params': {
            'url': 'http://10.0.0.5/admin'}}, 'ssrf')
        self.check({'path': '/ping', 'query_params': {
            'host': '127.0.0.1; id'}}, 'cmdi')
        self.check({'path': '/xml', 'query_params': {
            'data': '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'}},
            'xxe')
        # double-encoded traversal still caught
        self.check({'path': '/files/%252e%252e%252fetc%252fpasswd'},
                   'traversal')

    def test_low_confidence_and_scanner(self):
        self.check({'path': '/go', 'query_params': {
            'next': 'https://evil.example/'}}, 'open_redirect', 'low')
        self.check({'path': '/.env'}, 'scanner', 'low')
        self.check({'path': '/search', 'query_params': {
            'q': 'select a gift from the list'}}, 'sqli', 'low')

    def test_benign_negatives(self):
        for payload in (
                {'path': '/search', 'query_params': {'q': 'running shoes'}},
                {'path': '/users', 'query_params': {'name': "O'Brien"}},
                {'path': '/search', 'query_params': {'q': 'caf%C3%A9'}},
                {'path': '/orders/12345'},
                {'path': '/go', 'query_params': {'next': '/dashboard'}},
                {'path': '/fetch', 'query_params': {
                    'url': 'https://example.com/feed.xml'}}):
            web = normalize_http(payload)
            self.assertEqual(web['web_category'], '', payload)

    def test_stored_fields_never_carry_raw_values(self):
        web = normalize_http({
            'http_method': 'GET',
            'path': '/item?id=1+UNION+SELECT+password+FROM+users'
                    '&token=synthetic-secret',
            'user_agent': 'Mozilla/5.0 Chrome/120.0',
            'referer': 'https://news.example/story?x=1',
            'bytes_out': 1234})
        self.assertEqual(web['path'], '/item')
        self.assertEqual(web['param_names'], 'id,token')
        self.assertEqual(web['ua_family'], 'chrome')
        self.assertEqual(web['referer_host'], 'news.example')
        self.assertEqual(web['bytes_out'], 1234)
        joined = ' '.join(str(v) for v in web.values())
        self.assertNotIn('UNION', joined)
        self.assertNotIn('synthetic-secret', joined)
        self.assertTrue(web['request_fingerprint'])

    def test_classify_direct(self):
        self.assertEqual(classify('/x', [('q', 'hello')]), ('', '', ''))


class MigrationTest(unittest.TestCase):
    def test_old_database_gains_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'old.db')
            conn = sqlite3.connect(path)
            conn.executescript(
                'CREATE TABLE events(id INTEGER PRIMARY KEY,'
                ' event_id TEXT, evidence TEXT);'
                'CREATE TABLE incidents(id INTEGER PRIMARY KEY,'
                ' title TEXT);')
            conn.commit(); conn.close()
            dbmod.init_db(path)
            dbmod.init_db(path)  # idempotent
            conn = sqlite3.connect(path)
            event_cols = {r[1] for r in
                          conn.execute('PRAGMA table_info(events)')}
            incident_cols = {r[1] for r in
                             conn.execute('PRAGMA table_info(incidents)')}
            conn.close()
            self.assertTrue({'path', 'path_template', 'web_category',
                             'request_fingerprint'} <= event_cols)
            self.assertIn('category', incident_cols)


class OwaspAppTest(DashboardTest):
    def http(self, api_key, suffix, path, status=200, user='test_user',
             params=None, headers=None):
        payload = {'event_id': suffix, 'event_type': 'http_request',
                   'username': user, 'synthetic': True,
                   'http_method': 'GET', 'path': path,
                   'http_status': status}
        if params:
            payload['query_params'] = params
        return self.ingest(api_key, payload, extra_headers=headers)

    def incidents(self):
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        rows = [dict(r) for r in conn.execute(
            'SELECT * FROM incidents ORDER BY id')]
        conn.close()
        return rows

    def titles(self):
        return [r['title'] for r in self.incidents()]

    def test_high_confidence_injection_incident_and_no_raw_storage(self):
        api_key = self.make_target()
        resp = self.http(api_key, 'sqli1', '/item', params={
            'id': '1 UNION SELECT password FROM users',
            'token': 'synthetic-secret'})
        self.assertEqual(resp.status_code, 202)
        rows = self.incidents()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['category'], 'A03')
        self.assertIn('SQLi', rows[0]['title'])
        conn = sqlite3.connect(self.db)
        stored = conn.execute('SELECT * FROM events').fetchone()
        conn.close()
        joined = ' '.join(str(v) for v in stored)
        self.assertNotIn('UNION SELECT', joined)
        self.assertNotIn('synthetic-secret', joined)
        page = self.client.get('/incidents?category=A03')
        self.assertIn(b'Web injection pattern', page.data)
        page = self.client.get('/incidents?category=DDoS')
        self.assertIn(b'No incidents match', page.data)

    def test_benign_traffic_no_incident(self):
        api_key = self.make_target()
        for i in range(10):
            self.http(api_key, f'ok{i}', '/search', user='sara',
                      params={'q': 'running shoes'})
        self.assertEqual(self.incidents(), [])

    def test_low_pattern_burst_threshold(self):
        api_key = self.make_target()
        for i in range(detection.LOW_PATTERN_BURST - 1):
            self.http(api_key, f'redir{i}', '/go', params={
                'next': 'https://evil.example/'})
        self.assertEqual(self.incidents(), [])
        self.http(api_key, 'redir-last', '/go', params={
            'next': 'https://evil.example/'})
        rows = self.incidents()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['category'], 'A01')

    def test_scanner_sensitive_paths_and_404_burst(self):
        api_key = self.make_target()
        for i, path in enumerate(['/.env', '/.git/config', '/wp-admin/',
                                  '/phpmyadmin/', '/.aws/credentials',
                                  '/config.php', '/backup.zip',
                                  '/server-status']):
            self.http(api_key, f'scan{i}', path, status=404, user='')
        rows = [r for r in self.incidents() if r['category'] == 'A05']
        self.assertEqual(len(rows), 1)
        self.assertIn('Scanner probing', rows[0]['title'])

    def test_admin_probe_and_idor(self):
        api_key = self.make_target()
        for i in range(detection.ADMIN_PROBE_403):
            self.http(api_key, f'adm{i}', '/admin/users', status=403,
                      user='mallory')
        for i in range(12):
            self.http(api_key, f'idor{i}', f'/orders/{1000 + i}',
                      status=403 if i % 2 else 404)
        titles = self.titles()
        self.assertIn('Admin path probing (403 burst)', titles)
        self.assertIn('Possible IDOR object enumeration', titles)
        cats = {r['title']: r['category'] for r in self.incidents()}
        self.assertEqual(cats['Possible IDOR object enumeration'], 'A01')

    def test_credential_stuffing(self):
        api_key = self.make_target()
        for i in range(24):
            self.ingest(api_key, {'event_id': f'stuff{i}',
                                  'event_type': 'login_failed',
                                  'username': f'user_{i % 12}',
                                  'synthetic': True})
        rows = [r for r in self.incidents()
                if r['title'] == 'Credential stuffing pattern']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['category'], 'A07')

    def test_password_spraying(self):
        api_key = self.make_target()
        for i in range(12):
            self.ingest(api_key, {'event_id': f'spray{i}',
                                  'event_type': 'login_failed',
                                  'username': f'person_{i}',
                                  'synthetic': True})
        self.assertIn('Password spraying pattern', self.titles())

    def test_flood_single_source_and_panel(self):
        api_key = self.make_target()
        with mock.patch.object(detection, 'FLOOD_TARGET_PER_MIN', 60), \
                mock.patch.object(detection, 'FLOOD_IP_PER_MIN', 50):
            for i in range(65):
                self.http(api_key, f'flood{i}', '/sale', user='')
            rows = [r for r in self.incidents()
                    if r['category'] == 'DDoS']
            self.assertEqual(len(rows), 1)  # dedup per 10-min bucket
            self.assertIn('single-source', rows[0]['reasons'])
            data = self.client.get('/api/stats?window=all').get_json()
            self.assertEqual(data['flood']['state'], 'flood')
            self.assertEqual(len(data['owasp']['rows']), 11)
        page = self.client.get('/')
        self.assertIn(b'Attack types we watch for', page.data)
        self.assertIn(b'Flood status', page.data)

    def test_famous_names_with_simple_explanations_no_bare_codes(self):
        api_key = self.make_target()
        self.http(api_key, 'lbl1', '/item', params={
            'id': '1 UNION SELECT password FROM users'})
        for url in ('/', '/incidents', '/events'):
            page = self.client.get(url)
            self.assertEqual(page.status_code, 200, url)
            visible = re.sub(r'<[^>]+>', ' ', page.get_data(as_text=True))
            for code in ('A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07',
                         'A08', 'A09', 'A10'):
                self.assertNotRegex(visible, rf'\b{code}\b', (url, code))
        overview = self.client.get('/').get_data(as_text=True)
        for label in ('Broken Access Control',
                      'someone may have reached data or pages that are not theirs',
                      'Cryptographic Failures',
                      'secrets or data not protected properly',
                      'Injection',
                      'input shaped like a command or query',
                      'Insecure Design',
                      'the feature itself may lack safety checks',
                      'Security Misconfiguration',
                      'settings left open or default, where the logs show it',
                      'Vulnerable and Outdated Components',
                      'old libraries with known flaws',
                      'Identification and Authentication Failures',
                      'login attacks visible in auth logs',
                      'Software and Data Integrity Failures',
                      'integrity verdicts the sender reports',
                      'Security Logging and Monitoring Failures',
                      'sources going silent or erroring',
                      'Server-Side Request Forgery (SSRF)',
                      'requests shaped to make the server call internal addresses',
                      'Denial of Service (DDoS)',
                      'flooding that may stop real users reaching the site',
                      'SQL injection'):
            self.assertIn(label, overview)
        # famous name is the main line, explanation underneath it
        self.assertIn('<strong>Broken Access Control</strong>', overview)
        incidents = self.client.get('/incidents').get_data(as_text=True)
        self.assertIn('Injection', incidents)
        self.assertIn('Denial of Service (DDoS)', incidents)
        # internal filter value still works for compatibility
        self.assertEqual(
            self.client.get('/incidents?category=A03').status_code, 200)

    def test_flood_distributed_via_trusted_proxy(self):
        self.app.config['TRUSTED_PROXIES'] = {'127.0.0.1'}
        api_key = self.make_target()
        with mock.patch.object(detection, 'FLOOD_TARGET_PER_MIN', 60), \
                mock.patch.object(detection, 'FLOOD_IP_PER_MIN', 500):
            for i in range(75):
                ip = f'198.51.100.{i % 25 + 1}'
                self.http(api_key, f'dist{i}', '/sale', user='',
                          headers={'X-Forwarded-For': ip})
            rows = [r for r in self.incidents()
                    if r['category'] == 'DDoS']
            self.assertEqual(len(rows), 1)
            self.assertIn('distributed', rows[0]['reasons'])

    def test_error_flood_and_normal_negative(self):
        api_key = self.make_target()
        for i in range(40):  # normal volume, some errors: no incident
            self.http(api_key, f'norm{i}', '/home', user='sara',
                      status=500 if i % 10 == 0 else 200)
        self.assertEqual(
            [r for r in self.incidents() if r['category'] == 'DDoS'],
            [])
        with mock.patch.object(detection, 'FLOOD_TARGET_PER_MIN',
                               100000), \
                mock.patch.object(detection, 'FLOOD_IP_PER_MIN',
                                  100000), \
                mock.patch.object(detection, 'ERROR_FLOOD_MIN_PER_MIN',
                                  50):
            for i in range(60):
                self.http(api_key, f'err{i}', '/sale', user='',
                          status=503)
            titles = self.titles()
            self.assertIn('Possible error flood (5xx burst)', titles)
            self.assertNotIn('Possible volumetric flood', titles)


for _name in list(vars(DashboardTest)):
    if _name.startswith('test_') and _name not in vars(OwaspAppTest):
        setattr(OwaspAppTest, _name, None)
del DashboardTest


if __name__ == '__main__':
    unittest.main()
