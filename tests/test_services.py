"""Part B service adapter tests. Synthetic fixtures only.

Nothing here connects to production, AWS, Paymob, ElevenLabs, RunPod,
Hasura or PostgreSQL. Events are log-shaped fixtures sent to our own
signed ingest, exactly like scripts/mock_services_sender.py.
"""
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from siem_dashboard import db as dbmod, detection, services  # noqa: E402
from tests.test_dashboard import DashboardTest  # noqa: E402


class NormalizeTest(unittest.TestCase):
    def test_hasura_variables_and_secrets_dropped(self):
        svc = services.normalize_service({
            'event_type': 'hasura_operation', 'operation_name': 'GetX',
            'operation_type': 'query', 'query_depth': 12,
            'variables': {'password': 'synthetic-variable-secret'},
            'admin_secret': 'synthetic-admin-secret',
            'query': 'query { users { password } }'})
        self.assertEqual(svc['service'], 'hasura')
        self.assertEqual(svc['metric_name'], 'query_depth')
        joined = ' '.join(str(v) for v in svc.values())
        self.assertNotIn('synthetic-variable-secret', joined)
        self.assertNotIn('synthetic-admin-secret', joined)
        self.assertNotIn('password', joined)

    def test_paymob_amount_bucketed_and_id_hashed(self):
        svc = services.normalize_service({
            'event_type': 'paymob_payment', 'outcome': 'success',
            'transaction_id': 'synthetic-txn-123', 'amount_minor': 49900,
            'card_number': '0000-synthetic'})
        self.assertEqual(svc['amount_bucket'], '100_to_1k')
        self.assertTrue(svc['resource_hash'])
        self.assertNotIn('synthetic-txn-123', str(svc.values()))
        self.assertNotIn('49900', str(svc.values()))

    def test_service_inference_and_migration(self):
        self.assertEqual(services.infer_service(
            {'event_type': 'db_grant'}), 'postgresql')
        self.assertEqual(services.infer_service(
            {'event_type': 'login_failed'}), 'nextjs')
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'old.db')
            conn = sqlite3.connect(path)
            conn.executescript(
                'CREATE TABLE events(id INTEGER PRIMARY KEY,'
                ' event_id TEXT, evidence TEXT);'
                'CREATE TABLE incidents(id INTEGER PRIMARY KEY,'
                ' title TEXT, category TEXT);')
            conn.commit(); conn.close()
            dbmod.init_db(path); dbmod.init_db(path)
            conn = sqlite3.connect(path)
            event_cols = {r[1] for r in
                          conn.execute('PRAGMA table_info(events)')}
            incident_cols = {r[1] for r in
                             conn.execute('PRAGMA table_info(incidents)')}
            conn.close()
            self.assertTrue({'service', 'metric_value', 'amount_bucket',
                             'resource_hash'} <= event_cols)
            self.assertIn('service', incident_cols)


class ServiceAppTest(DashboardTest):
    def send(self, key, suffix, event_type, **kw):
        payload = {'event_id': suffix, 'event_type': event_type,
                   'username': kw.pop('username', 'test_user'),
                   'synthetic': True}
        payload.update(kw)
        resp = self.ingest(key, payload)
        self.assertEqual(resp.status_code, 202, resp.data)
        return resp

    def incidents(self, service=None):
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        rows = [dict(r) for r in conn.execute(
            'SELECT * FROM incidents ORDER BY id')]
        conn.close()
        return [r for r in rows if service is None
                or r['service'] == service]

    def titles(self, service=None):
        return [r['title'] for r in self.incidents(service)]

    def test_benign_service_events_no_incident_and_panel_states(self):
        api_key = self.make_target()
        self.send(api_key, 'n1', 'page_view', service='nextjs',
                  path='/studio', http_status=200, username='sara')
        self.send(api_key, 'h1', 'hasura_operation',
                  operation_name='GetProjects', operation_type='query',
                  outcome='success', duration_ms=100, query_depth=3)
        self.send(api_key, 'p1', 'paymob_payment', outcome='success',
                  transaction_id='synthetic-ok', amount_minor=1000)
        self.send(api_key, 's1', 's3_object_access',
                  operation='GetObject', bucket='studio-media',
                  object_key='synthetic/a.mp4', bytes_out=1000,
                  outcome='success')
        self.send(api_key, 'e1', 'elevenlabs_usage', outcome='success',
                  metric_name='characters', metric_value=100)
        self.send(api_key, 'r1', 'runpod_health',
                  metric_name='gpu_util_pct', metric_value=40)
        self.assertEqual(self.incidents(), [])
        page = self.client.get('/?window=all')
        self.assertIn(b'Studio services', page.data)
        self.assertIn(b'Hasura GraphQL', page.data)
        self.assertIn(b'NO_LOG_SOURCE', page.data)  # PostgreSQL silent
        stats = self.client.get('/api/stats?window=all').get_json()
        states = {r['key']: r['state']
                  for r in stats['services']['rows']}
        self.assertEqual(states['hasura'], 'Connected')
        self.assertEqual(states['postgresql'], 'NO_LOG_SOURCE')

    def test_hasura_rules(self):
        api_key = self.make_target()
        self.send(api_key, 'intro', 'hasura_introspection',
                  operation_name='IntrospectionQuery',
                  operation_type='query', outcome='denied',
                  variables={'x': 'synthetic-variable-secret'})
        self.send(api_key, 'admin', 'hasura_admin_event',
                  operation='role_change', outcome='success')
        self.send(api_key, 'depth', 'hasura_operation',
                  operation_name='Deep', operation_type='query',
                  outcome='success', query_depth=detection.HASURA_MAX_DEPTH)
        for i in range(detection.HASURA_DENIED_BURST):
            self.send(api_key, f'denied{i}', 'hasura_permission_denied',
                      operation_name='GetPayments',
                      operation_type='query', outcome='denied',
                      username='mallory')
        titles = self.titles('hasura')
        self.assertIn('Hasura GraphQL introspection attempt', titles)
        self.assertIn('Hasura admin or role escalation event', titles)
        self.assertIn('Hasura query depth anomaly', titles)
        self.assertIn('Hasura permission denied burst', titles)
        conn = sqlite3.connect(self.db)
        joined = ' '.join(str(v) for row in
                          conn.execute('SELECT * FROM events')
                          for v in row)
        conn.close()
        self.assertNotIn('synthetic-variable-secret', joined)
        page = self.client.get('/incidents?service=hasura')
        self.assertIn(b'Hasura GraphQL introspection', page.data)
        page = self.client.get('/incidents?service=paymob')
        self.assertIn(b'No incidents match', page.data)

    def test_postgres_rules(self):
        api_key = self.make_target()
        for i in range(detection.PG_CONN_FAIL_BURST):
            self.send(api_key, f'conn{i}', 'db_connection_failed',
                      db_user='svc_app', outcome='failed')
        self.send(api_key, 'slow', 'db_long_query', db_user='svc_app',
                  table_name='projects',
                  duration_ms=detection.PG_LONG_QUERY_MS)
        self.send(api_key, 'lag', 'db_replication_lag',
                  metric_name='replication_lag_s',
                  metric_value=detection.PG_REPLICATION_LAG_S)
        titles = self.titles('postgresql')
        self.assertIn('PostgreSQL connection failure burst', titles)
        self.assertIn('PostgreSQL long-running query', titles)
        self.assertIn('PostgreSQL replication lag', titles)

    def test_paymob_rules_and_no_card_storage(self):
        api_key = self.make_target()
        self.send(api_key, 'sig', 'paymob_webhook',
                  outcome='signature_failed',
                  transaction_id='synthetic-bad', amount_minor=1000,
                  card_number='0000-synthetic-not-a-card')
        for i in range(detection.PAYMOB_FAILURE_BURST):
            self.send(api_key, f'fail{i}', 'paymob_payment',
                      outcome='declined', username='mallory',
                      transaction_id=f'synthetic-fail-{i}',
                      amount_minor=1000)
        for i in range(detection.PAYMOB_DUPLICATE_WEBHOOKS):
            self.send(api_key, f'dup{i}', 'paymob_webhook',
                      outcome='duplicate',
                      transaction_id='synthetic-dup', amount_minor=1000)
        titles = self.titles('paymob')
        self.assertIn('Paymob webhook signature verification failed',
                      titles)
        self.assertIn('Paymob payment failure burst', titles)
        self.assertIn('Paymob duplicate webhook burst', titles)
        conn = sqlite3.connect(self.db)
        joined = ' '.join(str(v) for row in
                          conn.execute('SELECT * FROM events')
                          for v in row)
        conn.close()
        self.assertNotIn('0000-synthetic-not-a-card', joined)
        self.assertNotIn('synthetic-bad', joined)

    def test_s3_rules(self):
        api_key = self.make_target()
        self.send(api_key, 'pub', 's3_policy_change',
                  operation='PutBucketPolicy', bucket='studio-media',
                  outcome='public')
        for i in range(detection.S3_DELETE_BURST):
            self.send(api_key, f'del{i}', 's3_object_access',
                      operation='DeleteObject', bucket='studio-media',
                      object_key=f'synthetic/del-{i}', outcome='success',
                      username='mallory')
        self.send(api_key, 'egress', 's3_object_access',
                  operation='GetObject', bucket='studio-media',
                  object_key='synthetic/big.mp4',
                  bytes_out=detection.S3_EGRESS_BYTES_10M,
                  outcome='success')
        titles = self.titles('s3')
        self.assertIn('S3 bucket made public', titles)
        self.assertIn('S3 delete burst', titles)
        self.assertIn('S3 large download egress', titles)

    def test_elevenlabs_and_runpod_rules(self):
        api_key = self.make_target()
        for i in range(detection.ELEVENLABS_AUTH_BURST):
            self.send(api_key, f'elauth{i}', 'elevenlabs_api',
                      outcome='auth_failed', username='mallory',
                      api_key='synthetic-not-a-key')
        self.send(api_key, 'elcost', 'elevenlabs_usage',
                  outcome='success', metric_name='cost_usd',
                  metric_value=detection.ELEVENLABS_COST_USD)
        for i in range(detection.RUNPOD_JOB_FAIL_BURST):
            self.send(api_key, f'rpjob{i}', 'runpod_job',
                      outcome='failed', job_id=f'synthetic-job-{i}')
        self.send(api_key, 'rptemp', 'runpod_health',
                  metric_name='gpu_temp_c',
                  metric_value=detection.RUNPOD_GPU_TEMP_C)
        self.send(api_key, 'rpqueue', 'runpod_health',
                  metric_name='queue_depth',
                  metric_value=detection.RUNPOD_QUEUE_DEPTH)
        self.assertIn('ElevenLabs API auth failure burst',
                      self.titles('elevenlabs'))
        self.assertIn('ElevenLabs usage cost spike',
                      self.titles('elevenlabs'))
        self.assertIn('RunPod STT job failure burst',
                      self.titles('runpod'))
        self.assertIn('RunPod GPU temperature high',
                      self.titles('runpod'))
        self.assertIn('RunPod STT queue depth high',
                      self.titles('runpod'))
        conn = sqlite3.connect(self.db)
        joined = ' '.join(str(v) for row in
                          conn.execute('SELECT * FROM events')
                          for v in row)
        conn.close()
        self.assertNotIn('synthetic-not-a-key', joined)


if __name__ == '__main__':
    unittest.main()
