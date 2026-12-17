"""Synthetic Part B service fixtures through the real signed ingest.

Usage:
  SIEM_API_KEY=<from-secret-manager> python scripts/mock_services_sender.py [base]

Sends labelled synthetic log-shaped events for Web frontend, GraphQL,
Database, Object storage, Payment gateway, Text-to-speech and Speech-to-text to OUR dashboard
ingest only. It does not connect to production, any cloud account, a
payment gateway, or any external API. Secrets/card data below are
obviously synthetic strings proving they are dropped before storage.
"""
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.request
import uuid


def send(base, api_key, payload, quiet=False):
    body = json.dumps(payload).encode()
    ts = str(int(time.time()))
    signature = hmac.new(api_key.encode(), ts.encode() + b'.' + body,
                         hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        base.rstrip('/') + '/api/v2/ingest', data=body, method='POST',
        headers={'X-API-Key': api_key, 'X-Timestamp': ts,
                 'X-Signature': signature,
                 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = resp.read().decode()
        if not quiet:
            print(resp.status, data)
        return resp.status


def fixtures(run):
    def ev(suffix, event_type, **kw):
        payload = {'event_id': f'{run}-{suffix}',
                   'event_type': event_type, 'synthetic': True,
                   'username': kw.pop('username', 'test_user')}
        payload.update(kw)
        return payload

    items = [
        # Web frontend (generic events, explicit service)
        ev('next-ok', 'page_view', service='frontend', path='/app',
           http_status=200, username='sara'),
        ev('next-login', 'login_success', service='frontend',
           username='sara'),
        # GraphQL API
        ev('graphql-ok', 'graphql_operation', operation_name='GetProjects',
           operation_type='query', outcome='success', duration_ms=120,
           query_depth=3, variables={'secret': 'synthetic-variable'}),
        ev('graphql-intro', 'graphql_introspection',
           operation_name='IntrospectionQuery', operation_type='query',
           outcome='denied'),
        ev('graphql-depth', 'graphql_operation',
           operation_name='DeepProjects', operation_type='query',
           outcome='success', duration_ms=900, query_depth=14),
        # Database
        ev('pg-ok', 'db_query', db_user='svc_app', table_name='projects',
           rows_returned=25, duration_ms=40),
        ev('pg-grant', 'db_grant', db_user='svc_app',
           table_name='payments'),
        ev('pg-lag', 'db_replication_lag', metric_name='replication_lag_s',
           metric_value=180),
        # Object storage (audit-log-shaped)
        ev('storage-get', 'storage_object_access', operation='GetObject',
           bucket='demo-media', object_key='synthetic/object.mp4',
           bytes_out=2_000_000, outcome='success'),
        ev('storage-public', 'storage_policy_change', operation='PutBucketPolicy',
           bucket='demo-media', outcome='public'),
        # Payment gateway (verdict only; no card data ever)
        ev('pay-ok', 'payment_transaction', outcome='success',
           transaction_id='synthetic-txn-ok', amount_minor=49900),
        ev('pay-sig', 'payment_webhook', outcome='signature_failed',
           transaction_id='synthetic-txn-bad', amount_minor=49900,
           card_number='0000-synthetic-not-a-card'),
        # Text-to-speech API
        ev('el-ok', 'tts_usage', outcome='success',
           metric_name='characters', metric_value=12000),
        ev('el-cost', 'tts_usage', outcome='success',
           metric_name='cost_usd', metric_value=75),
        # Speech-to-text GPU
        ev('rp-ok', 'stt_health', metric_name='gpu_util_pct',
           metric_value=55),
        ev('rp-temp', 'stt_health', metric_name='gpu_temp_c',
           metric_value=91),
        ev('rp-queue', 'stt_health', metric_name='queue_depth',
           metric_value=80),
    ]
    # Bursts: GraphQL permission probing, payment failures, storage deletes,
    # Text-to-speech auth failures, Speech-to-text job failures.
    for i in range(10):
        items.append(ev(f'graphql-denied{i}', 'graphql_permission_denied',
                        operation_name='GetPayments',
                        operation_type='query', outcome='denied',
                        username='mallory'))
    for i in range(10):
        items.append(ev(f'pay-fail{i}', 'payment_transaction',
                        outcome='declined', username='mallory',
                        transaction_id=f'synthetic-txn-fail-{i}',
                        amount_minor=1000))
    for i in range(20):
        items.append(ev(f'storage-del{i}', 'storage_object_access',
                        operation='DeleteObject', bucket='demo-media',
                        object_key=f'synthetic/del-{i}', outcome='success',
                        username='mallory'))
    for i in range(5):
        items.append(ev(f'el-auth{i}', 'tts_api',
                        outcome='auth_failed', username='mallory',
                        api_key='synthetic-not-a-key'))
    for i in range(5):
        items.append(ev(f'rp-job{i}', 'stt_job', outcome='failed',
                        job_id=f'synthetic-job-{i}'))
    return items


def main():
    api_key = os.environ.get('SIEM_API_KEY', '')
    if not api_key:
        print('Set SIEM_API_KEY first (shown once when the target '
              'was created).')
        return 2
    base = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:5000'
    run = uuid.uuid4().hex[:8]
    for payload in fixtures(run):
        send(base, api_key, payload, quiet=True)
    print(f'sent {len(fixtures(run))} synthetic service fixtures '
          '(labelled synthetic)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
