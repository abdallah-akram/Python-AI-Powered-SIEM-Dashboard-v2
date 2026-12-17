"""Synthetic Part B service fixtures through the real signed ingest.

Usage:
  SIEM_API_KEY=<from-secret-manager> python scripts/mock_services_sender.py [base]

Sends labelled synthetic log-shaped events for Next.js, Hasura,
PostgreSQL, AWS S3, Paymob, ElevenLabs and RunPod to OUR dashboard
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
        # Next.js frontend (generic events, explicit service)
        ev('next-ok', 'page_view', service='nextjs', path='/studio',
           http_status=200, username='sara'),
        ev('next-login', 'login_success', service='nextjs',
           username='sara'),
        # Hasura GraphQL
        ev('hasura-ok', 'hasura_operation', operation_name='GetProjects',
           operation_type='query', outcome='success', duration_ms=120,
           query_depth=3, variables={'secret': 'synthetic-variable'}),
        ev('hasura-intro', 'hasura_introspection',
           operation_name='IntrospectionQuery', operation_type='query',
           outcome='denied'),
        ev('hasura-depth', 'hasura_operation',
           operation_name='DeepProjects', operation_type='query',
           outcome='success', duration_ms=900, query_depth=14),
        # PostgreSQL
        ev('pg-ok', 'db_query', db_user='svc_app', table_name='projects',
           rows_returned=25, duration_ms=40),
        ev('pg-grant', 'db_grant', db_user='svc_app',
           table_name='payments'),
        ev('pg-lag', 'db_replication_lag', metric_name='replication_lag_s',
           metric_value=180),
        # AWS S3 (CloudTrail-shaped)
        ev('s3-get', 's3_object_access', operation='GetObject',
           bucket='studio-media', object_key='synthetic/object.mp4',
           bytes_out=2_000_000, outcome='success'),
        ev('s3-public', 's3_policy_change', operation='PutBucketPolicy',
           bucket='studio-media', outcome='public'),
        # Paymob (verdict only; no card data ever)
        ev('pay-ok', 'paymob_payment', outcome='success',
           transaction_id='synthetic-txn-ok', amount_minor=49900),
        ev('pay-sig', 'paymob_webhook', outcome='signature_failed',
           transaction_id='synthetic-txn-bad', amount_minor=49900,
           card_number='0000-synthetic-not-a-card'),
        # ElevenLabs TTS
        ev('el-ok', 'elevenlabs_usage', outcome='success',
           metric_name='characters', metric_value=12000),
        ev('el-cost', 'elevenlabs_usage', outcome='success',
           metric_name='cost_usd', metric_value=75),
        # RunPod GPU STT
        ev('rp-ok', 'runpod_health', metric_name='gpu_util_pct',
           metric_value=55),
        ev('rp-temp', 'runpod_health', metric_name='gpu_temp_c',
           metric_value=91),
        ev('rp-queue', 'runpod_health', metric_name='queue_depth',
           metric_value=80),
    ]
    # Bursts: Hasura permission probing, Paymob failures, S3 deletes,
    # ElevenLabs auth failures, RunPod job failures.
    for i in range(10):
        items.append(ev(f'hasura-denied{i}', 'hasura_permission_denied',
                        operation_name='GetPayments',
                        operation_type='query', outcome='denied',
                        username='mallory'))
    for i in range(10):
        items.append(ev(f'pay-fail{i}', 'paymob_payment',
                        outcome='declined', username='mallory',
                        transaction_id=f'synthetic-txn-fail-{i}',
                        amount_minor=1000))
    for i in range(20):
        items.append(ev(f's3-del{i}', 's3_object_access',
                        operation='DeleteObject', bucket='studio-media',
                        object_key=f'synthetic/del-{i}', outcome='success',
                        username='mallory'))
    for i in range(5):
        items.append(ev(f'el-auth{i}', 'elevenlabs_api',
                        outcome='auth_failed', username='mallory',
                        api_key='synthetic-not-a-key'))
    for i in range(5):
        items.append(ev(f'rp-job{i}', 'runpod_job', outcome='failed',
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
