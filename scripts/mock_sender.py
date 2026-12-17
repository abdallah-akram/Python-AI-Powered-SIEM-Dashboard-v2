"""Mock ingest sender (synthetic fixtures only).

Usage: SIEM_API_KEY=<from-secret-manager> python scripts/mock_sender.py [base_url]
Sends a synthetic login-story + honeytoken fixture to /api/v2/ingest.
This is NOT a real-website connector (Part B, deferred).
"""
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.request
import uuid


def send(base, api_key, payload):
    body = json.dumps(payload).encode()
    ts = str(int(time.time()))
    signature = hmac.new(api_key.encode(), ts.encode() + b'.' + body,
                         hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        base.rstrip('/') + '/api/v2/ingest', data=body, method='POST',
        headers={'X-API-Key': api_key, 'X-Timestamp': ts,
                 'X-Signature': signature, 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=5) as resp:
        print(resp.status, resp.read().decode())


def main():
    api_key = os.environ.get('SIEM_API_KEY', '')
    if not api_key:
        print('Set SIEM_API_KEY first (shown once when the target was created).')
        return 2
    base = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:5000'
    run = uuid.uuid4().hex[:8]
    for i in range(5):
        send(base, api_key, {'event_id': f'{run}-f{i}',
                             'event_type': 'login_failed',
                             'username': 'test_user', 'synthetic': True})
    send(base, api_key, {'event_id': f'{run}-ok', 'event_type': 'login_success',
                         'username': 'test_user', 'synthetic': True})
    send(base, api_key, {'event_id': f'{run}-exp', 'event_type': 'data_export',
                         'username': 'test_user', 'synthetic': True})
    send(base, api_key, {'event_id': f'{run}-db',
                         'event_type': 'honeytoken_access',
                         'username': 'test_user', 'db_user': 'svc_app',
                         'table_name': 'honeytoken_records',
                         'rows_returned': 3, 'synthetic': True})
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
