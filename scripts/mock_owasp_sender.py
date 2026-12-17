"""Synthetic OWASP + flood fixtures through the real signed ingest.

Usage:
  SIEM_API_KEY=<from-secret-manager> python scripts/mock_owasp_sender.py [base_url]
  SIEM_API_KEY=<from-secret-manager> python scripts/mock_owasp_sender.py --flood 320

Every event is labelled synthetic. This sends log-shaped fixtures to
OUR dashboard ingest only; it does not scan or attack any website.
Payloads below are textbook pattern strings used so the classifier
can be verified; raw values are classified transiently server-side
and never stored.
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


def http(run, suffix, path, status=200, user='test_user', params=None,
         method='GET'):
    payload = {'event_id': f'{run}-{suffix}', 'event_type': 'http_request',
               'username': user, 'synthetic': True,
               'http_method': method, 'path': path,
               'http_status': status,
               'user_agent': 'Mozilla/5.0 Chrome/120.0'}
    if params:
        payload['query_params'] = params
    return payload


def main():
    api_key = os.environ.get('SIEM_API_KEY', '')
    if not api_key:
        print('Set SIEM_API_KEY first (shown once when the target '
              'was created).')
        return 2
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    base = args[0] if args else 'http://127.0.0.1:5000'
    flood_n = 0
    if '--flood' in sys.argv:
        idx = sys.argv.index('--flood')
        flood_n = int(sys.argv[idx + 1]) if idx + 1 < len(sys.argv) \
            else 320
    run = uuid.uuid4().hex[:8]

    fixtures = [
        http(run, 'sqli', '/item', params={
            'id': "1 UNION SELECT password FROM users"}),
        http(run, 'xss', '/comment', method='POST', params={
            'text': '<script>alert(1)</script>'}),
        http(run, 'trav', '/files/../../etc/passwd', status=403),
        http(run, 'ssrf', '/fetch', params={
            'url': 'http://169.254.169.254/latest/meta-data/'}),
        http(run, 'cmdi', '/ping', params={'host': '127.0.0.1; id'}),
        http(run, 'benign', '/search', user='sara',
             params={'q': 'running shoes'}),
    ]
    # scanner probing: sensitive paths + 404s
    for i, path in enumerate(['/.env', '/.git/config', '/wp-admin/',
                              '/phpmyadmin/', '/.aws/credentials',
                              '/config.php', '/backup.zip',
                              '/server-status']):
        fixtures.append(http(run, f'scan{i}', path, status=404,
                             user=''))
    # IDOR enumeration: distinct objects, denied mix
    for i in range(12):
        fixtures.append(http(run, f'idor{i}', f'/orders/{1000 + i}',
                             status=403 if i % 2 else 404))
    # credential stuffing: many users failing from one source
    for i in range(24):
        fixtures.append({'event_id': f'{run}-stuff{i}',
                         'event_type': 'login_failed',
                         'username': f'user_{i % 12}',
                         'synthetic': True})
    for payload in fixtures:
        send(base, api_key, payload)

    if flood_n:
        print(f'sending {flood_n} synthetic flood events...')
        for i in range(flood_n):
            send(base, api_key,
                 http(run, f'flood{i}', '/sale', user='',
                      status=503 if i % 2 else 200),
                 quiet=True)
        print('flood fixtures sent (labelled synthetic)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
