"""Signed SIEM ingest client (stdlib only).

Reads SIEM_BASE_URL and SIEM_API_KEY from the environment only.
No secrets are hardcoded, printed, or logged.

Usage as a library:
    from api_client import send_event
    send_event({"event_id": "evt-1", "event_type": "login_failed"})

Usage as a CLI (sends one synthetic demo event):
    SIEM_BASE_URL=https://siem.example.com SIEM_API_KEY=<from-secret-manager> \
        python scripts/api_client.py
"""
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone


def sign(api_key, timestamp, body):
    """HMAC-SHA256 hex signature over timestamp + '.' + body."""
    return hmac.new(api_key.encode(),
                    str(timestamp).encode() + b'.' + body,
                    hashlib.sha256).hexdigest()


def build_request(base_url, api_key, event, timestamp=None):
    """Build the signed urllib Request for one event (testable)."""
    body = json.dumps(event, separators=(',', ':')).encode('utf-8')
    ts = int(timestamp if timestamp is not None else time.time())
    url = base_url.rstrip('/') + '/api/v2/ingest'
    return urllib.request.Request(url, data=body, method='POST', headers={
        'Content-Type': 'application/json',
        'X-API-Key': api_key,
        'X-Timestamp': str(ts),
        'X-Signature': sign(api_key, ts, body),
    })


_LOCAL_HOSTS = frozenset({'127.0.0.1', 'localhost', '::1'})


def validate_base_url(base_url):
    """HTTPS required, except exact loopback hosts over http.

    The host is parsed properly (urllib.parse), so lookalikes
    such as https://localhost.evil.example, http://127.0.0.1.evil
    or a localhost string hiding in the path/query/userinfo do
    not pass. Returns the URL unchanged; raises RuntimeError."""
    parsed = urllib.parse.urlsplit(str(base_url or ''))
    host = (parsed.hostname or '').lower()
    if parsed.scheme == 'https' and host:
        return base_url
    if parsed.scheme == 'http' and host in _LOCAL_HOSTS:
        return base_url
    raise RuntimeError(
        'SIEM_BASE_URL must be HTTPS (http is allowed only for '
        'exact loopback hosts 127.0.0.1/localhost/::1)')


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never follow redirects with the API key attached: a 3xx
    from a compromised/misconfigured endpoint must not forward
    X-API-Key/X-Signature to another origin. The redirect
    response itself is returned so the caller sees the status."""

    def redirect_request(self, req, fp, code, msg, headers,
                         newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def send_event(event, base_url=None, api_key=None, timeout=10):
    """Send one event; return (status_code, parsed_json_or_text)."""
    base_url = base_url or os.environ.get('SIEM_BASE_URL', '')
    api_key = api_key or os.environ.get('SIEM_API_KEY', '')
    if not base_url or not api_key:
        raise RuntimeError(
            'SIEM_BASE_URL and SIEM_API_KEY must be set in the environment')
    validate_base_url(base_url)
    req = build_request(base_url, api_key, event)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode('utf-8', 'replace')
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, raw


def main():
    event = {
        'event_id': 'demo-' + uuid.uuid4().hex,
        'event_type': 'login_failed',
        'username': 'test_user',
        'outcome': 'failed',
        'synthetic': True,
        'timestamp': datetime.now(timezone.utc).isoformat(),
    }
    status, payload = send_event(event)
    print(status, payload)


if __name__ == '__main__':
    main()
