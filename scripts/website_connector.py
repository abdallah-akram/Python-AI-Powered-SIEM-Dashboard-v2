"""Real-website connector template for the SIEM dashboard (stdlib only).

Run this pattern inside/next to the monitored website backend, never in
browser JavaScript. It provides:
  * a persistent JSONL spool (events survive connector/dashboard restarts)
  * stable event_id values (retries are idempotent on the dashboard)
  * signed HTTPS delivery via scripts/api_client.py
  * retry with capped exponential backoff; permanent 4xx goes to a
    dead-letter file instead of looping forever
  * connector_heartbeat events so target health can show Connected/LOST

Environment only (secret manager / env file outside Git):
  SIEM_BASE_URL=https://siem.example.com
  SIEM_API_KEY=<from-secret-manager>          # from dashboard Targets, shown once
  SIEM_CONNECTOR_SPOOL=/var/lib/siem-connector/spool.jsonl

Never enqueue passwords, tokens, cookies, GraphQL variables, raw SQL,
card data, audio, or other secrets. Send only the documented fields.
"""
import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

try:
    from api_client import send_event
except ImportError:  # imported as scripts.website_connector in tests
    from scripts.api_client import send_event


class WebsiteConnector:
    def __init__(self, spool_path=None, sender=send_event,
                 max_backoff=300):
        self.spool = Path(spool_path or os.environ.get(
            'SIEM_CONNECTOR_SPOOL', 'connector-spool/spool.jsonl'))
        self.dead_letter = self.spool.with_suffix('.dead.jsonl')
        self.sender = sender
        self.max_backoff = max_backoff
        self._lock = threading.Lock()
        self.spool.parent.mkdir(parents=True, exist_ok=True)

    def enqueue(self, event):
        """Persist one event before delivery. Returns its stable event_id."""
        event = dict(event)
        event.setdefault('event_id', 'evt-' + uuid.uuid4().hex)
        event.setdefault('timestamp',
                         datetime.now(timezone.utc).isoformat())
        line = json.dumps(event, separators=(',', ':')) + '\n'
        if len(line.encode('utf-8')) > 60 * 1024:
            raise ValueError('event too large for the 64KB ingest limit')
        with self._lock:
            with self.spool.open('a', encoding='utf-8') as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
        return event['event_id']

    def heartbeat(self):
        return self.enqueue({'event_type': 'connector_heartbeat',
                             'outcome': 'ok'})

    def _read_spool(self):
        if not self.spool.exists():
            return []
        events = []
        for line in self.spool.read_text(encoding='utf-8').splitlines():
            if line.strip():
                events.append(json.loads(line))
        return events

    def _write_spool(self, events):
        tmp = self.spool.with_suffix('.tmp')
        tmp.write_text(''.join(json.dumps(e, separators=(',', ':')) + '\n'
                               for e in events), encoding='utf-8')
        tmp.replace(self.spool)

    def flush_once(self):
        """Try each spooled event once. Returns (sent, kept, dead)."""
        with self._lock:
            events = self._read_spool()
            kept, sent, dead = [], 0, 0
            for event in events:
                try:
                    status, _payload = self.sender(event)
                except Exception:
                    kept.append(event)  # network down: retry later
                    continue
                if status in (200, 202):  # accepted or idempotent duplicate
                    sent += 1
                elif status == 429 or status >= 500:
                    kept.append(event)  # transient: retry with backoff
                else:  # permanent 4xx: do not loop forever
                    dead += 1
                    with self.dead_letter.open('a', encoding='utf-8') as fh:
                        fh.write(json.dumps(event) + '\n')
            self._write_spool(kept)
            return sent, len(kept), dead

    def run_forever(self, heartbeat_seconds=60, poll_seconds=5):
        """Heartbeat + flush loop for a small systemd/Docker sidecar."""
        backoff = poll_seconds
        next_heartbeat = 0.0
        while True:
            now = time.monotonic()
            if now >= next_heartbeat:
                self.heartbeat()
                next_heartbeat = now + heartbeat_seconds
            _sent, kept, _dead = self.flush_once()
            if kept:
                time.sleep(backoff)
                backoff = min(self.max_backoff, backoff * 2)
            else:
                backoff = poll_seconds
                time.sleep(poll_seconds)


def main():
    connector = WebsiteConnector()
    connector.heartbeat()
    sent, kept, dead = connector.flush_once()
    print(f'connector check: sent={sent} queued={kept} dead_letter={dead}')
    return 0 if kept == 0 and dead == 0 else 1


if __name__ == '__main__':
    raise SystemExit(main())
