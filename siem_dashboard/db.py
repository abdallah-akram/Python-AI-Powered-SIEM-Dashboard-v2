"""SQLite storage. Parameterized SQL only; no string-built queries."""
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, role TEXT NOT NULL
    CHECK(role IN ('Admin','Analyst','Viewer')),
  created_at TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0,
  session_version INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS targets(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, url TEXT DEFAULT '',
  key_id TEXT UNIQUE NOT NULL, key_salt TEXT NOT NULL, key_hash TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
  last_used_at TEXT);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, event_id TEXT UNIQUE NOT NULL,
  target_id INTEGER NOT NULL REFERENCES targets(id),
  ts TEXT NOT NULL, received_at TEXT NOT NULL,
  username TEXT DEFAULT '', source_ip TEXT DEFAULT '',
  event_type TEXT NOT NULL, outcome TEXT DEFAULT '', http_status INTEGER,
  db_user TEXT DEFAULT '', table_name TEXT DEFAULT '',
  rows_returned INTEGER, query_fingerprint TEXT DEFAULT '',
  duration_ms INTEGER, synthetic INTEGER NOT NULL DEFAULT 0,
  evidence TEXT DEFAULT '',
  http_method TEXT DEFAULT '', path TEXT DEFAULT '',
  path_template TEXT DEFAULT '', param_names TEXT DEFAULT '',
  ua_family TEXT DEFAULT '', referer_host TEXT DEFAULT '',
  bytes_out INTEGER, request_fingerprint TEXT DEFAULT '',
  web_category TEXT DEFAULT '', web_pattern TEXT DEFAULT '',
  web_confidence TEXT DEFAULT '', object_ref_hash TEXT DEFAULT '',
  service TEXT DEFAULT '', service_operation TEXT DEFAULT '',
  operation_type TEXT DEFAULT '', resource_name TEXT DEFAULT '',
  resource_hash TEXT DEFAULT '', metric_name TEXT DEFAULT '',
  metric_value REAL, amount_bucket TEXT DEFAULT '',
  operation_fingerprint TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY, dedup_key TEXT UNIQUE NOT NULL,
  target_id INTEGER REFERENCES targets(id), title TEXT NOT NULL,
  severity TEXT NOT NULL, risk_score INTEGER NOT NULL, reasons TEXT NOT NULL,
  mitre TEXT DEFAULT '', method TEXT NOT NULL DEFAULT 'rule-based',
  username TEXT DEFAULT '', source_ip TEXT DEFAULT '',
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  disposition TEXT NOT NULL DEFAULT 'OPEN'
    CHECK(disposition IN ('OPEN','INVESTIGATING','CONTAINED','FALSE_POSITIVE')),
  synthetic INTEGER NOT NULL DEFAULT 0, category TEXT DEFAULT '',
  service TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS incident_events(
  incident_id INTEGER NOT NULL REFERENCES incidents(id),
  event_id INTEGER NOT NULL REFERENCES events(id),
  PRIMARY KEY(incident_id, event_id));
CREATE TABLE IF NOT EXISTS triage_history(
  id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id),
  analyst TEXT NOT NULL, disposition TEXT NOT NULL, notes TEXT DEFAULT '',
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL,
  detail TEXT DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS counters(
  name TEXT PRIMARY KEY, value INTEGER NOT NULL DEFAULT 0);
INSERT OR IGNORE INTO counters(name,value) VALUES
  ('dropped_events',0),('parse_errors',0),('ingested_events',0);
CREATE TABLE IF NOT EXISTS lab_runs(
  id INTEGER PRIMARY KEY, action TEXT NOT NULL, actor TEXT NOT NULL,
  detail TEXT DEFAULT '', created_at TEXT NOT NULL);
-- Audit log is append-only evidence: block UPDATE/DELETE at the DB layer.
CREATE TRIGGER IF NOT EXISTS audit_log_no_update
  BEFORE UPDATE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
  BEFORE DELETE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA foreign_keys=ON')
    return conn


# Columns added after the first release; applied to existing databases
# in place (backward compatible, no data loss, safe to re-run).
_MIGRATIONS = {
    'users': {
        'disabled': 'INTEGER NOT NULL DEFAULT 0',
        'session_version': 'INTEGER NOT NULL DEFAULT 1',
    },
    'events': {
        'http_method': "TEXT DEFAULT ''", 'path': "TEXT DEFAULT ''",
        'path_template': "TEXT DEFAULT ''",
        'param_names': "TEXT DEFAULT ''", 'ua_family': "TEXT DEFAULT ''",
        'referer_host': "TEXT DEFAULT ''", 'bytes_out': 'INTEGER',
        'request_fingerprint': "TEXT DEFAULT ''",
        'web_category': "TEXT DEFAULT ''",
        'web_pattern': "TEXT DEFAULT ''",
        'web_confidence': "TEXT DEFAULT ''",
        'object_ref_hash': "TEXT DEFAULT ''",
        'service': "TEXT DEFAULT ''",
        'service_operation': "TEXT DEFAULT ''",
        'operation_type': "TEXT DEFAULT ''",
        'resource_name': "TEXT DEFAULT ''",
        'resource_hash': "TEXT DEFAULT ''",
        'metric_name': "TEXT DEFAULT ''", 'metric_value': 'REAL',
        'amount_bucket': "TEXT DEFAULT ''",
        'operation_fingerprint': "TEXT DEFAULT ''",
    },
    'incidents': {'category': "TEXT DEFAULT ''",
                  'service': "TEXT DEFAULT ''"},
}


def init_db(path):
    conn = connect(path)
    try:
        conn.executescript(SCHEMA)
        for table, columns in _MIGRATIONS.items():
            existing = {r['name'] for r in
                        conn.execute(f'PRAGMA table_info({table})')}
            for name, decl in columns.items():
                if name not in existing:
                    conn.execute(
                        f'ALTER TABLE {table} ADD COLUMN {name} {decl}')
        conn.commit()
    finally:
        conn.close()


def audit(conn, actor, action, detail=''):
    conn.execute(
        'INSERT INTO audit_log(actor,action,detail,created_at) VALUES(?,?,?,?)',
        (actor, action, detail[:500], now_iso()))


def bump(conn, name, by=1):
    conn.execute('UPDATE counters SET value=value+? WHERE name=?', (by, name))


def counters(conn):
    return {r['name']: r['value'] for r in conn.execute('SELECT * FROM counters')}
