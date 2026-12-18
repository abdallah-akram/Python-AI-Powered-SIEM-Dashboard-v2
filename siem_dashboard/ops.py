"""Retention, backup/restore and operational hardening (Phase 9).

Backup uses SQLite's online backup API (safe while the app runs).
Restore refuses to overwrite a live database unless explicitly told,
and verifies integrity before reporting success. Scheduled backups,
rotation, encryption, off-box upload, verification drills, batched
retention, status collection and graceful shutdown live in the
Phase 9 section at the bottom of this module.
"""
import os
import sqlite3
from datetime import datetime, timedelta, timezone


def purge_expired(conn, retention_days, now=None):
    """Delete events/incidents older than retention. Returns counts.

    Audit log rows are never purged here; they are append-only evidence.
    """
    if retention_days is None or int(retention_days) <= 0:
        return {'events': 0, 'incidents': 0, 'enabled': False}
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=int(retention_days))).isoformat(
        timespec='seconds')
    # Phase 5 risk points reference incidents; expired points go
    # first so the foreign key cannot block the incident purge
    # (table may not exist in a pre-Phase-5 database).
    if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='risk_events'").fetchone():
        conn.execute(
            'DELETE FROM risk_events WHERE ts < ? OR incident_id IN '
            '(SELECT id FROM incidents WHERE last_seen < ?)',
            (cutoff, cutoff))
    # Phase 7: case notes are append-only evidence (DB triggers
    # forbid deleting them), so incidents carrying notes are
    # retained by purge, like the audit log; links to purged
    # incidents are removed with them.
    noted = set()
    if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='incident_notes'").fetchone():
        noted = {r[0] for r in conn.execute(
            'SELECT DISTINCT incident_id FROM incident_notes')}
    old_incidents = [r[0] for r in conn.execute(
        'SELECT id FROM incidents WHERE last_seen < ?', (cutoff,))
        if r[0] not in noted]
    retained_noted = len(noted & {r[0] for r in conn.execute(
        'SELECT id FROM incidents WHERE last_seen < ?', (cutoff,))})
    for incident_id in old_incidents:
        conn.execute('DELETE FROM incident_events WHERE incident_id=?',
                     (incident_id,))
        conn.execute('DELETE FROM triage_history WHERE incident_id=?',
                     (incident_id,))
        if conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='incident_links'").fetchone():
            conn.execute(
                'DELETE FROM incident_links WHERE incident_id=? '
                'OR linked_incident_id=?',
                (incident_id, incident_id))
        conn.execute('DELETE FROM incidents WHERE id=?',
                     (incident_id,))

    class _Purged:
        rowcount = len(old_incidents)
    cur_i = _Purged()
    conn.execute(
        'DELETE FROM incident_events WHERE event_id IN '
        '(SELECT id FROM events WHERE received_at < ?)', (cutoff,))
    # Shadow rule hits reference events; drop expired ones first so
    # the foreign key cannot block the event purge (table may not
    # exist in a pre-Phase-1 database).
    if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='rule_hits'").fetchone():
        conn.execute(
            'DELETE FROM rule_hits WHERE last_seen < ? OR event_id IN '
            '(SELECT id FROM events WHERE received_at < ?)',
            (cutoff, cutoff))
    if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='detection_queue'").fetchone():
        conn.execute(
            'DELETE FROM detection_queue WHERE event_row_id IN '
            '(SELECT id FROM events WHERE received_at < ?)',
            (cutoff,))
    cur_e = conn.execute('DELETE FROM events WHERE received_at < ?',
                         (cutoff,))
    # Phase 4 privacy retention: expired enrichment cache /
    # reputation verdicts and expired allowlist entries do not
    # outlive their purpose (tables may not exist pre-Phase-4).
    expired = {}
    for table in ('ip_enrichment', 'ip_reputation', 'geo_allowlist'):
        if conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                'AND name=?', (table,)).fetchone():
            cur = conn.execute(
                f'DELETE FROM {table} WHERE expires_at < ?',
                (now.isoformat(timespec='seconds'),))
            expired[table] = cur.rowcount
    conn.commit()
    return {'events': cur_e.rowcount, 'incidents': cur_i.rowcount,
            'retained_noted_incidents': retained_noted,
            'enabled': True, 'cutoff': cutoff,
            'expired_enrichment': expired}


def backup_db(db_path, backup_path):
    if not os.path.exists(db_path):
        raise FileNotFoundError(
            f'database {db_path!r} does not exist; nothing to back up')
    os.makedirs(os.path.dirname(os.path.abspath(backup_path)),
                exist_ok=True)
    src = sqlite3.connect(db_path)
    try:
        dst = sqlite3.connect(backup_path)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    conn = sqlite3.connect(backup_path)
    try:
        check = conn.execute('PRAGMA integrity_check').fetchone()[0]
    finally:
        conn.close()
    if check != 'ok':
        raise RuntimeError(f'backup integrity check failed: {check}')
    return backup_path


def _db_has_data(path):
    """True if `path` is a database holding real state (users,
    targets or events). An empty file or a freshly initialised
    database with no rows yet counts as empty; anything unreadable
    counts as data, so restore never clobbers an unknown file."""
    try:
        conn = sqlite3.connect(path)
        try:
            tables = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            for table in ('users', 'targets', 'events'):
                if table in tables and conn.execute(
                        f'SELECT COUNT(*) FROM {table}').fetchone()[0]:
                    return True
            return False
        finally:
            conn.close()
    except sqlite3.Error:
        return True


def restore_db(backup_path, db_path, overwrite=False,
               encryption_key=None):
    """Restore a backup over `db_path` (stop the app first).

    Refuses to overwrite a database that holds real state unless
    overwrite=True; restoring into a missing/empty database (the
    fresh-redeploy case) needs no flag. An overwrite first takes a
    safety copy next to the destination under backups/. Encrypted
    backups (``.db.enc``, Phase 9) are decrypted to a temporary
    file first with ``encryption_key`` or the
    SIEM_BACKUP_ENCRYPTION_KEY environment variable."""
    if not os.path.exists(backup_path):
        raise FileNotFoundError(f'backup {backup_path!r} does not exist')
    if backup_path.endswith('.enc'):
        key = encryption_key if encryption_key is not None else \
            os.environ.get('SIEM_BACKUP_ENCRYPTION_KEY', '')
        tmp_plain = _decrypt_to_temp(backup_path, key or '')
        try:
            return restore_db(tmp_plain, db_path, overwrite)
        finally:
            _remove_quietly(tmp_plain)
    dest_has_data = os.path.exists(db_path) and _db_has_data(db_path)
    if dest_has_data and not overwrite:
        raise FileExistsError(
            'destination database holds existing data; pass '
            'overwrite=True (app stopped) to replace it')
    src = sqlite3.connect(backup_path)
    try:
        check = src.execute('PRAGMA integrity_check').fetchone()[0]
        if check != 'ok':
            raise RuntimeError(f'backup integrity check failed: {check}')
        tables = {r[0] for r in src.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if 'events' not in tables or 'users' not in tables:
            raise RuntimeError(
                'backup does not look like a SIEM dashboard database')
        os.makedirs(os.path.dirname(os.path.abspath(db_path)),
                    exist_ok=True)
        if dest_has_data:
            stamp = datetime.now(timezone.utc).strftime(
                '%Y%m%dT%H%M%SZ')
            safety = os.path.join(
                os.path.dirname(os.path.abspath(db_path)), 'backups',
                f'pre-restore-{stamp}.db')
            backup_db(db_path, safety)
        dst = sqlite3.connect(db_path)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    conn = sqlite3.connect(db_path)
    try:
        check = conn.execute('PRAGMA integrity_check').fetchone()[0]
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()
    if check != 'ok' or 'events' not in tables:
        raise RuntimeError('restored database failed verification')
    return db_path


# =====================================================================
# v3 Phase 9: operational hardening.
#
# Scheduled backups with daily/weekly rotation, optional Fernet
# encryption and optional off-box upload to S3-compatible object
# storage, backup verification (restore drill), batched retention
# with optional archive export, Admin status collection and the
# graceful-shutdown drain/checkpoint. The lease-guarded scheduler
# thread lives in scheduler.py; everything here is callable
# directly (CLI, tests) without a thread.
#
# Safety rules: backups always use SQLite's online backup API
# (never a file copy of a live database); rotation only ever
# touches scheduled ``siem-auto-*`` files, never pre-migration /
# pre-restore / manual backups, and never the last remaining
# scheduled backup; audit rows are never deleted by retention;
# secrets (encryption key, off-box credentials) are read from the
# environment/config only and never stored, logged or returned.
# =====================================================================
import gzip
import hashlib
import json
import re
import shutil
import tempfile
import threading
from typing import Callable, Optional

from . import db as dbmod, secretbox

CONFIG_KEYS = (
    'DATA_DIR', 'DB_PATH', 'TESTING', 'RETENTION_DAYS',
    'MODEL_PATH', 'AI_MODEL_PATH',
    'SIEM_BACKUP_ENABLED', 'SIEM_BACKUP_HOUR', 'SIEM_BACKUP_DIR',
    'SIEM_BACKUP_DAILY_KEEP', 'SIEM_BACKUP_WEEKLY_KEEP',
    'SIEM_BACKUP_ENCRYPTION_KEY',
    'SIEM_BACKUP_S3_ENDPOINT', 'SIEM_BACKUP_S3_BUCKET',
    'SIEM_BACKUP_S3_ACCESS_KEY', 'SIEM_BACKUP_S3_SECRET_KEY',
    'SIEM_BACKUP_S3_REGION', 'SIEM_BACKUP_S3_PREFIX',
    'SIEM_BACKUP_ALLOW_HTTP', 'SIEM_BACKUP_ALLOW_PLAINTEXT_OFFBOX',
    'SIEM_ARCHIVE_DIR', 'SIEM_RETENTION_EVENTS_DAYS',
    'SIEM_RETENTION_INCIDENTS_DAYS', 'SIEM_RETENTION_RULE_HITS_DAYS',
    'SIEM_RETENTION_RISK_EVENTS_DAYS',
    'SIEM_RETENTION_NOTIFICATION_LOG_DAYS',
    'SIEM_RETENTION_IP_CACHE_DAYS', 'SIEM_RETENTION_BATCH_SIZE',
    'SIEM_OPS_SCHEDULER', 'SIEM_OPS_POLL_SECONDS',
    'SIEM_SHUTDOWN_DRAIN_SECONDS', 'SIEM_DISK_WARN_PCT',
    'SIEM_DISK_CRIT_PCT', 'SIEM_BACKUP_VERIFY_MAX_AGE_DAYS',
)

SCHEDULED_PREFIX = 'siem-auto-'
ENCRYPTED_SUFFIX = '.enc'
_META_SUFFIX = '.meta.json'
_SCHEDULED_RE = re.compile(
    r'^siem-auto-(\d{8})T(\d{6})Z\.db(\.enc)?$')


class OpsError(ValueError):
    """Operator-facing ops error (contains no secrets)."""


def _truthy(value, default=False):
    if value is None or value == '':
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def resolve_config(overrides: Optional[dict] = None) -> dict:
    """Effective ops config: explicit overrides (app config keys),
    then ``SIEM_*`` environment, then safe defaults.

    Scheduled backups default ON: the backup directory under the
    data dir already exists for pre-migration snapshots, a daily
    backup is the difference between a bad redeploy and data loss,
    and rotation bounds disk use (7 daily + 4 weekly). Set
    ``SIEM_BACKUP_ENABLED=0`` to opt out. ``SIEM_BACKUP_HOUR`` is
    read in the server's local time (the container/host timezone);
    backup file names themselves are UTC stamps."""
    overrides = overrides or {}

    def pick(key, default=''):
        value = overrides.get(key)
        if value not in (None, ''):
            return value
        env = os.environ.get(key)
        return env if env not in (None, '') else default

    def pick_int(key, default, minimum=None, maximum=None):
        try:
            value = int(pick(key, default))
        except (TypeError, ValueError):
            value = default
        if minimum is not None:
            value = max(minimum, value)
        if maximum is not None:
            value = min(maximum, value)
        return value

    data_dir = str(pick('DATA_DIR', '') or
                   os.environ.get('SIEM_DATA_DIR', '') or 'data')
    db_path = str(pick('DB_PATH', '') or
                  os.path.join(data_dir, dbmod.DB_FILENAME))
    if overrides.get('DB_PATH') and not overrides.get('DATA_DIR'):
        data_dir = os.path.dirname(os.path.abspath(db_path))
    global_retention = pick_int('RETENTION_DAYS', 0, minimum=0) \
        if overrides.get('RETENTION_DAYS') not in (None, '') else \
        pick_int('SIEM_RETENTION_DAYS', 0, minimum=0)

    def retention(key):
        # Per-class override wins; unset inherits the global
        # SIEM_RETENTION_DAYS; 0 keeps that class forever.
        if overrides.get(key) in (None, '') and \
                os.environ.get(key) in (None, ''):
            return global_retention
        return pick_int(key, global_retention, minimum=0)

    hour = pick_int('SIEM_BACKUP_HOUR', 3)
    if not 0 <= hour <= 23:
        hour = 3  # a typo must not silently disable backups
    return {
        'data_dir': data_dir,
        'db_path': db_path,
        'testing': _truthy(overrides.get('TESTING'), False),
        'backup_enabled': _truthy(pick('SIEM_BACKUP_ENABLED', ''),
                                  True),
        'backup_hour': hour,
        'backup_dir': str(pick(
            'SIEM_BACKUP_DIR', os.path.join(data_dir, 'backups'))),
        'daily_keep': pick_int('SIEM_BACKUP_DAILY_KEEP', 7,
                               minimum=1),
        'weekly_keep': pick_int('SIEM_BACKUP_WEEKLY_KEEP', 4,
                                minimum=0),
        # Environment/config only; never stored or returned.
        'backup_encryption_key': str(pick(
            'SIEM_BACKUP_ENCRYPTION_KEY', '')),
        'offbox': {
            'endpoint': str(pick('SIEM_BACKUP_S3_ENDPOINT', '')),
            'bucket': str(pick('SIEM_BACKUP_S3_BUCKET', '')),
            'access_key': str(pick('SIEM_BACKUP_S3_ACCESS_KEY', '')),
            'secret_key': str(pick('SIEM_BACKUP_S3_SECRET_KEY', '')),
            'region': str(pick('SIEM_BACKUP_S3_REGION', '')),
            'prefix': str(pick('SIEM_BACKUP_S3_PREFIX', 'siem')),
        },
        # Explicit waivers for the off-box safety guards below;
        # both default off (fail closed).
        'backup_allow_http': _truthy(
            pick('SIEM_BACKUP_ALLOW_HTTP', ''), False),
        'backup_allow_plaintext_offbox': _truthy(
            pick('SIEM_BACKUP_ALLOW_PLAINTEXT_OFFBOX', ''), False),
        'archive_dir': str(pick('SIEM_ARCHIVE_DIR', '')),
        'retention': {
            'events': retention('SIEM_RETENTION_EVENTS_DAYS'),
            'incidents': retention('SIEM_RETENTION_INCIDENTS_DAYS'),
            'rule_hits': retention('SIEM_RETENTION_RULE_HITS_DAYS'),
            'risk_events': retention(
                'SIEM_RETENTION_RISK_EVENTS_DAYS'),
            'notification_log': retention(
                'SIEM_RETENTION_NOTIFICATION_LOG_DAYS'),
            # IP caches always lose expired rows; this optional
            # age cap additionally bounds unexpired rows (0 = off,
            # deliberately NOT inheriting the global retention:
            # cache TTLs already express their purpose).
            'ip_cache': pick_int('SIEM_RETENTION_IP_CACHE_DAYS', 0,
                                 minimum=0),
        },
        'retention_batch_size': pick_int(
            'SIEM_RETENTION_BATCH_SIZE', 500, minimum=1,
            maximum=10000),
        'scheduler_enabled': _truthy(pick('SIEM_OPS_SCHEDULER', ''),
                                     True),
        'poll_seconds': pick_int('SIEM_OPS_POLL_SECONDS', 60,
                                 minimum=5),
        'drain_seconds': pick_int('SIEM_SHUTDOWN_DRAIN_SECONDS', 10,
                                  minimum=0, maximum=120),
        'disk_warn_pct': pick_int('SIEM_DISK_WARN_PCT', 70,
                                  minimum=1, maximum=99),
        'disk_crit_pct': pick_int('SIEM_DISK_CRIT_PCT', 85,
                                  minimum=1, maximum=100),
        'verify_max_age_days': pick_int(
            'SIEM_BACKUP_VERIFY_MAX_AGE_DAYS', 35, minimum=1),
        'model_path': str(pick(
            'MODEL_PATH',
            os.path.join(data_dir, 'models', 'stat_baseline.json'))),
        'ai_model_path': str(pick(
            'AI_MODEL_PATH',
            os.path.join(data_dir, 'models',
                         'ai_isolation_forest.json'))),
    }


# ------------------------------------------------------------- ops_state
def get_state(conn, key: str) -> Optional[str]:
    try:
        row = conn.execute(
            'SELECT value FROM ops_state WHERE key=?',
            (key,)).fetchone()
    except sqlite3.OperationalError:
        return None  # pre-Phase-9 database; migration adds it
    return row[0] if row else None


def set_state(conn, key: str, value: str) -> None:
    """Upsert one ops_state row. Caller commits."""
    conn.execute(
        'INSERT INTO ops_state(key,value,updated_at) VALUES(?,?,?) '
        'ON CONFLICT(key) DO UPDATE SET value=excluded.value,'
        'updated_at=excluded.updated_at',
        (key, str(value), dbmod.now_iso()))


def _parse_iso(value) -> Optional[datetime]:
    try:
        ts = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------- backup
def table_counts(db_path: str) -> dict:
    conn = sqlite3.connect(f'file:{db_path}?mode=ro', uri=True)
    try:
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        return {t: conn.execute(
            f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            for t in tables}
    finally:
        conn.close()


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def offbox_configured(cfg: dict) -> bool:
    box = cfg['offbox']
    return bool(box['bucket'] and box['access_key']
                and box['secret_key'])


def offbox_partial(cfg: dict) -> bool:
    box = cfg['offbox']
    return bool(box['bucket'] or box['access_key']
                or box['secret_key'] or box['endpoint']) \
        and not offbox_configured(cfg)


def _default_offbox_transport(path: str, key: str, cfg: dict) -> None:
    """Upload one file to S3-compatible object storage.

    The client library is imported here, never at module
    import/startup, and is pinned in requirements.txt (v4 Phase 5)
    so the shipped image can always perform a configured upload.
    Credentials come from
    the environment and should belong to a separate least-privilege
    identity that can only write (put) objects under the backup
    prefix of one bucket — never the application's other keys.
    Enable bucket versioning on the storage side so a bad upload
    cannot destroy the previous good copy."""
    try:
        import boto3  # optional; see docstring
    except ImportError as exc:
        raise OpsError(
            'off-box backup is configured but the client '
            'library is not installed; reinstall requirements '
            '(boto3 is pinned there)') from exc
    box = cfg['offbox']
    client = boto3.client(
        's3', endpoint_url=box['endpoint'] or None,
        aws_access_key_id=box['access_key'],
        aws_secret_access_key=box['secret_key'],
        region_name=box['region'] or None)
    client.upload_file(path, box['bucket'], key)


def _waiver(cfg: dict, cfg_key: str, env_key: str) -> bool:
    if cfg.get(cfg_key):
        return True
    return _truthy(os.environ.get(env_key, ''), False)


def upload_offbox(path: str, cfg: dict,
                  transport: Optional[Callable] = None) -> dict:
    """Upload ``path`` (+ its metadata sidecar) off-box.

    ``transport(path, key, cfg)`` is injectable so tests use a fake
    and never contact a real service.

    Safety guards (pre-push audit, fail closed): a configured
    endpoint must be https:// (refuse http unless the operator
    sets SIEM_BACKUP_ALLOW_HTTP=1, e.g. a loopback-only storage
    proxy), and the backup must be encrypted
    (SIEM_BACKUP_ENCRYPTION_KEY set / .enc file) unless the
    operator sets SIEM_BACKUP_ALLOW_PLAINTEXT_OFFBOX=1. A refused
    upload raises OpsError; the local backup still stands and the
    caller alerts, exactly like any other off-box failure."""
    if offbox_partial(cfg):
        raise OpsError(
            'off-box backup is partially configured: set bucket, '
            'access key and secret key together '
            '(SIEM_BACKUP_S3_BUCKET / _ACCESS_KEY / _SECRET_KEY), '
            'or unset all of them')
    if not offbox_configured(cfg):
        return {'configured': False, 'uploaded': []}
    endpoint = (cfg['offbox'].get('endpoint') or '').strip()
    if endpoint and not endpoint.lower().startswith('https://') \
            and not _waiver(cfg, 'backup_allow_http',
                            'SIEM_BACKUP_ALLOW_HTTP'):
        raise OpsError(
            'off-box backup endpoint is not https://; refusing '
            'to upload a database backup over plaintext HTTP. '
            'Use an https endpoint, or set '
            'SIEM_BACKUP_ALLOW_HTTP=1 to waive this deliberately.')
    encrypted = bool(cfg.get('backup_encryption_key')) or \
        path.endswith(ENCRYPTED_SUFFIX)
    if not encrypted and not _waiver(
            cfg, 'backup_allow_plaintext_offbox',
            'SIEM_BACKUP_ALLOW_PLAINTEXT_OFFBOX'):
        raise OpsError(
            'off-box backup would upload an unencrypted database '
            'backup; refusing. Set SIEM_BACKUP_ENCRYPTION_KEY, '
            'or set SIEM_BACKUP_ALLOW_PLAINTEXT_OFFBOX=1 to '
            'waive this deliberately (the bucket then holds the '
            'whole database in plaintext).')
    send = transport or _default_offbox_transport
    prefix = cfg['offbox']['prefix'].strip('/')
    uploaded = []
    for candidate in (path, path + _META_SUFFIX):
        if not os.path.exists(candidate):
            continue
        key = '/'.join(part for part in
                       (prefix, os.path.basename(candidate)) if part)
        send(candidate, key, cfg)
        uploaded.append(key)
    return {'configured': True, 'uploaded': uploaded}


def list_scheduled_backups(backup_dir: str) -> list:
    """Scheduled backup files, newest first: [{name,path,when,
    encrypted,bytes}]. Only ``siem-auto-*`` files count; manual,
    pre-migration and pre-restore backups are never rotated."""
    out = []
    try:
        names = os.listdir(backup_dir)
    except OSError:
        return out
    for name in names:
        match = _SCHEDULED_RE.match(name)
        if not match:
            continue
        path = os.path.join(backup_dir, name)
        try:
            when = datetime.strptime(
                match.group(1) + match.group(2),
                '%Y%m%d%H%M%S').replace(tzinfo=timezone.utc)
            size = os.path.getsize(path)
        except (ValueError, OSError):
            continue
        out.append({'name': name, 'path': path, 'when': when,
                    'encrypted': bool(match.group(3)),
                    'bytes': size})
    out.sort(key=lambda item: (item['when'], item['name']),
             reverse=True)
    return out


def rotate_backups(backup_dir: str, daily_keep: int = 7,
                   weekly_keep: int = 4) -> list:
    """Keep the newest backup of each of the ``daily_keep`` most
    recent backup days plus the newest of each of the
    ``weekly_keep`` most recent ISO weeks; delete the rest (with
    their metadata sidecars). The newest backup overall — and
    therefore the last good backup when only one exists — is
    never deleted. Returns deleted file names."""
    backups = list_scheduled_backups(backup_dir)
    if len(backups) <= 1:
        return []
    keep = {backups[0]['name']}
    seen_days, seen_weeks = [], []
    for item in backups:  # newest first
        day = item['when'].date()
        if day not in seen_days:
            seen_days.append(day)
            if len(seen_days) <= daily_keep:
                keep.add(item['name'])
        iso = item['when'].isocalendar()
        week = (iso[0], iso[1])
        if week not in seen_weeks:
            seen_weeks.append(week)
            if len(seen_weeks) <= weekly_keep:
                keep.add(item['name'])
    deleted = []
    for item in backups:
        if item['name'] in keep:
            continue
        for candidate in (item['path'],
                          item['path'] + _META_SUFFIX):
            try:
                os.remove(candidate)
            except OSError:
                pass
        deleted.append(item['name'])
    return deleted


def create_backup(db_path: str, cfg: dict,
                  now: Optional[datetime] = None,
                  scheduled: bool = False,
                  transport: Optional[Callable] = None) -> dict:
    """One backup via the SQLite backup API, with metadata sidecar,
    optional Fernet encryption and optional off-box upload.

    Local success is never undone by an off-box failure: the
    result carries ``offbox_error`` so the caller can alert while
    the local copy stands. Raises OpsError/OSError only when no
    usable local backup could be produced."""
    now = now or datetime.now(timezone.utc)
    backup_dir = dbmod.ensure_writable_dir(cfg['backup_dir'])
    stamp = now.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    prefix = SCHEDULED_PREFIX if scheduled else 'siem-'
    base = os.path.join(backup_dir, f'{prefix}{stamp}.db')
    # Same-second rerun: never overwrite an existing backup.
    counter = 1
    while os.path.exists(base) or os.path.exists(
            base + ENCRYPTED_SUFFIX):
        counter += 1
        base = os.path.join(
            backup_dir, f'{prefix}{stamp}-{counter}.db')
    plain_tmp = os.path.join(
        backup_dir, f'.tmp-backup-{os.getpid()}-{stamp}.db')
    try:
        backup_db(db_path, plain_tmp)  # backup API + integrity
        counts = table_counts(plain_tmp)
        conn = sqlite3.connect(plain_tmp)
        try:
            schema_version = conn.execute(
                'PRAGMA user_version').fetchone()[0]
        finally:
            conn.close()
        key = cfg.get('backup_encryption_key') or ''
        if key:
            with open(plain_tmp, 'rb') as fh:
                raw = fh.read()
            final = base + ENCRYPTED_SUFFIX
            blob = secretbox.encrypt_bytes(
                raw, key, 'backup files',
                'SIEM_BACKUP_ENCRYPTION_KEY')
            with open(final, 'wb') as fh:
                fh.write(blob)
            os.remove(plain_tmp)
        else:
            final = base
            os.replace(plain_tmp, final)
    except secretbox.SecretBoxError as exc:
        _remove_quietly(plain_tmp)
        raise OpsError(str(exc)) from exc
    except Exception:
        _remove_quietly(plain_tmp)
        raise
    meta = {
        'created_at': now.astimezone(timezone.utc).isoformat(
            timespec='seconds'),
        'file': os.path.basename(final),
        'encrypted': final.endswith(ENCRYPTED_SUFFIX),
        'schema_version': schema_version,
        'sha256': _sha256_file(final),
        'bytes': os.path.getsize(final),
        'table_counts': counts,
    }
    with open(final + _META_SUFFIX, 'w', encoding='utf-8') as fh:
        json.dump(meta, fh, indent=2, sort_keys=True)
    result = {'path': final, 'file': os.path.basename(final),
              'encrypted': meta['encrypted'],
              'bytes': meta['bytes'], 'table_counts': counts,
              'created_at': meta['created_at'], 'rotated': [],
              'offbox': None, 'offbox_error': ''}
    if scheduled:
        result['rotated'] = rotate_backups(
            backup_dir, cfg['daily_keep'], cfg['weekly_keep'])
    try:
        result['offbox'] = upload_offbox(final, cfg,
                                         transport=transport)
    except Exception as exc:  # local backup still stands
        result['offbox_error'] = f'{type(exc).__name__}: {exc}'[:300]
    return result


def _remove_quietly(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _decrypt_to_temp(path: str, key: str) -> str:
    if not key:
        raise OpsError(
            'this backup is encrypted; set '
            'SIEM_BACKUP_ENCRYPTION_KEY to the key it was '
            'encrypted with and retry')
    with open(path, 'rb') as fh:
        blob = fh.read()
    try:
        raw = secretbox.decrypt_bytes(
            blob, key, 'backup file', 'SIEM_BACKUP_ENCRYPTION_KEY')
    except secretbox.SecretBoxError as exc:
        raise OpsError(str(exc)) from exc
    fd, tmp = tempfile.mkstemp(prefix='siem-backup-plain-',
                               suffix='.db')
    with os.fdopen(fd, 'wb') as fh:
        fh.write(raw)
    return tmp


def verify_backup(path: str, cfg: Optional[dict] = None,
                  live_db_path: Optional[str] = None,
                  now: Optional[datetime] = None) -> dict:
    """Restore drill for one backup file: decrypt if needed,
    restore into a temporary directory, run integrity_check and
    compare table row counts against the metadata sidecar written
    at backup time (when present). On success, records
    ``last_backup_verified_at`` in the live database's ops_state
    (when ``live_db_path`` is given). Raises OpsError on any
    failure; the live database is never touched otherwise."""
    cfg = cfg or resolve_config()
    now = now or datetime.now(timezone.utc)
    if not os.path.exists(path):
        raise OpsError(f'backup {path!r} does not exist')
    encrypted = path.endswith(ENCRYPTED_SUFFIX)
    plain = path
    tmp_plain = None
    meta = None
    meta_path = path + _META_SUFFIX
    if os.path.exists(meta_path):
        try:
            with open(meta_path, encoding='utf-8') as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            meta = None
    if meta and meta.get('sha256') and \
            meta['sha256'] != _sha256_file(path):
        raise OpsError(
            'backup file does not match the sha256 in its '
            'metadata sidecar (corrupted or replaced file)')
    try:
        if encrypted:
            tmp_plain = _decrypt_to_temp(
                path, cfg.get('backup_encryption_key') or '')
            plain = tmp_plain
        with tempfile.TemporaryDirectory(
                prefix='siem-verify-') as tmp_dir:
            restored = os.path.join(tmp_dir, 'restored.db')
            try:
                restore_db(plain, restored)
            except Exception as exc:
                raise OpsError(
                    f'backup failed the restore drill: {exc}'
                ) from exc
            conn = sqlite3.connect(restored)
            try:
                integrity = conn.execute(
                    'PRAGMA integrity_check').fetchone()[0]
                schema_version = conn.execute(
                    'PRAGMA user_version').fetchone()[0]
            finally:
                conn.close()
            if integrity != 'ok':
                raise OpsError(
                    f'backup integrity_check failed: {integrity}')
            counts = table_counts(restored)
    finally:
        if tmp_plain:
            _remove_quietly(tmp_plain)
    counts_match = None
    if meta and isinstance(meta.get('table_counts'), dict):
        counts_match = meta['table_counts'] == counts
        if not counts_match:
            differing = sorted(
                t for t in set(meta['table_counts']) | set(counts)
                if meta['table_counts'].get(t) != counts.get(t))
            raise OpsError(
                'restored table row counts differ from the '
                f'backup metadata for: {", ".join(differing)}')
    verified_at = now.astimezone(timezone.utc).isoformat(
        timespec='seconds')
    if live_db_path:
        conn = dbmod.connect(live_db_path)
        try:
            set_state(conn, 'last_backup_verified_at', verified_at)
            set_state(conn, 'last_backup_verified_file',
                      os.path.basename(path))
            dbmod.audit(conn, 'cli', 'backup_verified',
                        os.path.basename(path))
            conn.commit()
        finally:
            conn.close()
    return {'ok': True, 'file': os.path.basename(path),
            'encrypted': encrypted, 'integrity': integrity,
            'schema_version': schema_version,
            'table_counts': counts,
            'metadata_present': meta is not None,
            'counts_match': counts_match,
            'verified_at': verified_at}


# -------------------------------------------------------------- retention
def _archive_writer(archive_dir: str, label: str,
                    stamp: str, handles: dict, files: list):
    if not archive_dir:
        return None
    if label not in handles:
        path = os.path.join(
            archive_dir, f'retention-{label}-{stamp}.jsonl.gz')
        handles[label] = gzip.open(path, 'at', encoding='utf-8')
        files.append(path)
    return handles[label]


def retention_run(conn, cfg: dict,
                  now: Optional[datetime] = None) -> dict:
    """Batched per-data-class retention. Each batch is its own
    short write transaction (no long lock on ingest), rows are
    archived to JSONL.gz first when ``SIEM_ARCHIVE_DIR`` is set,
    incidents carrying case notes are retained (append-only
    evidence, like the audit log), and audit rows are NEVER
    deleted here. Caller does not commit; batches commit here."""
    now = now or datetime.now(timezone.utc)
    retention = cfg['retention']
    batch = cfg['retention_batch_size']
    archive_dir = cfg.get('archive_dir') or ''
    if archive_dir:
        # Fail before deleting anything if the archive cannot be
        # written: archive-then-delete must never become
        # delete-then-discover.
        dbmod.ensure_writable_dir(archive_dir)
    stamp = now.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    handles: dict = {}
    archive_files: list = []
    result = {'events': 0, 'incidents': 0, 'rule_hits': 0,
              'risk_events': 0, 'notification_log': 0,
              'ip_enrichment': 0, 'ip_reputation': 0,
              'geo_allowlist': 0, 'retained_noted_incidents': 0,
              'batches': 0, 'archive_files': archive_files,
              'audit_rows_deleted': 0}

    def cutoff(days):
        return (now - timedelta(days=days)).isoformat(
            timespec='seconds')

    def archive(label, rows):
        writer = _archive_writer(archive_dir, label, stamp,
                                 handles, archive_files)
        if writer is None:
            return
        for row in rows:
            writer.write(json.dumps(dict(row), default=str) + '\n')
        writer.flush()

    def table_exists(name):
        return bool(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            'AND name=?', (name,)).fetchone())

    def batched(label, select_sql, params, delete_batch):
        """Select -> archive -> delete -> commit, batch by batch."""
        total = 0
        while True:
            rows = conn.execute(select_sql, params).fetchall()
            if not rows:
                return total
            archive(label, rows)
            deleted = delete_batch(rows)
            conn.commit()
            result['batches'] += 1
            total += deleted
            if len(rows) < batch:
                return total

    try:
        # rule_hits / risk_events / notification_log first: they
        # reference events/incidents and must not block them.
        if retention['rule_hits'] > 0 and table_exists('rule_hits'):
            result['rule_hits'] = batched(
                'rule_hits',
                'SELECT * FROM rule_hits WHERE last_seen < ? '
                'ORDER BY id LIMIT ?',
                (cutoff(retention['rule_hits']), batch),
                lambda rows: conn.execute(
                    'DELETE FROM rule_hits WHERE id IN (%s)'
                    % ','.join('?' * len(rows)),
                    [r['id'] for r in rows]).rowcount)
        if retention['risk_events'] > 0 \
                and table_exists('risk_events'):
            result['risk_events'] = batched(
                'risk_events',
                'SELECT * FROM risk_events WHERE ts < ? '
                'ORDER BY id LIMIT ?',
                (cutoff(retention['risk_events']), batch),
                lambda rows: conn.execute(
                    'DELETE FROM risk_events WHERE id IN (%s)'
                    % ','.join('?' * len(rows)),
                    [r['id'] for r in rows]).rowcount)
        if retention['notification_log'] > 0 \
                and table_exists('notification_log'):
            result['notification_log'] = batched(
                'notification_log',
                'SELECT * FROM notification_log '
                'WHERE created_at < ? ORDER BY id LIMIT ?',
                (cutoff(retention['notification_log']), batch),
                lambda rows: conn.execute(
                    'DELETE FROM notification_log WHERE id IN (%s)'
                    % ','.join('?' * len(rows)),
                    [r['id'] for r in rows]).rowcount)
        if retention['incidents'] > 0:
            noted = set()
            if table_exists('incident_notes'):
                noted = {r[0] for r in conn.execute(
                    'SELECT DISTINCT incident_id '
                    'FROM incident_notes')}
            old_cut = cutoff(retention['incidents'])
            result['retained_noted_incidents'] = conn.execute(
                'SELECT COUNT(*) FROM incidents WHERE '
                'last_seen < ? AND id IN (SELECT DISTINCT '
                'incident_id FROM incident_notes)',
                (old_cut,)).fetchone()[0] if noted else 0

            def delete_incidents(rows):
                ids = [r['id'] for r in rows]
                marks = ','.join('?' * len(ids))
                conn.execute(
                    f'DELETE FROM incident_events WHERE '
                    f'incident_id IN ({marks})', ids)
                conn.execute(
                    f'DELETE FROM triage_history WHERE '
                    f'incident_id IN ({marks})', ids)
                if table_exists('incident_links'):
                    conn.execute(
                        f'DELETE FROM incident_links WHERE '
                        f'incident_id IN ({marks}) OR '
                        f'linked_incident_id IN ({marks})',
                        ids + ids)
                if table_exists('risk_events'):
                    conn.execute(
                        f'DELETE FROM risk_events WHERE '
                        f'incident_id IN ({marks})', ids)
                return conn.execute(
                    f'DELETE FROM incidents WHERE id IN ({marks})',
                    ids).rowcount

            result['incidents'] = batched(
                'incidents',
                'SELECT * FROM incidents WHERE last_seen < ? '
                'AND id NOT IN (SELECT DISTINCT incident_id FROM '
                'incident_notes) ORDER BY id LIMIT ?'
                if table_exists('incident_notes') else
                'SELECT * FROM incidents WHERE last_seen < ? '
                'ORDER BY id LIMIT ?',
                (old_cut, batch), delete_incidents)
        if retention['events'] > 0:
            def delete_events(rows):
                ids = [r['id'] for r in rows]
                marks = ','.join('?' * len(ids))
                conn.execute(
                    f'DELETE FROM incident_events WHERE '
                    f'event_id IN ({marks})', ids)
                if table_exists('rule_hits'):
                    conn.execute(
                        f'DELETE FROM rule_hits WHERE '
                        f'event_id IN ({marks})', ids)
                if table_exists('detection_queue'):
                    conn.execute(
                        f'DELETE FROM detection_queue WHERE '
                        f'event_row_id IN ({marks})', ids)
                return conn.execute(
                    f'DELETE FROM events WHERE id IN ({marks})',
                    ids).rowcount

            result['events'] = batched(
                'events',
                'SELECT * FROM events WHERE received_at < ? '
                'ORDER BY id LIMIT ?',
                (cutoff(retention['events']), batch), delete_events)
        # IP caches: expired rows always go (their TTL is their
        # purpose); the optional age cap bounds the rest.
        now_iso = now.astimezone(timezone.utc).isoformat(
            timespec='seconds')
        for table, key_col in (('ip_enrichment', 'ip'),
                               ('geo_allowlist', 'id')):
            if not table_exists(table):
                continue
            result[table] = batched(
                table,
                f'SELECT * FROM {table} WHERE expires_at < ? '
                f'ORDER BY {key_col} LIMIT ?',
                (now_iso, batch),
                lambda rows, t=table, k=key_col: conn.execute(
                    f'DELETE FROM {t} WHERE {k} IN (%s)'
                    % ','.join('?' * len(rows)),
                    [r[k] for r in rows]).rowcount)
        if table_exists('ip_reputation'):
            if retention['ip_cache'] > 0:
                where = ('expires_at < ? OR fetched_at < ?')
                params = (now_iso, cutoff(retention['ip_cache']),
                          batch)
            else:
                where = 'expires_at < ?'
                params = (now_iso, batch)
            result['ip_reputation'] = batched(
                'ip_reputation',
                f'SELECT rowid AS _rowid, * FROM ip_reputation '
                f'WHERE {where} ORDER BY rowid LIMIT ?',
                params,
                lambda rows: conn.execute(
                    'DELETE FROM ip_reputation WHERE rowid IN (%s)'
                    % ','.join('?' * len(rows)),
                    [r['_rowid'] for r in rows]).rowcount)
        if retention['ip_cache'] > 0 \
                and table_exists('ip_enrichment'):
            result['ip_enrichment'] += batched(
                'ip_enrichment',
                'SELECT * FROM ip_enrichment WHERE fetched_at < ? '
                'ORDER BY ip LIMIT ?',
                (cutoff(retention['ip_cache']), batch),
                lambda rows: conn.execute(
                    'DELETE FROM ip_enrichment WHERE ip IN (%s)'
                    % ','.join('?' * len(rows)),
                    [r['ip'] for r in rows]).rowcount)
    finally:
        for handle in handles.values():
            handle.close()
    return result


# ---------------------------------------------------------------- status
def _file_info(path: str) -> dict:
    try:
        stat = os.stat(path)
    except OSError:
        return {'path': path, 'present': False, 'bytes': None,
                'modified_at': None}
    return {'path': path, 'present': True, 'bytes': stat.st_size,
            'modified_at': datetime.fromtimestamp(
                stat.st_mtime, timezone.utc).isoformat(
                    timespec='seconds')}


def _model_info(path: str, kind: str) -> dict:
    info = _file_info(path)
    info['state'] = 'not_trained'
    if not info['present']:
        return info
    try:
        if kind == 'ai':
            from . import ai_anomaly
            meta = ai_anomaly.model_status(path)
        else:
            from . import anomaly
            meta = anomaly.load_model(path)
        info['state'] = 'trained' if meta else 'present'
        if meta:
            info['trained_at'] = meta.get('trained_at')
            info['version'] = meta.get('version')
    except Exception as exc:
        # Honest state: artifact exists but failed verification;
        # ingest already refuses it (fail closed).
        info['state'] = 'refused'
        info['error'] = type(exc).__name__
    return info


def detection_queue_counts(conn, now=None) -> dict:
    """Pending/failed/done detection-queue depth (pre-push audit
    visibility). Missing table (unmigrated DB) reads as zeros."""
    now = now or datetime.now(timezone.utc)
    counts = {'pending': 0, 'failed': 0, 'done': 0,
              'oldest_pending_at': None,
              'oldest_pending_age_seconds': None}
    try:
        for row in conn.execute(
                'SELECT status, COUNT(*) n FROM detection_queue '
                'GROUP BY status'):
            if row[0] in counts:
                counts[row[0]] = row[1]
        oldest = conn.execute(
            "SELECT MIN(created_at) FROM detection_queue "
            "WHERE status='pending'").fetchone()[0]
        counts['oldest_pending_at'] = oldest
        oldest_ts = _parse_iso(oldest)
        if oldest_ts:
            counts['oldest_pending_age_seconds'] = int(
                (now - oldest_ts).total_seconds())
    except sqlite3.OperationalError:
        pass
    return counts


def collect_status(conn, cfg: dict,
                   now: Optional[datetime] = None,
                   worker_states: Optional[dict] = None) -> dict:
    """Admin-only operational status. Global ops data (paths, disk,
    leases) — never expose to non-Admin roles. No secrets: only
    configured/not-configured booleans for keys and credentials."""
    now = now or datetime.now(timezone.utc)
    db_path = cfg['db_path']
    data_dir = cfg['data_dir']
    reasons = []
    writable = os.access(data_dir, os.W_OK) and (
        not os.path.exists(db_path) or os.access(db_path, os.W_OK))
    if not writable:
        reasons.append('database directory is not writable')
    try:
        schema_version = conn.execute(
            'PRAGMA user_version').fetchone()[0]
        journal = conn.execute('PRAGMA journal_mode').fetchone()[0]
    except sqlite3.Error:
        schema_version, journal = None, None
        reasons.append('database did not answer status queries')
    wal = _file_info(db_path + '-wal')
    try:
        usage = shutil.disk_usage(data_dir)
        disk_pct = round(100.0 * usage.used / usage.total, 1) \
            if usage.total else None
        disk = {'path': data_dir, 'total_bytes': usage.total,
                'used_bytes': usage.used, 'free_bytes': usage.free,
                'used_pct': disk_pct,
                'warn_pct': cfg['disk_warn_pct'],
                'crit_pct': cfg['disk_crit_pct']}
    except OSError:
        disk = {'path': data_dir, 'used_pct': None}
        reasons.append('disk usage unavailable')
    if disk.get('used_pct') is not None:
        if disk['used_pct'] >= cfg['disk_crit_pct']:
            reasons.append(
                f"disk usage {disk['used_pct']}% is at/above the "
                f"{cfg['disk_crit_pct']}% critical threshold")
        elif disk['used_pct'] >= cfg['disk_warn_pct']:
            reasons.append(
                f"disk usage {disk['used_pct']}% is at/above the "
                f"{cfg['disk_warn_pct']}% warning threshold")
    backups = list_scheduled_backups(cfg['backup_dir'])
    last_backup_at = backups[0]['when'].isoformat(
        timespec='seconds') if backups else get_state(
            conn, 'last_backup_at')
    last_backup_ts = _parse_iso(last_backup_at)
    backup_age = int((now - last_backup_ts).total_seconds()) \
        if last_backup_ts else None
    if cfg['backup_enabled'] and (
            backup_age is None or backup_age > 36 * 3600):
        reasons.append('no scheduled backup in the last 36 hours')
    verified_at = get_state(conn, 'last_backup_verified_at')
    verified_ts = _parse_iso(verified_at)
    verified_age_days = round(
        (now - verified_ts).total_seconds() / 86400, 1) \
        if verified_ts else None
    verify_overdue = verified_ts is None or \
        verified_age_days > cfg['verify_max_age_days']
    if verify_overdue:
        reasons.append(
            'no verified backup restore in the last '
            f"{cfg['verify_max_age_days']} days")
    outbox = {'pending': 0, 'digest': 0, 'dead': 0,
              'oldest_pending_at': None,
              'oldest_pending_age_seconds': None}
    try:
        for row in conn.execute(
                'SELECT status, COUNT(*) n FROM '
                'notification_outbox GROUP BY status'):
            if row[0] in outbox:
                outbox[row[0]] = row[1]
        oldest = conn.execute(
            "SELECT MIN(created_at) FROM notification_outbox "
            "WHERE status IN ('pending','digest')").fetchone()[0]
        outbox['oldest_pending_at'] = oldest
        oldest_ts = _parse_iso(oldest)
        if oldest_ts:
            outbox['oldest_pending_age_seconds'] = int(
                (now - oldest_ts).total_seconds())
    except sqlite3.OperationalError:
        pass
    detection_queue = detection_queue_counts(conn, now=now)
    if detection_queue['failed']:
        reasons.append(
            f"detection queue has {detection_queue['failed']} "
            'failed row(s); those events were accepted but never '
            'detected on')
    leases = {}
    try:
        for row in conn.execute(
                'SELECT name, owner, expires_at, heartbeat_at '
                'FROM worker_leases'):
            leases[row[0]] = {'owner': row[1],
                              'expires_at': row[2],
                              'heartbeat_at': row[3]}
    except sqlite3.OperationalError:
        pass
    geo = {'available': False, 'stale': False}
    try:
        from . import enrich
        geo_status = enrich.status(conn)
        geo = {
            'available': geo_status['available'],
            'stale': geo_status['stale'],
            'max_age_days': geo_status['max_age_days'],
            'city_db': {k: geo_status['city_db'].get(k) for k in
                        ('present', 'age_days', 'stale', 'path')},
            'asn_db': {k: geo_status['asn_db'].get(k) for k in
                       ('present', 'age_days', 'stale', 'path')},
        }
    except Exception:
        geo = {'available': False, 'stale': False,
               'error': 'enrichment status unavailable'}
    return {
        'status': 'degraded' if reasons else 'ok',
        'reasons': reasons,
        'generated_at': now.astimezone(timezone.utc).isoformat(
            timespec='seconds'),
        'database': {
            'path': db_path, 'data_dir': data_dir,
            'writable': writable,
            'bytes': _file_info(db_path)['bytes'],
            'wal_bytes': wal['bytes'] or 0,
            'journal_mode': journal,
            'schema_version': schema_version,
            'expected_schema_version': dbmod.SCHEMA_VERSION,
        },
        'disk': disk,
        'backup': {
            'enabled': cfg['backup_enabled'],
            'hour_local': cfg['backup_hour'],
            'dir': cfg['backup_dir'],
            'scheduled_count': len(backups),
            'last_backup_at': last_backup_at,
            'last_backup_age_seconds': backup_age,
            'last_backup_file': backups[0]['name']
            if backups else None,
            'encryption_configured': bool(
                cfg['backup_encryption_key']),
            'offbox_configured': offbox_configured(cfg),
            'offbox_partial': offbox_partial(cfg),
            'last_verified_at': verified_at,
            'last_verified_file': get_state(
                conn, 'last_backup_verified_file'),
            'verified_age_days': verified_age_days,
            'verify_overdue': verify_overdue,
            'verify_max_age_days': cfg['verify_max_age_days'],
        },
        'outbox': outbox,
        'detection_queue': detection_queue,
        'geo': geo,
        'models': {
            'ai': _model_info(cfg['ai_model_path'], 'ai'),
            'statistical': _model_info(cfg['model_path'],
                                       'statistical'),
        },
        'scheduler': {
            'enabled': cfg['scheduler_enabled'],
            'lease': leases.get('ops_scheduler'),
            'notification_lease': leases.get('notification_worker'),
            'last_retention_at': get_state(
                conn, 'last_retention_at'),
            'shutting_down': is_shutting_down(),
        },
        'workers': worker_states or {},
        'retention': dict(cfg['retention']),
        'archive_configured': bool(cfg['archive_dir']),
    }


# ------------------------------------------------------- graceful shutdown
_shutting_down = threading.Event()


def is_shutting_down() -> bool:
    return _shutting_down.is_set()


def reset_shutdown_state() -> None:
    """Clear the shutdown flag (tests / embedding only)."""
    _shutting_down.clear()


def checkpoint_wal(db_path: str) -> dict:
    conn = dbmod.connect(db_path)
    try:
        row = conn.execute(
            'PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
        return {'busy': row[0], 'log_pages': row[1],
                'checkpointed_pages': row[2]}
    finally:
        conn.close()


def begin_shutdown(db_path: str, cfg: Optional[dict] = None,
                   drain_timeout: Optional[float] = None) -> dict:
    """Graceful shutdown: stop accepting new work (flag checked by
    the app), drain the notification outbox briefly, checkpoint
    the WAL. Idempotent; safe to call from a signal handler or a
    test. Delivery is at-least-once, so a drain cut short by the
    timeout loses nothing — rows stay pending for next start."""
    cfg = cfg or resolve_config()
    already = _shutting_down.is_set()
    _shutting_down.set()
    timeout = cfg['drain_seconds'] if drain_timeout is None \
        else drain_timeout
    drained = {}
    try:
        from . import notify
        drained = notify.drain(db_path, timeout_seconds=timeout)
    except Exception as exc:
        drained = {'error': type(exc).__name__}
    try:
        # Release this process's scheduler lease so a fast restart
        # does not idle until lease expiry.
        conn = dbmod.connect(db_path)
        try:
            conn.execute(
                "DELETE FROM worker_leases WHERE name="
                "'ops_scheduler' AND owner LIKE ?",
                (f'{os.getpid()}:%',))
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass
    checkpoint = {}
    try:
        checkpoint = checkpoint_wal(db_path)
    except Exception as exc:
        checkpoint = {'error': type(exc).__name__}
    try:
        conn = dbmod.connect(db_path)
        try:
            dbmod.audit(conn, 'system', 'graceful_shutdown',
                        f'drained={drained} checkpoint={checkpoint}'
                        [:500])
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass
    return {'already_shutting_down': already, 'drained': drained,
            'checkpoint': checkpoint}
