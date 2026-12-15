"""Retention purge and backup/restore for the SIEM SQLite database.

Backup uses SQLite's online backup API (safe while the app runs).
Restore refuses to overwrite a live database unless explicitly told,
and verifies integrity before reporting success.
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
    old_incidents = [r[0] for r in conn.execute(
        'SELECT id FROM incidents WHERE last_seen < ?', (cutoff,))]
    for incident_id in old_incidents:
        conn.execute('DELETE FROM incident_events WHERE incident_id=?',
                     (incident_id,))
        conn.execute('DELETE FROM triage_history WHERE incident_id=?',
                     (incident_id,))
    cur_i = conn.execute('DELETE FROM incidents WHERE last_seen < ?',
                         (cutoff,))
    conn.execute(
        'DELETE FROM incident_events WHERE event_id IN '
        '(SELECT id FROM events WHERE received_at < ?)', (cutoff,))
    cur_e = conn.execute('DELETE FROM events WHERE received_at < ?',
                         (cutoff,))
    conn.commit()
    return {'events': cur_e.rowcount, 'incidents': cur_i.rowcount,
            'enabled': True, 'cutoff': cutoff}


def backup_db(db_path, backup_path):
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
    return backup_path


def restore_db(backup_path, db_path, overwrite=False):
    if os.path.exists(db_path) and not overwrite:
        raise FileExistsError(
            'destination exists; pass overwrite=True (app stopped) '
            'to replace it')
    src = sqlite3.connect(backup_path)
    try:
        check = src.execute('PRAGMA integrity_check').fetchone()[0]
        if check != 'ok':
            raise RuntimeError(f'backup integrity check failed: {check}')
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
