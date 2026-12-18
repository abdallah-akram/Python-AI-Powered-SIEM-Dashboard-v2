"""Lease-guarded operations scheduler (v3 Phase 9).

One daemon thread per process runs the daily operational jobs —
scheduled backup (with rotation / optional encryption / optional
off-box upload), batched retention, disk-usage and
backup-verification-age checks — plus the Phase 7 case checks, so
they still happen when the notification worker is disabled.

Exactly one holder runs the jobs: the thread takes the
``ops_scheduler`` row in ``worker_leases`` (the Phase 3 pattern)
and renews it every tick; a second server worker's thread sees a
live lease and idles. Job state (last backup date, last retention
date, alert markers) lives in ``ops_state``, and every ops alert
goes through ``notify.enqueue`` with a stable dedup base, so even
a lease race collapses to one notification per channel.

The scheduler never starts implicitly in tests: the app factory
starts it only when TESTING is off and ``SIEM_OPS_SCHEDULER`` is
enabled. ``run_once`` is the explicit entry point for the CLI and
tests. Nothing here blocks anything automatically; failures alert
the operator and are audited.
"""
import os
import signal
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from . import db as dbmod, notify, ops

LEASE_NAME = 'ops_scheduler'
LEASE_SECONDS = 300


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')


def _acquire_lease(conn, owner: str, now: datetime) -> bool:
    """Phase 3 lease pattern, named for the ops scheduler."""
    conn.execute('BEGIN IMMEDIATE')
    try:
        row = conn.execute(
            'SELECT owner, expires_at FROM worker_leases WHERE name=?',
            (LEASE_NAME,)).fetchone()
        expires = ops._parse_iso(row[1]) if row else None
        if row and row[0] != owner and expires and expires > now:
            conn.rollback()
            return False
        conn.execute(
            'INSERT INTO worker_leases(name,owner,expires_at,'
            'heartbeat_at) VALUES(?,?,?,?) ON CONFLICT(name) DO '
            'UPDATE SET owner=excluded.owner,'
            'expires_at=excluded.expires_at,'
            'heartbeat_at=excluded.heartbeat_at',
            (LEASE_NAME, owner,
             _iso(now + timedelta(seconds=LEASE_SECONDS)), _iso(now)))
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise


def _renew_lease(conn, owner: str, now: datetime) -> None:
    conn.execute(
        'UPDATE worker_leases SET expires_at=?,heartbeat_at=? '
        'WHERE name=? AND owner=?',
        (_iso(now + timedelta(seconds=LEASE_SECONDS)), _iso(now),
         LEASE_NAME, owner))
    conn.commit()


def acquire_named_lease(conn, name: str, owner: str,
                        seconds: int = 120,
                        now: Optional[datetime] = None) -> bool:
    """Same lease pattern as the ops scheduler, for another named
    background job (e.g. the detection-queue drain in app.py):
    exactly one holder across workers; a live lease held by
    someone else returns False. Caller commits via this helper."""
    now = now or datetime.now(timezone.utc)
    conn.execute('BEGIN IMMEDIATE')
    try:
        row = conn.execute(
            'SELECT owner, expires_at FROM worker_leases '
            'WHERE name=?', (name,)).fetchone()
        expires = ops._parse_iso(row[1]) if row else None
        if row and row[0] != owner and expires and expires > now:
            conn.rollback()
            return False
        conn.execute(
            'INSERT INTO worker_leases(name,owner,expires_at,'
            'heartbeat_at) VALUES(?,?,?,?) ON CONFLICT(name) DO '
            'UPDATE SET owner=excluded.owner,'
            'expires_at=excluded.expires_at,'
            'heartbeat_at=excluded.heartbeat_at',
            (name, owner,
             _iso(now + timedelta(seconds=seconds)), _iso(now)))
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise


def release_named_lease(conn, name: str, owner: str) -> None:
    conn.execute(
        'DELETE FROM worker_leases WHERE name=? AND owner=?',
        (name, owner))
    conn.commit()


def _release_lease(conn, owner: str) -> None:
    conn.execute('DELETE FROM worker_leases WHERE name=? AND owner=?',
                 (LEASE_NAME, owner))
    conn.commit()


def _alert(conn, kind: str, title: str, text: str,
           dedup_base: str, severity: str = 'high') -> list:
    """Ops alert via the notification outbox (global channels).
    Alerting must never break the job that raised it."""
    try:
        return notify.enqueue(
            conn, kind, severity=severity, title=title, text=text,
            dedup_base=dedup_base)
    except Exception:
        return []


def _backup_due(conn, cfg: dict, now: datetime) -> bool:
    if not cfg['backup_enabled']:
        return False
    local = now.astimezone()  # server local time, documented
    if local.hour < cfg['backup_hour']:
        return False
    last = ops.get_state(conn, 'last_backup_date')
    return last != local.date().isoformat()


def _retention_due(conn, now: datetime) -> bool:
    local = now.astimezone()
    last = ops.get_state(conn, 'last_retention_date')
    return last != local.date().isoformat()


def check_disk_and_verify(conn, cfg: dict,
                          now: datetime) -> dict:
    """Disk threshold (70/85) + verified-restore age alerts,
    deduped per day (disk) / per ISO week (verify) so a standing
    condition reminds without spamming. Caller commits."""
    status = ops.collect_status(conn, cfg, now=now)
    alerted = []
    pct = status['disk'].get('used_pct')
    if pct is not None and pct >= cfg['disk_warn_pct']:
        level = 'critical' if pct >= cfg['disk_crit_pct'] \
            else 'warning'
        severity = 'critical' if level == 'critical' else 'medium'
        day = now.date().isoformat()
        text = (
            f'Disk usage on the data directory is {pct}% '
            f'({level} threshold '
            f"{cfg['disk_crit_pct'] if level == 'critical' else cfg['disk_warn_pct']}%). "
            'Free space or grow the volume; a full disk stops '
            'ingest and backups.')
        alerted += _alert(
            conn, 'disk_usage', f'Disk usage {level}: {pct}%',
            text, f'disk_usage:{level}:{day}', severity)
    if status['backup']['verify_overdue']:
        iso = now.isocalendar()
        text = (
            'No backup restore has been verified in the last '
            f"{cfg['verify_max_age_days']} days. Run the restore "
            'drill: python -m siem_dashboard.cli verify-backup '
            '<backup file>. An unverified backup is a hope, not '
            'a backup.')
        alerted += _alert(
            conn, 'backup_verify_overdue',
            'Backup restore not verified recently', text,
            f'backup_verify_overdue:{iso[0]}-W{iso[1]:02d}',
            'medium')
    return {'disk_used_pct': pct, 'alerts_enqueued': len(alerted)}


def run_jobs(db_path: str, cfg: dict,
             now: Optional[datetime] = None,
             force_backup: bool = False,
             force_retention: bool = False,
             transport: Optional[Callable] = None) -> dict:
    """Run due jobs once. The caller must hold the lease (see
    ``run_once`` / the worker thread). Each job's failure is
    audited + alerted and never stops the other jobs."""
    now = now or datetime.now(timezone.utc)
    result = {'backup': None, 'retention': None, 'checks': None,
              'cases': None, 'audit_checkpoint': None,
              'digest': None, 'selftest': None, 'errors': {}}
    conn = dbmod.connect(db_path)
    try:
        if force_backup or _backup_due(conn, cfg, now):
            try:
                backup = ops.create_backup(
                    db_path, cfg, now=now, scheduled=True,
                    transport=transport)
                local_day = now.astimezone().date().isoformat()
                ops.set_state(conn, 'last_backup_date', local_day)
                ops.set_state(conn, 'last_backup_at',
                              backup['created_at'])
                ops.set_state(conn, 'last_backup_file',
                              backup['file'])
                dbmod.audit(conn, 'system', 'scheduled_backup',
                            f"file={backup['file']} "
                            f"encrypted={backup['encrypted']} "
                            f"rotated={len(backup['rotated'])}")
                if backup['offbox_error']:
                    _alert(
                        conn, 'backup_offbox_failed',
                        'Off-box backup upload failed',
                        'The local backup succeeded but the '
                        'off-box upload failed: '
                        f"{backup['offbox_error']}",
                        f"backup_offbox_failed:{local_day}")
                    dbmod.audit(conn, 'system',
                                'backup_offbox_failed',
                                backup['offbox_error'])
                conn.commit()
                result['backup'] = {
                    k: backup[k] for k in
                    ('file', 'encrypted', 'bytes', 'rotated',
                     'offbox_error')}
            except Exception as exc:
                conn.rollback()
                result['errors']['backup'] = \
                    f'{type(exc).__name__}: {exc}'[:300]
                day = now.date().isoformat()
                _alert(
                    conn, 'backup_failed', 'Scheduled backup failed',
                    'The scheduled backup failed: '
                    f"{result['errors']['backup']}. The previous "
                    'backups are untouched. Check disk space and '
                    'the backup directory.',
                    f'backup_failed:{day}', 'critical')
                dbmod.audit(conn, 'system', 'scheduled_backup_failed',
                            result['errors']['backup'])
                conn.commit()
        if force_retention or _retention_due(conn, now):
            try:
                # Backup first (above), then retention: today's
                # backup still contains what retention removes.
                retention = ops.retention_run(conn, cfg, now=now)
                local_day = now.astimezone().date().isoformat()
                ops.set_state(conn, 'last_retention_date', local_day)
                ops.set_state(conn, 'last_retention_at', _iso(now))
                dbmod.audit(conn, 'system', 'retention_run',
                            str({k: retention[k] for k in
                                 ('events', 'incidents',
                                  'rule_hits', 'risk_events',
                                  'notification_log', 'batches')})
                            [:500])
                conn.commit()
                result['retention'] = retention
            except Exception as exc:
                conn.rollback()
                result['errors']['retention'] = \
                    f'{type(exc).__name__}: {exc}'[:300]
                dbmod.audit(conn, 'system', 'retention_run_failed',
                            result['errors']['retention'])
                conn.commit()
        try:
            result['checks'] = check_disk_and_verify(conn, cfg, now)
            conn.commit()
        except Exception as exc:
            conn.rollback()
            result['errors']['checks'] = \
                f'{type(exc).__name__}: {exc}'[:300]
        try:
            from . import cases  # lazy: cases imports notify
            result['cases'] = cases.check_all(conn, now=now)
            conn.commit()
        except Exception as exc:
            conn.rollback()
            result['errors']['cases'] = \
                f'{type(exc).__name__}: {exc}'[:300]
        # Phase 10 daily audit checkpoint (idempotent per day).
        try:
            from . import phase10
            checkpoint = phase10.create_audit_checkpoint(
                conn, actor='system', now=now)
            conn.commit()
            result['audit_checkpoint'] = {
                k: checkpoint[k] for k in
                ('day', 'signed', 'created', 'last_audit_id')}
        except Exception as exc:
            conn.rollback()
            result['errors']['audit_checkpoint'] = \
                f'{type(exc).__name__}: {exc}'[:300]
        # Phase 10 weekly digest schedule (OFF by default).
        try:
            from . import phase10
            cfg10 = phase10.config()
            if cfg10['digest_schedule_enabled'] and \
                    cfg10['digest_enabled']:
                local = now.astimezone()
                iso = local.isocalendar()
                week = f'{iso[0]}-W{iso[1]:02d}'
                due = (local.weekday() == cfg10['digest_weekday']
                       and local.hour >= cfg10['digest_hour']
                       and ops.get_state(conn, 'last_digest_week')
                       != week)
                if due:
                    sent = phase10.run_digests(
                        conn, actor='system', now=now)
                    ops.set_state(conn, 'last_digest_week', week)
                    dbmod.audit(
                        conn, 'system', 'weekly_digest_scheduled',
                        f'week={week} users={len(sent)}')
                    conn.commit()
                    result['digest'] = {
                        'week': week,
                        'users': [r['username'] for r in sent]}
        except Exception as exc:
            conn.rollback()
            result['errors']['digest'] = \
                f'{type(exc).__name__}: {exc}'[:300]
        # Phase 10 daily self-test schedule (OFF by default). Runs
        # after this connection closes its work: run_selftest_db
        # builds its own in-process app around the database.
        try:
            from . import phase10
            cfg10 = phase10.config()
            if cfg10['selftest_schedule_enabled'] and \
                    cfg10['selftest_enabled']:
                local = now.astimezone()
                day = local.date().isoformat()
                due = (local.hour >= cfg10['selftest_hour']
                       and ops.get_state(
                           conn, 'last_selftest_date') != day)
                if due:
                    ops.set_state(conn, 'last_selftest_date', day)
                    conn.commit()
                    result['selftest'] = phase10.run_selftest_db(
                        db_path, actor='system')
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            result['errors']['selftest'] = \
                f'{type(exc).__name__}: {exc}'[:300]
    finally:
        conn.close()
    return result


def run_once(db_path: str, cfg: Optional[dict] = None,
             now: Optional[datetime] = None,
             owner: Optional[str] = None,
             **kwargs) -> dict:
    """Lease-guarded single pass (CLI / tests). When another holder
    owns the lease this returns immediately with ``lease_held``
    true and runs nothing — the second-runner no-op."""
    cfg = cfg or ops.resolve_config({'DB_PATH': db_path})
    now = now or datetime.now(timezone.utc)
    owner = owner or f'{os.getpid()}:{uuid.uuid4().hex[:12]}'
    conn = dbmod.connect(db_path)
    try:
        try:
            acquired = _acquire_lease(conn, owner, now)
        except sqlite3.OperationalError:
            return {'lease_held': True, 'owner': owner}
        if not acquired:
            return {'lease_held': True, 'owner': owner}
        try:
            result = run_jobs(db_path, cfg, now=now, **kwargs)
            result['lease_held'] = False
            result['owner'] = owner
            return result
        finally:
            _release_lease(conn, owner)
    finally:
        conn.close()


class OpsScheduler:
    """Single background thread: due jobs every poll interval,
    lease-guarded so a second server worker idles."""

    def __init__(self, db_path: str, cfg: Optional[dict] = None):
        self.db_path = db_path
        self.cfg = cfg or ops.resolve_config({'DB_PATH': db_path})
        self.owner = f'{os.getpid()}:{uuid.uuid4().hex[:12]}'
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._loop, name='ops-scheduler', daemon=True)
        self.holds_lease = False

    def start(self) -> 'OpsScheduler':
        self._thread.start()
        return self

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._tick()
            except Exception:
                # Job failures are audited/alerted per job; the
                # scheduler itself must keep polling.
                pass
            self._stop.wait(self.cfg['poll_seconds'])

    def _tick(self) -> None:
        now = datetime.now(timezone.utc)
        conn = dbmod.connect(self.db_path)
        try:
            if self.holds_lease:
                _renew_lease(conn, self.owner, now)
            elif not _acquire_lease(conn, self.owner, now):
                return  # another worker holds it; idle
            self.holds_lease = True
        except sqlite3.OperationalError:
            return
        finally:
            conn.close()
        run_jobs(self.db_path, self.cfg, now=now)

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=10)
        if self.holds_lease:
            conn = dbmod.connect(self.db_path)
            try:
                _release_lease(conn, self.owner)
            finally:
                conn.close()
            self.holds_lease = False

    @property
    def alive(self) -> bool:
        return self._thread.is_alive()


def start_scheduler(db_path: str,
                    cfg: Optional[dict] = None) -> OpsScheduler:
    return OpsScheduler(db_path, cfg).start()


# ------------------------------------------------------------ SIGTERM
_signal_target: dict = {}
_signal_installed = False


def install_signal_handlers(db_path: str,
                            cfg: Optional[dict] = None) -> bool:
    """Install the SIGTERM graceful-shutdown handler.

    Called by the app factory only in the serving path (never in
    TESTING, only on the main thread). On SIGTERM the handler
    stops accepting work (ops flag), drains the outbox briefly and
    checkpoints the WAL, then restores the default handler and
    re-raises the signal so the server (gunicorn/waitress) exits
    with its normal semantics. Returns True when installed."""
    global _signal_installed
    if threading.current_thread() is not threading.main_thread():
        return False
    _signal_target['db_path'] = db_path
    _signal_target['cfg'] = cfg or ops.resolve_config(
        {'DB_PATH': db_path})
    if _signal_installed:
        return True

    def _handler(signum, _frame):
        try:
            ops.begin_shutdown(_signal_target['db_path'],
                               _signal_target['cfg'])
        finally:
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)

    try:
        signal.signal(signal.SIGTERM, _handler)
    except (ValueError, OSError):
        return False
    _signal_installed = True
    return True
