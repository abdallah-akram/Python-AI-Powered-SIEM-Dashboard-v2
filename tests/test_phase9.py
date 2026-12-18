"""Phase 9 operational hardening tests.

No external service is contacted: off-box upload uses an injected
fake transport, backups/retention run against temp directories,
and the scheduler is driven through explicit run_once() calls
(never a background thread).
"""
import gzip
import hashlib
import hmac
import json
import os
import sys
import tempfile
import time
import unittest
from collections import namedtuple
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from werkzeug.security import generate_password_hash  # noqa: E402

from siem_dashboard import cli, create_app, notify, ops, scheduler  # noqa: E402
from siem_dashboard import db as dbmod  # noqa: E402

PW = 'Synthetic-Phase9-123!'
_HASH = generate_password_hash(PW)
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)


class Phase9Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = self.tmp.name
        self.db = os.path.join(self.data_dir, 'test.db')
        self.app = self.make_app()
        self.seed()
        self._seq = 0

    def tearDown(self):
        ops.reset_shutdown_state()
        self.tmp.cleanup()

    def make_app(self, **extra):
        config = {'DB_PATH': self.db, 'DATA_DIR': self.data_dir,
                  'SECRET_KEY': 't', 'TESTING': True}
        config.update(extra)
        return create_app(config)

    def seed(self):
        c = dbmod.connect(self.db)
        self.users = {}
        for name, role in (('admin', 'Admin'),
                           ('analyst', 'Analyst'),
                           ('viewer', 'Viewer')):
            cur = c.execute(
                'INSERT INTO users(username,password_hash,role,'
                'created_at) VALUES(?,?,?,?)',
                (name, _HASH, role, dbmod.now_iso()))
            self.users[name] = cur.lastrowid
        secret, salt = 'secret-alpha', 'salt-alpha'
        cur = c.execute(
            'INSERT INTO targets(name,url,key_id,key_salt,key_hash,'
            'created_at) VALUES(?,?,?,?,?,?)',
            ('AlphaSite', 'https://example.invalid', 'keyalpha',
             salt,
             hashlib.sha256((salt + secret).encode()).hexdigest(),
             dbmod.now_iso()))
        self.target_id = cur.lastrowid
        self.api_key = f'keyalpha.{secret}'
        # Global notification channel (enqueue never decrypts, so a
        # placeholder config is fine for outbox assertions).
        cur = c.execute(
            'INSERT INTO notification_channels(target_id,user_scope,'
            'kind,config_enc,min_severity,created_by,created_at) '
            'VALUES(NULL,?,?,?,?,?,?)',
            ('global', 'webhook', 'placeholder', 'low', 'admin',
             dbmod.now_iso()))
        self.channel_id = cur.lastrowid
        c.commit()
        c.close()

    def conn(self):
        return dbmod.connect(self.db)

    def cfg(self, **extra):
        base = {'DB_PATH': self.db, 'DATA_DIR': self.data_dir}
        base.update(extra)
        return ops.resolve_config(base)

    @staticmethod
    def csrf(client):
        with client.session_transaction() as sess:
            return sess['csrf']

    def login(self, username, app=None):
        client = (app or self.app).test_client()
        client.get('/login')
        resp = client.post('/login', data={
            'username': username, 'password': PW,
            'csrf_token': self.csrf(client)})
        self.assertEqual(resp.status_code, 302, username)
        return client

    def ingest(self, client):
        self._seq += 1
        body = json.dumps({
            'event_id': f'p9-{self._seq}-{time.time_ns()}',
            'event_type': 'login_success', 'username': 'alice',
            'source_ip': '41.32.0.10'}).encode()
        ts = str(int(time.time()))
        sig = hmac.new(self.api_key.encode(),
                       ts.encode() + b'.' + body,
                       hashlib.sha256).hexdigest()
        return client.post('/api/v2/ingest', data=body, headers={
            'X-API-Key': self.api_key, 'X-Timestamp': ts,
            'X-Signature': sig,
            'Content-Type': 'application/json'})

    def outbox_kinds(self):
        c = self.conn()
        try:
            return [r[0] for r in c.execute(
                'SELECT event_kind FROM notification_outbox '
                'ORDER BY id')]
        finally:
            c.close()

    # ------------------------------------------------------- rotation
    def test_rotation_daily_weekly_and_last_good(self):
        backup_dir = os.path.join(self.data_dir, 'backups')
        os.makedirs(backup_dir, exist_ok=True)
        names = []
        for days_ago in range(0, 40):
            when = NOW - timedelta(days=days_ago)
            name = 'siem-auto-%s.db' % when.strftime('%Y%m%dT%H%M%SZ')
            with open(os.path.join(backup_dir, name), 'wb') as fh:
                fh.write(b'x')
            with open(os.path.join(backup_dir, name)
                      + '.meta.json', 'w') as fh:
                fh.write('{}')
            names.append(name)
        for protected in ('pre-migration-20260101T000000Z-1.db',
                          'pre-restore-20260101T000000Z.db',
                          'siem-20260101T000000Z.db'):
            with open(os.path.join(backup_dir, protected),
                      'wb') as fh:
                fh.write(b'x')
        deleted = ops.rotate_backups(backup_dir, 7, 4)
        remaining = set(os.listdir(backup_dir))
        # Newest 7 days kept; weekly representatives beyond that
        # kept; the rest rotated away with their sidecars.
        for name in names[:7]:
            self.assertIn(name, remaining)
        self.assertIn(names[0], remaining)  # last good / newest
        self.assertTrue(deleted)
        self.assertLess(len([n for n in remaining
                             if n.startswith('siem-auto-')]), 40)
        for name in deleted:
            self.assertNotIn(name, remaining)
            self.assertNotIn(name + '.meta.json', remaining)
        for protected in ('pre-migration-20260101T000000Z-1.db',
                          'pre-restore-20260101T000000Z.db',
                          'siem-20260101T000000Z.db'):
            self.assertIn(protected, remaining)
        # A single scheduled backup is never rotated away.
        single = os.path.join(self.data_dir, 'single')
        os.makedirs(single)
        only = 'siem-auto-20200101T000000Z.db'
        with open(os.path.join(single, only), 'wb') as fh:
            fh.write(b'x')
        self.assertEqual(ops.rotate_backups(single, 7, 4), [])
        self.assertIn(only, os.listdir(single))

    # ---------------------------------------------- encrypted backups
    def test_encrypted_backup_restore_and_verify(self):
        key = notify.generate_key()
        cfg = self.cfg(SIEM_BACKUP_ENCRYPTION_KEY=key)
        client = self.login('admin')
        self.assertEqual(self.ingest(client).status_code, 202)
        result = ops.create_backup(self.db, cfg, now=NOW,
                                   scheduled=True)
        self.assertTrue(result['encrypted'])
        self.assertTrue(result['path'].endswith('.db.enc'))
        with open(result['path'], 'rb') as fh:
            self.assertNotEqual(fh.read(15), b'SQLite format 3')
        verified = ops.verify_backup(result['path'], cfg=cfg,
                                     live_db_path=self.db, now=NOW)
        self.assertTrue(verified['ok'])
        self.assertTrue(verified['counts_match'])
        self.assertEqual(verified['table_counts']['events'], 1)
        restored = os.path.join(self.data_dir, 'restored.db')
        ops.restore_db(result['path'], restored,
                       encryption_key=key)
        c = dbmod.connect(restored)
        self.assertEqual(c.execute(
            'SELECT COUNT(*) FROM events').fetchone()[0], 1)
        c.close()
        # Wrong key / missing key refuse honestly.
        wrong = self.cfg(SIEM_BACKUP_ENCRYPTION_KEY=
                         notify.generate_key())
        with self.assertRaises(ops.OpsError):
            ops.verify_backup(result['path'], cfg=wrong)
        with self.assertRaises(ops.OpsError):
            ops.verify_backup(result['path'], cfg=self.cfg())
        c = self.conn()
        self.assertEqual(ops.get_state(
            c, 'last_backup_verified_at'),
            NOW.isoformat(timespec='seconds'))
        c.close()

    def test_verify_backup_corrupted_fails_and_cli(self):
        cfg = self.cfg()
        result = ops.create_backup(self.db, cfg, now=NOW)
        # CLI success path records last-verified.
        rc = cli.main(['verify-backup', result['path'],
                       '--db', self.db])
        self.assertEqual(rc, 0)
        # Corrupt the file: sha256 sidecar catches it.
        with open(result['path'], 'r+b') as fh:
            fh.seek(100)
            fh.write(b'CORRUPTED!')
        with self.assertRaises(ops.OpsError):
            ops.verify_backup(result['path'], cfg=cfg)
        rc = cli.main(['verify-backup', result['path'],
                       '--db', self.db])
        self.assertEqual(rc, 2)
        # Corruption without a sidecar fails the restore drill.
        plain = os.path.join(self.data_dir, 'plain.db')
        ops.backup_db(self.db, plain)
        with open(plain, 'wb') as fh:
            fh.write(b'not a database at all' * 100)
        with self.assertRaises(ops.OpsError):
            ops.verify_backup(plain, cfg=cfg)
        with self.assertRaises(ops.OpsError):
            ops.verify_backup(
                os.path.join(self.data_dir, 'missing.db'), cfg=cfg)

    def test_offbox_upload_fake_transport_and_partial_config(self):
        sent = []
        cfg = self.cfg(SIEM_BACKUP_S3_BUCKET='backups',
                       SIEM_BACKUP_S3_ACCESS_KEY='ak',
                       SIEM_BACKUP_S3_SECRET_KEY='sk',
                       SIEM_BACKUP_S3_ENDPOINT=
                       'https://storage.example.invalid',
                       SIEM_BACKUP_S3_PREFIX='siem/prod',
                       # Pre-push audit: plaintext off-box upload
                       # needs the explicit waiver (no backup
                       # encryption key in this fixture).
                       SIEM_BACKUP_ALLOW_PLAINTEXT_OFFBOX='1')
        result = ops.create_backup(
            self.db, cfg, now=NOW, scheduled=True,
            transport=lambda path, key, c: sent.append(key))
        self.assertEqual(result['offbox_error'], '')
        self.assertEqual(len(sent), 2)  # backup + metadata sidecar
        self.assertTrue(all(k.startswith('siem/prod/siem-auto-')
                            for k in sent))
        # Partial config: local backup stands, error is reported.
        partial = self.cfg(SIEM_BACKUP_S3_BUCKET='backups')
        result = ops.create_backup(
            self.db, partial,
            now=NOW + timedelta(seconds=5), scheduled=True)
        self.assertTrue(os.path.exists(result['path']))
        self.assertIn('partially configured',
                      result['offbox_error'])
        # v4 Phase 5: the client library is pinned in
        # requirements so the shipped image can always upload.
        with open(os.path.join(os.path.dirname(__file__), '..',
                               'requirements.txt')) as fh:
            self.assertIn('boto3==', fh.read())

    def test_backup_failure_alerts_deduped(self):
        blocker = os.path.join(self.data_dir, 'not-a-dir')
        with open(blocker, 'w') as fh:
            fh.write('x')
        cfg = self.cfg(SIEM_BACKUP_DIR=blocker)
        c = self.conn()
        ops.set_state(c, 'last_retention_date',
                      NOW.astimezone().date().isoformat())
        c.commit()
        c.close()
        for _ in range(2):
            result = scheduler.run_jobs(
                self.db, cfg, now=NOW, force_backup=True)
            self.assertIn('backup', result['errors'])
        self.assertEqual(
            self.outbox_kinds().count('backup_failed'), 1)

    # ---------------------------------------------------------- status
    def test_status_admin_only_fields_and_health_minimal(self):
        client = self.app.test_client()
        health = client.get('/health')
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json(), {'status': 'ok'})
        self.assertEqual(client.get('/api/v2/status').status_code,
                         401)
        self.assertEqual(client.get('/status').status_code, 302)
        for role in ('analyst', 'viewer'):
            other = self.login(role)
            self.assertEqual(
                other.get('/api/v2/status').status_code, 403)
            self.assertEqual(other.get('/status').status_code, 403)
        admin = self.login('admin')
        resp = admin.get('/api/v2/status')
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data['database']['schema_version'], 14)
        self.assertTrue(data['database']['writable'])
        self.assertIn('wal_bytes', data['database'])
        self.assertIsNotNone(data['disk']['used_pct'])
        self.assertIn('last_backup_age_seconds', data['backup'])
        self.assertIn('last_verified_at', data['backup'])
        self.assertTrue(data['backup']['verify_overdue'])
        self.assertIn('pending', data['outbox'])
        self.assertIn('oldest_pending_at', data['outbox'])
        self.assertIn('city_db', data['geo'])
        self.assertEqual(data['models']['ai']['state'],
                         'not_trained')
        self.assertIn('lease', data['scheduler'])
        self.assertIn('ops_scheduler', data['workers'])
        # No secret material anywhere in the payload.
        self.assertNotIn('secret_key', json.dumps(data))
        page = admin.get('/status')
        self.assertEqual(page.status_code, 200)
        self.assertIn('Last verified restore',
                      page.get_data(as_text=True))
        c = self.conn()
        audits = [r[0] for r in c.execute(
            "SELECT detail FROM audit_log WHERE "
            "action='ops_status_viewed' ORDER BY id")]
        c.close()
        self.assertEqual(audits, ['api', 'page'])

    def test_disk_and_verify_alerts_deduped(self):
        usage = namedtuple('usage', 'total used free')
        cfg = self.cfg()
        c = self.conn()
        with mock.patch.object(
                ops.shutil, 'disk_usage',
                return_value=usage(100, 90, 10)):
            for _ in range(2):
                scheduler.check_disk_and_verify(c, cfg, NOW)
                c.commit()
        c.close()
        kinds = self.outbox_kinds()
        self.assertEqual(kinds.count('disk_usage'), 1)
        self.assertEqual(kinds.count('backup_verify_overdue'), 1)

    # -------------------------------------------------------- shutdown
    def test_graceful_shutdown_drains_checkpoints_and_gates(self):
        c = self.conn()
        c.execute(
            'INSERT INTO notification_outbox(channel_id,event_kind,'
            'dedup_key,payload_json,status,next_attempt_at,'
            'created_at) VALUES(?,?,?,?,?,?,?)',
            (self.channel_id, 'test', 'p9-drain',
             json.dumps({'text': 'hi', 'severity': 'medium'}),
             'pending', dbmod.now_iso(), dbmod.now_iso()))
        c.commit()
        c.close()
        cfg = self.cfg()
        with mock.patch.object(notify, 'deliver',
                               return_value=None):
            result = ops.begin_shutdown(self.db, cfg,
                                        drain_timeout=5)
        self.assertEqual(result['drained']['sent'], 1)
        self.assertIn('checkpointed_pages', result['checkpoint'])
        self.assertTrue(ops.is_shutting_down())
        client = self.app.test_client()
        health = client.get('/health')
        self.assertEqual(health.status_code, 503)
        self.assertEqual(health.get_json(), {'status': 'degraded'})
        self.assertEqual(client.get('/login').status_code, 503)
        self.assertEqual(
            client.post('/api/v2/ingest').status_code, 503)
        ops.reset_shutdown_state()
        self.assertEqual(client.get('/health').status_code, 200)

    def test_signal_handlers_not_installed_in_testing(self):
        before = scheduler._signal_installed
        self.make_app()
        self.assertEqual(scheduler._signal_installed, before)
        self.assertIsNone(self.app.extensions['ops_scheduler'])

    # ------------------------------------------------------- retention
    def test_retention_batches_archive_and_audit_preserved(self):
        old = (NOW - timedelta(days=90)).isoformat(
            timespec='seconds')
        recent = (NOW - timedelta(days=1)).isoformat(
            timespec='seconds')
        c = self.conn()
        for i in range(5):
            c.execute(
                'INSERT INTO events(event_id,target_id,ts,'
                'received_at,event_type) VALUES(?,?,?,?,?)',
                (f'old-{i}', self.target_id, old, old,
                 'login_success'))
        c.execute(
            'INSERT INTO events(event_id,target_id,ts,received_at,'
            'event_type) VALUES(?,?,?,?,?)',
            ('recent-1', self.target_id, recent, recent,
             'login_success'))
        incident_ids = []
        for noted in (False, True):
            cur = c.execute(
                'INSERT INTO incidents(dedup_key,target_id,title,'
                'severity,risk_score,reasons,first_seen,last_seen) '
                'VALUES(?,?,?,?,?,?,?,?)',
                (f'old-inc-{noted}', self.target_id, 'Old',
                 'high', 50, '[]', old, old))
            incident_ids.append(cur.lastrowid)
            if noted:
                c.execute(
                    'INSERT INTO incident_notes(incident_id,author,'
                    'body,created_at) VALUES(?,?,?,?)',
                    (cur.lastrowid, 'admin', 'evidence', old))
        c.execute(
            'INSERT INTO rule_hits(rule_id,dedup_key,target_id,'
            'first_seen,last_seen) VALUES(?,?,?,?,?)',
            ('r1', 'hit-1', self.target_id, old, old))
        c.execute(
            'INSERT INTO risk_events(target_id,entity_type,'
            'entity_key,rule_id,points,ts) VALUES(?,?,?,?,?,?)',
            (self.target_id, 'user', 'alice', 'r1', 10, old))
        c.execute(
            'INSERT INTO notification_log(channel_id,kind,'
            'event_kind,status,created_at) VALUES(?,?,?,?,?)',
            (self.channel_id, 'webhook', 'test', 'sent', old))
        c.execute(
            'INSERT INTO ip_enrichment(ip,fetched_at,expires_at) '
            'VALUES(?,?,?)', ('41.32.0.10', old, old))
        c.execute(
            'INSERT INTO audit_log(actor,action,detail,created_at) '
            'VALUES(?,?,?,?)', ('admin', 'old_action', '', old))
        c.commit()
        archive_dir = os.path.join(self.data_dir, 'archive')
        cfg = self.cfg(
            SIEM_RETENTION_DAYS='30',
            SIEM_RETENTION_BATCH_SIZE='2',
            SIEM_ARCHIVE_DIR=archive_dir)
        result = ops.retention_run(c, cfg, now=NOW)
        self.assertEqual(result['events'], 5)
        self.assertEqual(result['incidents'], 1)
        self.assertEqual(result['retained_noted_incidents'], 1)
        self.assertEqual(result['rule_hits'], 1)
        self.assertEqual(result['risk_events'], 1)
        self.assertEqual(result['notification_log'], 1)
        self.assertEqual(result['ip_enrichment'], 1)
        self.assertEqual(result['audit_rows_deleted'], 0)
        self.assertGreater(result['batches'], 1)
        remaining = {r[0] for r in c.execute(
            'SELECT event_id FROM events')}
        self.assertEqual(remaining, {'recent-1'})
        self.assertEqual(c.execute(
            'SELECT COUNT(*) FROM incidents').fetchone()[0], 1)
        self.assertEqual(c.execute(
            "SELECT COUNT(*) FROM audit_log WHERE "
            "action='old_action'").fetchone()[0], 1)
        c.close()
        self.assertTrue(result['archive_files'])
        event_archives = [p for p in result['archive_files']
                          if os.path.basename(p).startswith('retention-events-')]
        lines = []
        for path in event_archives:
            with gzip.open(path, 'rt', encoding='utf-8') as fh:
                lines += fh.read().strip().splitlines()
        self.assertEqual(len(lines), 5)
        self.assertIn('old-0', lines[0])

    def test_retention_and_purge_cli(self):
        old = (datetime.now(timezone.utc)
               - timedelta(days=90)).isoformat(timespec='seconds')
        c = self.conn()
        c.execute(
            'INSERT INTO events(event_id,target_id,ts,received_at,'
            'event_type) VALUES(?,?,?,?,?)',
            ('cli-old', self.target_id, old, old, 'login_success'))
        c.commit()
        c.close()
        with mock.patch.dict(os.environ,
                             {'SIEM_RETENTION_DAYS': '30'}):
            self.assertEqual(
                cli.main(['retention-run', '--db', self.db]), 0)
        c = self.conn()
        self.assertEqual(c.execute(
            'SELECT COUNT(*) FROM events').fetchone()[0], 0)
        c.close()
        # Existing purge CLI keeps working.
        self.assertEqual(cli.main(
            ['purge', '--db', self.db, '--retention-days', '30']),
            0)

    # ------------------------------------------------------- scheduler
    def test_scheduler_lease_second_runner_noops(self):
        cfg = self.cfg()
        c = self.conn()
        self.assertTrue(scheduler._acquire_lease(
            c, 'other-owner', datetime.now(timezone.utc)))
        c.close()
        result = scheduler.run_once(self.db, cfg=cfg,
                                    force_backup=True)
        self.assertTrue(result['lease_held'])
        self.assertFalse(os.path.isdir(
            os.path.join(self.data_dir, 'backups')) and
            ops.list_scheduled_backups(
                os.path.join(self.data_dir, 'backups')))
        c = self.conn()
        scheduler._release_lease(c, 'other-owner')
        c.close()
        result = scheduler.run_once(self.db, cfg=cfg,
                                    force_backup=True)
        self.assertFalse(result['lease_held'])
        self.assertIsNotNone(result['backup'])
        self.assertEqual(result['errors'], {})

    def test_backup_due_logic(self):
        cfg = self.cfg(SIEM_BACKUP_HOUR='0')
        c = self.conn()
        self.assertTrue(scheduler._backup_due(c, cfg, NOW))
        ops.set_state(c, 'last_backup_date',
                      NOW.astimezone().date().isoformat())
        c.commit()
        self.assertFalse(scheduler._backup_due(c, cfg, NOW))
        disabled = self.cfg(SIEM_BACKUP_ENABLED='0',
                            SIEM_BACKUP_HOUR='0')
        self.assertFalse(scheduler._backup_due(
            c, disabled, NOW + timedelta(days=1)))
        local_hour = NOW.astimezone().hour
        if local_hour < 23:
            later = self.cfg(SIEM_BACKUP_HOUR=str(local_hour + 1))
            self.assertFalse(scheduler._backup_due(
                c, later, NOW + timedelta(days=1)))
        c.close()

    # ------------------------------------------------------- migration
    def test_migration_user_version_and_ops_state(self):
        client = self.login('admin')
        self.assertEqual(self.ingest(client).status_code, 202)
        # Simulate a pre-Phase-9 database.
        c = self.conn()
        c.execute('DROP TABLE ops_state')
        c.execute('PRAGMA user_version = 0')
        c.commit()
        c.close()
        backup_dir = os.path.join(self.data_dir, 'backups')
        before = set(os.listdir(backup_dir)) \
            if os.path.isdir(backup_dir) else set()
        app = self.make_app()
        after = set(os.listdir(backup_dir))
        self.assertTrue(after - before,
                        'pre-migration backup taken')
        c = self.conn()
        tables = {r[0] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn('ops_state', tables)
        self.assertEqual(c.execute(
            'PRAGMA user_version').fetchone()[0], 14)
        self.assertEqual(c.execute(
            'SELECT COUNT(*) FROM events').fetchone()[0], 1)
        c.close()
        # Existing admin login + API key ingest survive unchanged.
        client2 = self.login('admin', app=app)
        self.assertEqual(self.ingest(client2).status_code, 202)
        # Reopening a current database takes no new backup.
        before = set(os.listdir(backup_dir))
        self.make_app()
        self.assertEqual(set(os.listdir(backup_dir)), before)


if __name__ == '__main__':
    unittest.main()
