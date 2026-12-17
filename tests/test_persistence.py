"""Persistence: redeploys must not wipe admin/targets/keys/events.

Simulates a redeploy by building a FRESH app instance against the
same data directory and proving the previously issued API key still
ingests, the admin still logs in, prior events survive and
first-admin setup stays disabled. Also covers path resolution,
pre-migration auto-backups and backup/restore of full state.
Synthetic data in temp dirs only; nothing leaves the machine.
"""
import glob
import importlib.util
import os
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from siem_dashboard import db as dbmod  # noqa: E402
from siem_dashboard import ops  # noqa: E402
from siem_dashboard.app import create_app, create_user  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    'api_client',
    os.path.join(os.path.dirname(__file__), '..', 'scripts',
                 'api_client.py'))
api_client = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api_client)

ADMIN_PW = 'Synthetic-Admin-123!'
_ENV_KEYS = ('SIEM_DB_PATH', 'SIEM_DATA_DIR', 'SIEM_MODEL_PATH',
             'SIEM_AI_MODEL_PATH')


def _clean_env():
    env = {k: v for k, v in os.environ.items() if k not in _ENV_KEYS}
    return mock.patch.dict(os.environ, env, clear=True)


class PersistenceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = os.path.join(self.tmp.name, 'data')
        self._env = _clean_env()
        self._env.start()

    def tearDown(self):
        self._env.stop()
        self.tmp.cleanup()

    # helpers ------------------------------------------------------
    def make_app(self, data_dir=None):
        return create_app({
            'TESTING': True,
            'DATA_DIR': data_dir or self.data_dir,
            'SECRET_KEY': 'test-secret',
            'LAB_MODE': False,
        })

    def login(self, client):
        client.get('/login')
        with client.session_transaction() as sess:
            csrf = sess['csrf']
        resp = client.post('/login', data={
            'username': 'admin', 'password': ADMIN_PW,
            'csrf_token': csrf})
        self.assertEqual(resp.status_code, 302)
        return client

    def make_target(self, client, name='demo-site'):
        with client.session_transaction() as sess:
            csrf = sess['csrf']
        resp = client.post('/targets', data={
            'name': name, 'url': '', 'csrf_token': csrf})
        m = re.search(r'([0-9a-f]{12}\.[A-Za-z0-9_\-]{20,})',
                      resp.get_data(as_text=True))
        self.assertIsNotNone(m, 'target key not shown once')
        return m.group(1)

    def ingest(self, client, api_key, event):
        req = api_client.build_request('http://127.0.0.1:5000',
                                       api_key, event)
        return client.post('/api/v2/ingest', data=req.data,
                           headers=dict(req.header_items()))

    def seed_state(self):
        """App + admin + target + one event. Returns the API key."""
        app = self.make_app()
        create_user(app.config['DB_PATH'], 'admin', ADMIN_PW, 'Admin')
        client = self.login(app.test_client())
        api_key = self.make_target(client)
        resp = self.ingest(client, api_key, {
            'event_id': 'evt-before-redeploy',
            'event_type': 'login_success', 'username': 'test_user',
            'source_ip': '203.0.113.7'})
        self.assertEqual(resp.status_code, 202)
        return app, api_key

    # redeploy simulation ------------------------------------------
    def test_redeploy_keeps_admin_target_key_and_events(self):
        app, api_key = self.seed_state()
        self.assertTrue(app.config['DB_PATH'].startswith(self.data_dir))
        self.assertTrue(app.config['MODEL_PATH'].startswith(
            self.data_dir))
        self.assertTrue(app.config['AI_MODEL_PATH'].startswith(
            self.data_dir))

        # Fresh process/app instance, same data directory = redeploy.
        app2 = self.make_app()
        client2 = app2.test_client()
        # First-admin setup stays disabled: no re-setup needed.
        self.assertEqual(client2.get('/setup').status_code, 404)
        # Same admin credentials still log in.
        self.login(client2)
        # Target still exists.
        page = client2.get('/targets')
        self.assertIn(b'demo-site', page.data)
        # Previously issued API key still ingests (no re-linking).
        resp = self.ingest(client2, api_key, {
            'event_id': 'evt-after-redeploy',
            'event_type': 'login_success', 'username': 'test_user',
            'source_ip': '203.0.113.7'})
        self.assertEqual(resp.status_code, 202)
        # Prior events still present.
        conn = sqlite3.connect(app2.config['DB_PATH'])
        try:
            ids = {r[0] for r in conn.execute(
                'SELECT event_id FROM events')}
        finally:
            conn.close()
        self.assertEqual(ids, {'evt-before-redeploy',
                               'evt-after-redeploy'})

    def test_unwritable_data_dir_fails_loudly(self):
        blocker = os.path.join(self.tmp.name, 'blocker')
        with open(blocker, 'w', encoding='utf-8') as fh:
            fh.write('not a directory')
        with self.assertRaises(RuntimeError):
            self.make_app(os.path.join(blocker, 'data'))

    # path resolution ----------------------------------------------
    def test_resolve_paths_precedence(self):
        with mock.patch.dict(os.environ,
                             {'SIEM_DATA_DIR': '/srv/siem'}):
            data_dir, db_path = dbmod.resolve_paths()
        self.assertEqual((data_dir, db_path),
                         ('/srv/siem', '/srv/siem/siem_dashboard.db'))
        with mock.patch.dict(os.environ, {
                'SIEM_DATA_DIR': '/srv/siem',
                'SIEM_DB_PATH': '/elsewhere/custom.db'}):
            data_dir, db_path = dbmod.resolve_paths()
        self.assertEqual(db_path, '/elsewhere/custom.db')
        self.assertEqual(data_dir, '/elsewhere')
        # Explicit config beats environment.
        with mock.patch.dict(os.environ,
                             {'SIEM_DB_PATH': '/elsewhere/custom.db'}):
            data_dir, db_path = dbmod.resolve_paths(
                {'DATA_DIR': '/cfg/data'})
        self.assertEqual(db_path, '/cfg/data/siem_dashboard.db')

    def test_resolve_paths_default_and_legacy(self):
        cwd = os.getcwd()
        os.chdir(self.tmp.name)
        try:
            data_dir, db_path = dbmod.resolve_paths()
            self.assertEqual((data_dir, db_path),
                             ('data', os.path.join(
                                 'data', 'siem_dashboard.db')))
            # Legacy pre-data-directory database keeps being used.
            with open('siem_dashboard.db', 'w', encoding='utf-8') as fh:
                fh.write('')
            data_dir, db_path = dbmod.resolve_paths()
            self.assertEqual(db_path, 'siem_dashboard.db')
        finally:
            os.chdir(cwd)

    # pre-migration auto-backup -------------------------------------
    def _legacy_db(self):
        os.makedirs(self.data_dir, exist_ok=True)
        path = os.path.join(self.data_dir, 'siem_dashboard.db')
        conn = sqlite3.connect(path)
        conn.executescript("""
            CREATE TABLE users(id INTEGER PRIMARY KEY,
              username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
              role TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE targets(id INTEGER PRIMARY KEY,
              name TEXT NOT NULL, url TEXT DEFAULT '',
              key_id TEXT UNIQUE NOT NULL, key_salt TEXT NOT NULL,
              key_hash TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
              created_at TEXT NOT NULL, last_used_at TEXT);
            CREATE TABLE events(id INTEGER PRIMARY KEY,
              event_id TEXT UNIQUE NOT NULL, target_id INTEGER NOT NULL,
              ts TEXT NOT NULL, received_at TEXT NOT NULL,
              username TEXT DEFAULT '', source_ip TEXT DEFAULT '',
              event_type TEXT NOT NULL);
            INSERT INTO users VALUES(1,'admin','x','Admin','2026-01-01');
            INSERT INTO events VALUES(1,'evt-old',1,'2026-01-01',
              '2026-01-01','test_user','203.0.113.7','login_success');
        """)
        conn.commit()
        conn.close()
        return path

    def test_pre_migration_backup_taken_and_rotated(self):
        path = self._legacy_db()
        dbmod.init_db(path)
        backups = glob.glob(os.path.join(
            self.data_dir, 'backups', 'pre-migration-*.db'))
        self.assertEqual(len(backups), 1)
        # Backup holds the PRE-migration schema and the old rows.
        conn = sqlite3.connect(backups[0])
        try:
            cols = {r[1] for r in conn.execute(
                'PRAGMA table_info(events)')}
            self.assertNotIn('ingest_ip', cols)
            self.assertEqual(conn.execute(
                'SELECT username FROM users').fetchone()[0], 'admin')
        finally:
            conn.close()
        # Live DB migrated, rows preserved.
        conn = sqlite3.connect(path)
        try:
            cols = {r[1] for r in conn.execute(
                'PRAGMA table_info(events)')}
            self.assertIn('ingest_ip', cols)
            self.assertEqual(conn.execute(
                'SELECT event_id FROM events').fetchone()[0], 'evt-old')
        finally:
            conn.close()
        # No pending migrations -> no new backup on next startup.
        dbmod.init_db(path)
        self.assertEqual(len(glob.glob(os.path.join(
            self.data_dir, 'backups', 'pre-migration-*.db'))), 1)

    def test_no_backup_for_fresh_database(self):
        os.makedirs(self.data_dir, exist_ok=True)
        path = os.path.join(self.data_dir, 'siem_dashboard.db')
        dbmod.init_db(path)
        self.assertEqual(glob.glob(os.path.join(
            self.data_dir, 'backups', 'pre-migration-*.db')), [])

    def test_auto_backup_rotation_keeps_five(self):
        path = self._legacy_db()
        backup_dir = os.path.join(self.data_dir, 'backups')
        os.makedirs(backup_dir)
        now = time.time()
        for i in range(7):
            fake = os.path.join(
                backup_dir, f'pre-migration-2026010{i}T000000Z-1.db')
            with open(fake, 'w', encoding='utf-8') as fh:
                fh.write('old')
            os.utime(fake, (now - (7 - i) * 60, now - (7 - i) * 60))
        dbmod.auto_backup(path, self.data_dir)
        remaining = sorted(os.listdir(backup_dir))
        self.assertEqual(len(remaining), dbmod.AUTO_BACKUP_KEEP)
        self.assertNotIn('pre-migration-20260100T000000Z-1.db',
                         remaining)

    # backup / restore full state -----------------------------------
    def test_backup_restore_full_state(self):
        app, api_key = self.seed_state()
        backup_path = os.path.join(self.tmp.name, 'export.db')
        ops.backup_db(app.config['DB_PATH'], backup_path)

        restored_dir = os.path.join(self.tmp.name, 'restored')
        restored_db = os.path.join(restored_dir, 'siem_dashboard.db')
        ops.restore_db(backup_path, restored_db)

        app2 = self.make_app(restored_dir)
        client2 = app2.test_client()
        self.assertEqual(client2.get('/setup').status_code, 404)
        self.login(client2)
        self.assertIn(b'demo-site', client2.get('/targets').data)
        resp = self.ingest(client2, api_key, {
            'event_id': 'evt-after-restore',
            'event_type': 'login_success', 'username': 'test_user'})
        self.assertEqual(resp.status_code, 202)
        conn = sqlite3.connect(restored_db)
        try:
            ids = {r[0] for r in conn.execute(
                'SELECT event_id FROM events')}
        finally:
            conn.close()
        self.assertIn('evt-before-redeploy', ids)

    def test_restore_refuses_nonempty_without_overwrite(self):
        app, _ = self.seed_state()
        backup_path = os.path.join(self.tmp.name, 'export.db')
        ops.backup_db(app.config['DB_PATH'], backup_path)
        with self.assertRaises(FileExistsError):
            ops.restore_db(backup_path, app.config['DB_PATH'])
        # Explicit overwrite works and leaves a safety copy.
        ops.restore_db(backup_path, app.config['DB_PATH'],
                       overwrite=True)
        safety = glob.glob(os.path.join(
            self.data_dir, 'backups', 'pre-restore-*.db'))
        self.assertEqual(len(safety), 1)

    def test_restore_into_empty_database_needs_no_overwrite(self):
        app, _ = self.seed_state()
        backup_path = os.path.join(self.tmp.name, 'export.db')
        ops.backup_db(app.config['DB_PATH'], backup_path)
        # Fresh-redeploy state: app initialised an empty database.
        empty_dir = os.path.join(self.tmp.name, 'empty')
        empty_app = self.make_app(empty_dir)
        ops.restore_db(backup_path, empty_app.config['DB_PATH'])
        client = self.login(self.make_app(empty_dir).test_client())
        self.assertIn(b'demo-site', client.get('/targets').data)

    def test_backup_missing_source_fails(self):
        with self.assertRaises(FileNotFoundError):
            ops.backup_db(os.path.join(self.tmp.name, 'nope.db'),
                          os.path.join(self.tmp.name, 'out.db'))
        with self.assertRaises(FileNotFoundError):
            ops.restore_db(os.path.join(self.tmp.name, 'nope.db'),
                           os.path.join(self.tmp.name, 'out.db'))


if __name__ == '__main__':
    unittest.main()
