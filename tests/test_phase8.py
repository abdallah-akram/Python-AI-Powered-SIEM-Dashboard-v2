"""Phase 8 TOTP MFA + step-up tests.

No external service is contacted; authenticator codes are computed
locally with pyotp exactly as an authenticator app would. Each
test enrols fresh users so TOTP replay protection (a code can
never be reused) does not leak between tests: enrolment confirm
consumes the current time-step, so the next TOTP use in a test
uses the +1 step code (inside the +/-1 window), and further
logins use recovery codes.
"""
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import pyotp  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

from siem_dashboard import cli, create_app, mfa, notify  # noqa: E402
from siem_dashboard import db as dbmod  # noqa: E402
from siem_dashboard import scope as scopemod  # noqa: E402

PW = 'Synthetic-Phase8-123!'
_HASH = generate_password_hash(PW)
SECRET_RE = re.compile(r'<p class="mono">([A-Z2-7]{16,})</p>')
CODE_RE = re.compile(r'([A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4})')


def totp_at(secret, step_offset=0):
    return pyotp.TOTP(secret).at(time.time() + 30 * step_offset)


def wrong_code(secret):
    valid = {totp_at(secret, o) for o in (-1, 0, 1)}
    for candidate in ('000000', '111111', '222222', '333333'):
        if candidate not in valid:
            return candidate
    raise AssertionError('unreachable')


class Phase8Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = self.tmp.name
        self.db = os.path.join(self.data_dir, 'test.db')
        self.key = notify.generate_key()
        self.app = self.make_app()
        self.seed_users()
        self._seq = 0

    def tearDown(self):
        self.tmp.cleanup()

    def make_app(self, **extra):
        # MFA requirement defaults to admin since v4 Phase 5;
        # these fixtures opt out explicitly except where a test
        # passes SIEM_REQUIRE_MFA itself.
        config = {'DB_PATH': self.db, 'DATA_DIR': self.data_dir,
                  'SECRET_KEY': 't', 'TESTING': True,
                  'SIEM_ENCRYPTION_KEY': self.key,
                  'SIEM_REQUIRE_MFA': 'off'}
        config.update(extra)
        return create_app(config)

    def seed_users(self):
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
        scopemod.grant(c, self.users['analyst'], self.target_id,
                       'admin', dbmod.now_iso())
        c.commit()
        c.close()

    def conn(self):
        return dbmod.connect(self.db)

    @staticmethod
    def csrf(client):
        with client.session_transaction() as sess:
            return sess['csrf']

    def login(self, username, app=None, next_path=None):
        client = (app or self.app).test_client()
        client.get('/login')
        url = '/login' + (f'?next={next_path}' if next_path else '')
        resp = client.post(url, data={
            'username': username, 'password': PW,
            'csrf_token': self.csrf(client)})
        self.assertEqual(resp.status_code, 302, username)
        return client, resp

    def enroll(self, client):
        """Voluntary enrolment for a signed-in client.
        Returns (secret, recovery_codes)."""
        resp = client.post('/account/mfa/enroll',
                           data={'csrf_token': self.csrf(client),
                                 'password': PW})
        self.assertEqual(resp.status_code, 200)
        secret = SECRET_RE.search(
            resp.get_data(as_text=True)).group(1)
        resp = client.post('/account/mfa/enroll/confirm', data={
            'csrf_token': self.csrf(client),
            'code': totp_at(secret)})
        self.assertEqual(resp.status_code, 200)
        codes = CODE_RE.findall(resp.get_data(as_text=True))
        self.assertEqual(len(codes), 10)
        return secret, codes

    def challenge(self, client, code):
        return client.post('/mfa/challenge', data={
            'csrf_token': self.csrf(client), 'code': code})

    def audit_actions(self):
        c = self.conn()
        rows = [(r['actor'], r['action'], r['detail']) for r in
                c.execute('SELECT actor,action,detail FROM '
                          'audit_log ORDER BY id')]
        c.close()
        return rows

    # ------------------------------------------------------ enrolment
    def test_enrollment_confirm_invalid_then_valid(self):
        client, resp = self.login('admin')
        self.assertEqual(resp.headers['Location'], '/')
        resp = client.post('/account/mfa/enroll',
                           data={'csrf_token': self.csrf(client),
                                 'password': PW})
        html = resp.get_data(as_text=True)
        secret = SECRET_RE.search(html).group(1)
        self.assertIn('otpauth://totp/', html)
        # Invalid code: not enabled, honest error.
        resp = client.post('/account/mfa/enroll/confirm', data={
            'csrf_token': self.csrf(client),
            'code': wrong_code(secret)})
        self.assertEqual(resp.status_code, 400)
        c = self.conn()
        self.assertFalse(mfa.is_enabled(c, self.users['admin']))
        c.close()
        # Valid code activates and issues 10 recovery codes once.
        resp = client.post('/account/mfa/enroll/confirm', data={
            'csrf_token': self.csrf(client),
            'code': totp_at(secret)})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            len(CODE_RE.findall(resp.get_data(as_text=True))), 10)
        c = self.conn()
        self.assertTrue(mfa.is_enabled(c, self.users['admin']))
        c.close()
        # Re-enrolling while enabled is refused.
        resp = client.post('/account/mfa/enroll',
                           data={'csrf_token': self.csrf(client),
                                 'password': PW})
        self.assertEqual(resp.status_code, 302)

    def test_enrollment_refused_without_encryption_key(self):
        app = self.make_app(SIEM_ENCRYPTION_KEY='')
        client, _ = self.login('admin', app=app)
        page = client.get('/account/mfa').get_data(as_text=True)
        self.assertIn('SIEM_ENCRYPTION_KEY is not set', page)
        resp = client.post('/account/mfa/enroll',
                           data={'csrf_token': self.csrf(client),
                                 'password': PW})
        self.assertEqual(resp.status_code, 302)
        c = self.conn()
        self.assertFalse(mfa.is_enabled(c, self.users['admin']))
        self.assertFalse(
            mfa.get_state(c, self.users['admin'])['pending'])
        c.close()

    def test_secret_encrypted_at_rest_and_never_reshown(self):
        client, _ = self.login('admin')
        secret, codes = self.enroll(client)
        c = self.conn()
        row = c.execute('SELECT * FROM user_mfa WHERE user_id=?',
                        (self.users['admin'],)).fetchone()
        self.assertNotEqual(row['secret_enc'], secret)
        self.assertNotIn(secret, row['secret_enc'])
        from siem_dashboard import secretbox
        self.assertEqual(
            secretbox.decrypt_text(row['secret_enc'], self.key),
            secret)
        stored = c.execute(
            'SELECT salt, code_hash FROM mfa_recovery_codes '
            'WHERE user_id=?', (self.users['admin'],)).fetchall()
        self.assertEqual(len(stored), 10)
        for code in codes:
            raw = code.replace('-', '')
            for srow in stored:
                self.assertNotIn(raw, srow['code_hash'])
                self.assertNotIn(code, srow['salt'])
        c.close()
        # Never in audit, never re-shown on later pages.
        for _actor, _action, detail in self.audit_actions():
            self.assertNotIn(secret, detail or '')
            for code in codes:
                self.assertNotIn(code, detail or '')
        for path in ('/account/mfa', '/account', '/users',
                     '/audit-log', '/'):
            html = client.get(path).get_data(as_text=True)
            self.assertNotIn(secret, html, path)
            for code in codes:
                self.assertNotIn(code, html, path)

    # ---------------------------------------------------------- login
    def test_login_unchanged_when_mfa_off_and_not_enrolled(self):
        for name in ('admin', 'analyst', 'viewer'):
            client, resp = self.login(name)
            self.assertEqual(resp.headers['Location'], '/')
            self.assertEqual(client.get('/').status_code, 200)

    def test_login_challenge_and_replay_rejection(self):
        client, _ = self.login('admin')
        secret, codes = self.enroll(client)
        client2, resp = self.login('admin')
        self.assertEqual(resp.headers['Location'], '/mfa/challenge')
        # The confirm code cannot be replayed at login.
        resp = self.challenge(client2, totp_at(secret))
        self.assertEqual(resp.status_code, 401)
        self.assertIn('already used', resp.get_data(as_text=True))
        # Next step code works exactly once.
        resp = self.challenge(client2, totp_at(secret, 1))
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(client2.get('/').status_code, 200)
        client3, _ = self.login('admin')
        resp = self.challenge(client3, totp_at(secret, 1))
        self.assertEqual(resp.status_code, 401)  # replay
        resp = self.challenge(client3, codes[0])
        self.assertEqual(resp.status_code, 302)

    def test_pending_session_reaches_no_authenticated_route(self):
        client, _ = self.login('admin')
        secret, codes = self.enroll(client)
        pending, resp = self.login('admin')
        self.assertEqual(resp.headers['Location'], '/mfa/challenge')
        for path in ('/', '/incidents', '/events', '/users',
                     '/targets', '/account', '/account/mfa',
                     '/audit-log', '/notifications', '/assets'):
            resp = pending.get(path)
            self.assertEqual(resp.status_code, 302, path)
            self.assertEqual(resp.headers['Location'],
                             '/mfa/challenge', path)
        for path in ('/api/stats', '/api/health/detail',
                     '/api/stream'):
            self.assertEqual(pending.get(path).status_code, 401,
                             path)
        # A sensitive POST is not executed either.
        c = self.conn()
        key_before = c.execute(
            'SELECT key_id FROM targets WHERE id=?',
            (self.target_id,)).fetchone()['key_id']
        c.close()
        resp = pending.post(
            f'/targets/{self.target_id}/rotate',
            data={'csrf_token': self.csrf(pending)})
        self.assertEqual(resp.status_code, 302)
        c = self.conn()
        self.assertEqual(
            c.execute('SELECT key_id FROM targets WHERE id=?',
                      (self.target_id,)).fetchone()['key_id'],
            key_before)
        c.close()
        # Logout is reachable from the pending state.
        resp = pending.post('/logout',
                            data={'csrf_token': self.csrf(pending)})
        self.assertEqual(resp.headers['Location'], '/login')
        resp = pending.get('/mfa/challenge')
        self.assertEqual(resp.headers['Location'], '/login')

    def test_pending_expiry_and_session_version_invalidation(self):
        client, _ = self.login('admin')
        self.enroll(client)
        pending, _ = self.login('admin')
        with pending.session_transaction() as sess:
            sess['mfa_pending_at'] = time.time() - 3600
        resp = pending.get('/mfa/challenge')
        self.assertEqual(resp.headers['Location'], '/login')
        pending2, _ = self.login('admin')
        c = self.conn()
        c.execute('UPDATE users SET session_version='
                  'session_version+1 WHERE id=?',
                  (self.users['admin'],))
        c.commit()
        c.close()
        resp = pending2.get('/mfa/challenge')
        self.assertEqual(resp.headers['Location'], '/login')

    def test_require_modes(self):
        expectations = {
            'off': {'admin': '/', 'analyst': '/', 'viewer': '/'},
            'admin': {'admin': '/mfa/enroll', 'analyst': '/',
                      'viewer': '/'},
            'admin_analyst': {'admin': '/mfa/enroll',
                              'analyst': '/mfa/enroll',
                              'viewer': '/'},
            'all': {'admin': '/mfa/enroll',
                    'analyst': '/mfa/enroll',
                    'viewer': '/mfa/enroll'},
        }
        for mode, per_user in expectations.items():
            app = self.make_app(SIEM_REQUIRE_MFA=mode)
            for name, location in per_user.items():
                _client, resp = self.login(name, app=app)
                self.assertEqual(resp.headers['Location'], location,
                                 f'{mode}/{name}')
        # A typo mode is a startup/config error (pre-push audit,
        # fail closed): it must never silently disable MFA.
        with self.assertRaises(mfa.MfaError):
            self.make_app(SIEM_REQUIRE_MFA='admins')

    def test_forced_enrollment_completes_login(self):
        app = self.make_app(SIEM_REQUIRE_MFA='admin_analyst')
        client, resp = self.login('analyst', app=app)
        self.assertEqual(resp.headers['Location'], '/mfa/enroll')
        # Nothing else is reachable before enrolment.
        for path in ('/', '/incidents', '/account'):
            resp = client.get(path)
            self.assertEqual(resp.headers['Location'],
                             '/mfa/enroll', path)
        self.assertEqual(client.get('/api/stats').status_code, 401)
        resp = client.get('/mfa/enroll')
        self.assertEqual(resp.status_code, 200)
        self.assertIn('requires MFA', resp.get_data(as_text=True))
        secret, codes = self.enroll(client)
        self.assertEqual(client.get('/').status_code, 200)
        actions = [a for _u, a, _d in self.audit_actions()]
        self.assertIn('mfa_enrollment_required', actions)
        self.assertIn('mfa_enrolled', actions)
        # Next login is a normal challenge.
        client2, resp = self.login('analyst', app=app)
        self.assertEqual(resp.headers['Location'], '/mfa/challenge')
        resp = self.challenge(client2, codes[0])
        self.assertEqual(resp.status_code, 302)

    def test_setup_first_admin_forced_to_enroll(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = os.path.join(tmp.name, 'fresh.db')
        app = create_app({
            'DB_PATH': db, 'DATA_DIR': tmp.name, 'SECRET_KEY': 't',
            'TESTING': True, 'SIEM_ENCRYPTION_KEY': self.key,
            'SIEM_REQUIRE_MFA': 'admin'})
        client = app.test_client()
        self.assertEqual(client.get('/setup').status_code, 200)
        resp = client.post('/setup', data={
            'username': 'firstadmin', 'password': PW,
            'confirm': PW, 'csrf_token': self.csrf(client)})
        self.assertEqual(resp.headers['Location'], '/mfa/enroll')
        resp = client.get('/')
        self.assertEqual(resp.headers['Location'], '/mfa/enroll')
        secret, _codes = self.enroll(client)
        self.assertEqual(client.get('/').status_code, 200)

    def test_login_next_open_redirect_refused(self):
        for evil in ('//evil.example/phish',
                     'https://evil.example/', '/\\evil.example'):
            _client, resp = self.login('viewer', next_path=evil)
            self.assertEqual(resp.headers['Location'], '/', evil)

    # ------------------------------------------------- recovery codes
    def test_recovery_single_use_and_regenerate_invalidates(self):
        client, _ = self.login('admin')
        secret, codes = self.enroll(client)
        client2, _ = self.login('admin')
        self.assertEqual(
            self.challenge(client2, codes[0]).status_code, 302)
        client3, _ = self.login('admin')
        # Same code again: refused. Another code: works.
        self.assertEqual(
            self.challenge(client3, codes[0]).status_code, 401)
        self.assertEqual(
            self.challenge(client3, codes[1]).status_code, 302)
        # Regenerate: password + fresh TOTP required.
        resp = client.post('/account/mfa/recovery/regenerate',
                           data={'csrf_token': self.csrf(client),
                                 'password': 'wrong-password',
                                 'code': totp_at(secret, 1)})
        self.assertEqual(resp.status_code, 302)
        resp = client.post('/account/mfa/recovery/regenerate',
                           data={'csrf_token': self.csrf(client),
                                 'password': PW,
                                 'code': totp_at(secret, 1)})
        self.assertEqual(resp.status_code, 200)
        new_codes = CODE_RE.findall(resp.get_data(as_text=True))
        self.assertEqual(len(new_codes), 10)
        self.assertTrue(set(new_codes).isdisjoint(codes))
        # Old unused code is dead; a new one works.
        client4, _ = self.login('admin')
        self.assertEqual(
            self.challenge(client4, codes[2]).status_code, 401)
        self.assertEqual(
            self.challenge(client4, new_codes[0]).status_code, 302)
        c = self.conn()
        self.assertEqual(
            mfa.get_state(c, self.users['admin'])
            ['recovery_remaining'], 9)
        c.close()

    def test_disable_requires_password_and_fresh_code(self):
        client, _ = self.login('admin')
        secret, codes = self.enroll(client)
        for data in ({'password': 'wrong-password',
                      'code': totp_at(secret, 1)},
                     {'password': PW, 'code': wrong_code(secret)}):
            resp = client.post('/account/mfa/disable', data={
                'csrf_token': self.csrf(client), **data})
            self.assertEqual(resp.status_code, 302)
            c = self.conn()
            self.assertTrue(mfa.is_enabled(c, self.users['admin']))
            c.close()
        resp = client.post('/account/mfa/disable', data={
            'csrf_token': self.csrf(client), 'password': PW,
            'code': totp_at(secret, 1)})
        self.assertEqual(resp.status_code, 302)
        c = self.conn()
        self.assertFalse(mfa.is_enabled(c, self.users['admin']))
        c.close()
        # Password-only login again (requirement is off).
        _client, resp = self.login('admin')
        self.assertEqual(resp.headers['Location'], '/')
        self.assertIn('mfa_disabled',
                      [a for _u, a, _d in self.audit_actions()])

    def test_disable_while_required_forces_reenrollment(self):
        app = self.make_app(SIEM_REQUIRE_MFA='admin')
        client, _ = self.login('admin', app=app)
        secret, codes = self.enroll(client)
        resp = client.post('/account/mfa/disable', data={
            'csrf_token': self.csrf(client), 'password': PW,
            'code': codes[0]})
        self.assertEqual(resp.status_code, 302)
        resp = client.get('/')
        self.assertEqual(resp.headers['Location'], '/mfa/enroll')

    # ----------------------------------------------------- rate limit
    def test_brute_force_lockout_per_user(self):
        client, _ = self.login('admin')
        secret, codes = self.enroll(client)
        pending, _ = self.login('admin')
        for _ in range(5):
            resp = self.challenge(pending, wrong_code(secret))
            self.assertEqual(resp.status_code, 401)
        # Even the correct code is refused while locked out.
        resp = self.challenge(pending, codes[0])
        self.assertEqual(resp.status_code, 429)
        self.assertIn('Too many MFA attempts',
                      resp.get_data(as_text=True))

    def test_rate_limit_per_ip_across_users(self):
        app = self.make_app(SIEM_MFA_MAX_ATTEMPTS='3')
        secrets = {}
        for name in ('admin', 'analyst'):
            client, _ = self.login(name, app=app)
            secrets[name] = self.enroll(client)
        # Two failures as admin, one as analyst: same source IP.
        for name, count in (('admin', 2), ('analyst', 1)):
            pending, _ = self.login(name, app=app)
            for _ in range(count):
                resp = self.challenge(
                    pending, wrong_code(secrets[name][0]))
                self.assertEqual(resp.status_code, 401)
        pending, _ = self.login('analyst', app=app)
        resp = self.challenge(pending, secrets['analyst'][1][0])
        self.assertEqual(resp.status_code, 429)

    def test_csrf_required_on_mfa_posts(self):
        client, _ = self.login('admin')
        secret, codes = self.enroll(client)
        pending, _ = self.login('admin')
        resp = pending.post('/mfa/challenge',
                            data={'code': codes[0]})
        self.assertEqual(resp.status_code, 400)
        resp = client.post('/account/mfa/disable', data={
            'password': PW, 'code': codes[1]})
        self.assertEqual(resp.status_code, 400)

    # -------------------------------------------------------- step-up
    def make_stale(self, client):
        with client.session_transaction() as sess:
            sess['mfa_stepup_at'] = time.time() - 3600

    def test_stepup_gates_sensitive_actions(self):
        client, _ = self.login('admin')
        secret, codes = self.enroll(client)
        # Fresh from enrolment: rotate works.
        resp = client.post(
            f'/targets/{self.target_id}/rotate',
            data={'csrf_token': self.csrf(client)})
        self.assertEqual(resp.status_code, 200)
        c = self.conn()
        key_after_fresh = c.execute(
            'SELECT key_id FROM targets WHERE id=?',
            (self.target_id,)).fetchone()['key_id']
        c.close()
        # Stale: gated, key unchanged, return path preserved.
        self.make_stale(client)
        resp = client.post(
            f'/targets/{self.target_id}/rotate',
            data={'csrf_token': self.csrf(client)},
            headers={'Referer': 'http://localhost/targets'})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers['Location'].startswith(
            '/mfa/step-up?next=/targets'),
            resp.headers['Location'])
        c = self.conn()
        self.assertEqual(
            c.execute('SELECT key_id FROM targets WHERE id=?',
                      (self.target_id,)).fetchone()['key_id'],
            key_after_fresh)
        c.close()
        # Other sensitive classes gate the same way while stale.
        for path, data in (
                ('/users', {'action': 'create',
                            'username': 'newanalyst',
                            'password': PW, 'role': 'Analyst'}),
                ('/notifications/channels', {'kind': 'webhook'}),
                (f'/notifications/channels/1/delete', {}),
                ('/rules/some_rule/promote', {}),
                ('/assets/1', {'confirmed': 'yes'}),
                ('/assets/maintenance', {'target_id': '1'})):
            resp = client.post(path, data={
                'csrf_token': self.csrf(client), **data})
            self.assertEqual(resp.status_code, 302, path)
            self.assertIn('/mfa/step-up',
                          resp.headers['Location'], path)
        c = self.conn()
        self.assertIsNone(c.execute(
            "SELECT id FROM users WHERE username='newanalyst'"
        ).fetchone())
        c.close()
        # Bad step-up code, then a recovery code: back to /targets.
        resp = client.post('/mfa/step-up?next=/targets', data={
            'csrf_token': self.csrf(client),
            'code': wrong_code(secret), 'next': '/targets'})
        self.assertEqual(resp.status_code, 401)
        resp = client.post('/mfa/step-up?next=/targets', data={
            'csrf_token': self.csrf(client), 'code': codes[0],
            'next': '/targets'})
        self.assertEqual(resp.headers['Location'], '/targets')
        # Fresh again: the repeated action now executes.
        resp = client.post(
            f'/targets/{self.target_id}/rotate',
            data={'csrf_token': self.csrf(client)})
        self.assertEqual(resp.status_code, 200)
        actions = [a for _u, a, _d in self.audit_actions()]
        self.assertIn('mfa_stepup_ok', actions)
        self.assertIn('mfa_stepup_failed', actions)

    def test_stepup_return_path_no_open_redirect(self):
        client, _ = self.login('admin')
        _secret, codes = self.enroll(client)
        self.make_stale(client)
        resp = client.post(
            '/mfa/step-up?next=//evil.example/phish', data={
                'csrf_token': self.csrf(client), 'code': codes[0],
                'next': '//evil.example/phish'})
        self.assertEqual(resp.headers['Location'], '/')

    def test_stepup_not_applied_without_mfa(self):
        # Not enrolled + not required: pre-Phase-8 behaviour.
        client, _ = self.login('admin')
        resp = client.post(
            f'/targets/{self.target_id}/rotate',
            data={'csrf_token': self.csrf(client)})
        self.assertEqual(resp.status_code, 200)
        resp = client.post('/users', data={
            'csrf_token': self.csrf(client), 'action': 'create',
            'username': 'plainanalyst', 'password': PW,
            'role': 'Analyst'})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers['Location'], '/users')

    # ------------------------------------------------------ admin/CLI
    def test_admin_reset_signs_out_and_forces_reenrollment(self):
        app = self.make_app(SIEM_REQUIRE_MFA='admin_analyst')
        admin, _ = self.login('admin', app=app)
        self.enroll(admin)  # fresh step-up for user management
        analyst, _ = self.login('analyst', app=app)
        self.enroll(analyst)
        self.assertEqual(analyst.get('/').status_code, 200)
        resp = admin.post('/users', data={
            'csrf_token': self.csrf(admin), 'action': 'mfa_reset',
            'user_id': str(self.users['analyst'])})
        self.assertEqual(resp.status_code, 302)
        # Analyst session invalidated immediately.
        resp = analyst.get('/')
        self.assertTrue(
            resp.headers['Location'].startswith('/login'))
        # Next login: forced re-enrolment (role requires MFA).
        _client, resp = self.login('analyst', app=app)
        self.assertEqual(resp.headers['Location'], '/mfa/enroll')
        self.assertIn(
            ('admin', 'mfa_reset_by_admin', 'analyst'),
            self.audit_actions())
        # Self-reset via Users is refused with guidance.
        resp = admin.post('/users', data={
            'csrf_token': self.csrf(admin), 'action': 'mfa_reset',
            'user_id': str(self.users['admin'])})
        self.assertEqual(resp.status_code, 302)
        c = self.conn()
        self.assertTrue(mfa.is_enabled(c, self.users['admin']))
        c.close()

    def test_cli_mfa_reset_break_glass(self):
        client, _ = self.login('admin')
        self.enroll(client)
        # Without --confirm: refused, nothing changes.
        rc = cli.main(['mfa-reset', '--username', 'admin',
                       '--db', self.db])
        self.assertEqual(rc, 2)
        c = self.conn()
        self.assertTrue(mfa.is_enabled(c, self.users['admin']))
        c.close()
        rc = cli.main(['mfa-reset', '--username', 'admin',
                       '--db', self.db, '--confirm'])
        self.assertEqual(rc, 0)
        c = self.conn()
        self.assertFalse(mfa.is_enabled(c, self.users['admin']))
        c.close()
        # Existing session signed out; password login works again.
        resp = client.get('/')
        self.assertTrue(
            resp.headers['Location'].startswith('/login'))
        _client, resp = self.login('admin')
        self.assertEqual(resp.headers['Location'], '/')
        self.assertIn(('cli', 'mfa_reset_cli', 'admin'),
                      self.audit_actions())
        rc = cli.main(['mfa-reset', '--username', 'nobody',
                       '--db', self.db, '--confirm'])
        self.assertEqual(rc, 2)

    # ------------------------------------------------------- migration
    def ingest(self, client):
        self._seq += 1
        body = json.dumps({
            'event_id': f'p8-{self._seq}-{time.time_ns()}',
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

    def test_migration_existing_login_and_ingest_survive(self):
        client, _ = self.login('admin')
        self.assertEqual(self.ingest(client).status_code, 202)
        # Simulate a pre-Phase-8 database.
        c = self.conn()
        for table in ('mfa_attempts', 'mfa_recovery_codes',
                      'user_mfa'):
            c.execute(f'DROP TABLE {table}')
        c.commit()
        c.close()
        backups_before = set(os.listdir(
            os.path.join(self.data_dir, 'backups'))) \
            if os.path.isdir(os.path.join(self.data_dir,
                                          'backups')) else set()
        app = self.make_app()  # MFA off by default
        backups_after = set(os.listdir(
            os.path.join(self.data_dir, 'backups')))
        self.assertTrue(backups_after - backups_before,
                        'pre-migration backup taken')
        c = self.conn()
        tables = {r['name'] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({'user_mfa', 'mfa_recovery_codes',
                         'mfa_attempts'} <= tables)
        self.assertEqual(
            c.execute('SELECT COUNT(*) n FROM events')
            .fetchone()['n'], 1)
        c.close()
        # Existing admin logs in exactly as before; key ingests.
        client2, resp = self.login('admin', app=app)
        self.assertEqual(resp.headers['Location'], '/')
        self.assertEqual(self.ingest(client2).status_code, 202)


if __name__ == '__main__':
    unittest.main()
