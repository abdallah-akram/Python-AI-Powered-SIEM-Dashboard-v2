"""TOTP multi-factor authentication + step-up (v3 Phase 8).

Model, in one place so the web layer stays thin:

- A user may enrol one authenticator secret (RFC 6238 TOTP, 30 s
  step, 6 digits, +/-1 step clock-skew window). The secret is shown
  once at enrolment and stored only as Fernet ciphertext under
  ``SIEM_ENCRYPTION_KEY`` (shared ``secretbox`` helper with the
  Phase 3 notification secrets). Enrolment activates only after the
  user proves possession with a valid code; a pending secret
  expires after 15 minutes and never grants anything.
- Activation (and later regeneration) issues 10 single-use
  recovery codes, shown once. Only salted SHA-256 hashes are
  stored; each code carries ~59 bits of entropy, so a fast hash
  with a per-code 128-bit salt is the right tool (a slow KDF would
  only add a denial-of-service lever on the login path).
- ``SIEM_REQUIRE_MFA=off|admin|admin_analyst|all`` (default
  ``admin`` since v4 Phase 5) decides which roles must enrol. An
  unrecognised value is a startup/config error (fail closed): a
  typo must never silently turn the requirement off.
  The requirement only bites when ``SIEM_ENCRYPTION_KEY`` is
  configured (enrolment is impossible without it, and locking out
  the only Admin helps nobody); the app warns loudly and treats
  the requirement as off until the key is set. An existing Admin
  with the key set is forced through enrolment after password
  success, never locked out. Enforcement happens
  after password success in the web layer: a required user without
  MFA gets a pending-enrolment session that can reach nothing but
  enrolment and logout; a user with MFA (required or voluntary)
  must pass the challenge to complete login. Setting
  ``SIEM_REQUIRE_MFA=off`` explicitly restores password-only login
  for unenrolled users.
- Verification is rate-limited per user AND per source IP
  (failures in a sliding window, persisted so restarts do not
  reset the counter) and replay-proof: the matched time-step
  counter must be strictly newer than the last accepted one, so a
  code can never be used twice, even inside its validity window.
- Secrets and codes are never written to the audit log, the
  application log or any response after the one-time display.

No QR code is rendered: that would need a new dependency or a
hand-rolled encoder, and the manual secret + ``otpauth://`` URI
shown at enrolment work with every authenticator app (paste the
URI or type the secret). See docs/MFA.md and DECISIONS.
"""
import hashlib
import hmac
import os
import secrets
import time
from datetime import datetime, timezone
from typing import Optional

from . import db as dbmod, secretbox

REQUIRE_MODES = ('off', 'admin', 'admin_analyst', 'all')
_REQUIRED_ROLES = {
    'off': frozenset(),
    'admin': frozenset({'Admin'}),
    'admin_analyst': frozenset({'Admin', 'Analyst'}),
    'all': frozenset({'Admin', 'Analyst', 'Viewer'}),
}
RECOVERY_CODE_COUNT = 10
PENDING_ENROLLMENT_SECONDS = 15 * 60
# Unambiguous alphabet (no 0/O/1/I/L) for hand-typed recovery codes.
_RECOVERY_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'

CONFIG_KEYS = (
    'SIEM_REQUIRE_MFA', 'SIEM_STEPUP_MINUTES',
    'SIEM_MFA_MAX_ATTEMPTS', 'SIEM_MFA_WINDOW_MINUTES',
    'SIEM_MFA_PENDING_MINUTES', 'SIEM_MFA_ISSUER',
)


class MfaError(ValueError):
    """Operator/user-facing MFA error (contains no secrets)."""


def resolve_config(overrides: Optional[dict] = None) -> dict:
    """Effective MFA config: explicit overrides, then environment,
    then safe defaults. An unrecognised ``SIEM_REQUIRE_MFA`` value
    raises MfaError (fail closed at startup/config time) instead
    of silently disabling the requirement."""
    overrides = overrides or {}

    def pick(key, default):
        value = overrides.get(key)
        if value is not None and value != '':
            return value
        env = os.environ.get(key)
        return env if env not in (None, '') else default

    def pick_int(key, default, minimum, maximum):
        try:
            value = int(pick(key, default))
        except (TypeError, ValueError):
            return default
        return max(minimum, min(maximum, value))

    raw_mode = str(pick('SIEM_REQUIRE_MFA', 'admin')).strip().lower()
    if raw_mode not in REQUIRE_MODES:
        raise MfaError(
            f'SIEM_REQUIRE_MFA={raw_mode!r} is not one of '
            'off/admin/admin_analyst/all; refusing to start with '
            'an MFA requirement that would silently be off. Fix '
            'the value (use off to disable deliberately).')
    return {
        'require': raw_mode,
        'require_raw': raw_mode,
        'require_valid': True,
        'stepup_minutes': pick_int('SIEM_STEPUP_MINUTES', 10, 1, 120),
        'max_attempts': pick_int('SIEM_MFA_MAX_ATTEMPTS', 5, 1, 50),
        'window_minutes': pick_int(
            'SIEM_MFA_WINDOW_MINUTES', 15, 1, 1440),
        'pending_minutes': pick_int(
            'SIEM_MFA_PENDING_MINUTES', 10, 1, 60),
        'issuer': str(pick('SIEM_MFA_ISSUER', 'SIEM Dashboard'))[:64],
    }


def required_for(role: str, cfg: dict) -> bool:
    return role in _REQUIRED_ROLES.get(cfg.get('require', 'off'),
                                       frozenset())


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(
        ts, timezone.utc).isoformat(timespec='seconds')


# ------------------------------------------------------------- state
def get_state(conn, user_id: int) -> dict:
    """Enrolment state for one user (never any secret material)."""
    try:
        row = conn.execute(
            'SELECT enabled, enrolled_at, pending_expires_at '
            'FROM user_mfa WHERE user_id=?', (user_id,)).fetchone()
    except Exception:
        row = None  # pre-Phase-8 database: honestly not enrolled
    if row is None:
        return {'enabled': False, 'enrolled_at': None,
                'pending': False, 'recovery_remaining': 0}
    remaining = conn.execute(
        'SELECT COUNT(*) n FROM mfa_recovery_codes '
        'WHERE user_id=? AND used_at IS NULL',
        (user_id,)).fetchone()['n']
    return {
        'enabled': bool(row['enabled']),
        'enrolled_at': row['enrolled_at'],
        'pending': bool(row['pending_expires_at']),
        'recovery_remaining': remaining,
    }


def is_enabled(conn, user_id: int) -> bool:
    return get_state(conn, user_id)['enabled']


def status_map(conn) -> dict:
    """{user_id: enabled} for the Admin users page."""
    try:
        return {r['user_id']: bool(r['enabled']) for r in conn.execute(
            'SELECT user_id, enabled FROM user_mfa')}
    except Exception:
        return {}


# ---------------------------------------------------------- enrolment
def begin_enrollment(conn, user, encryption_key: str,
                     issuer: str, now_ts: Optional[float] = None,
                     previous_keys=None):
    """Start (or restart) enrolment. Returns ``(secret, uri)`` for
    the one-time display; only ciphertext is stored. Caller
    commits and audits (without the secret)."""
    import pyotp
    now_ts = time.time() if now_ts is None else now_ts
    state = get_state(conn, user['id'])
    if state['enabled']:
        raise MfaError(
            'MFA is already enabled for this account. Disable it '
            'first if you need to enrol a different authenticator.')
    secret = pyotp.random_base32()
    try:
        secret_enc = secretbox.encrypt_text(
            secret, encryption_key, 'MFA secrets',
            previous=previous_keys)
    except secretbox.SecretBoxError as exc:
        raise MfaError(str(exc)) from exc
    conn.execute(
        'INSERT INTO user_mfa(user_id, secret_enc, enabled, '
        'pending_secret_enc, pending_expires_at, created_at, '
        'updated_at) VALUES(?,NULL,0,?,?,?,?) '
        'ON CONFLICT(user_id) DO UPDATE SET '
        'pending_secret_enc=excluded.pending_secret_enc, '
        'pending_expires_at=excluded.pending_expires_at, '
        'updated_at=excluded.updated_at',
        (user['id'], secret_enc,
         _iso(now_ts + PENDING_ENROLLMENT_SECONDS),
         _iso(now_ts), _iso(now_ts)))
    uri = pyotp.TOTP(secret).provisioning_uri(
        name=user['username'], issuer_name=issuer)
    return secret, uri


def _matched_counter(secret: str, code: str,
                     now_ts: float) -> Optional[int]:
    """Time-step counter ``code`` matches (+/-1 step), else None."""
    import pyotp
    if not (len(code) == 6 and code.isdigit()):
        return None
    totp = pyotp.TOTP(secret)
    current = int(now_ts // 30)
    matched = None
    for counter in (current - 1, current, current + 1):
        if counter < 0:
            continue
        if hmac.compare_digest(totp.at(counter * 30), code):
            matched = counter  # keep the newest match
    return matched


def _new_recovery_codes(conn, user_id: int,
                        now_ts: float) -> list:
    """Replace all recovery codes; return plaintexts (shown once)."""
    conn.execute('DELETE FROM mfa_recovery_codes WHERE user_id=?',
                 (user_id,))
    codes = []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = ''.join(secrets.choice(_RECOVERY_ALPHABET)
                      for _ in range(12))
        codes.append(f'{raw[:4]}-{raw[4:8]}-{raw[8:]}')
        salt = secrets.token_hex(16)
        digest = hashlib.sha256(
            f'{salt}:{raw}'.encode()).hexdigest()
        conn.execute(
            'INSERT INTO mfa_recovery_codes'
            '(user_id, salt, code_hash, created_at) VALUES(?,?,?,?)',
            (user_id, salt, digest, _iso(now_ts)))
    return codes


def confirm_enrollment(conn, user, code: str, encryption_key: str,
                       now_ts: Optional[float] = None,
                       previous_keys=None) -> list:
    """Activate a pending enrolment after a valid code; returns
    the 10 recovery codes (shown once). Caller commits/audits."""
    now_ts = time.time() if now_ts is None else now_ts
    row = conn.execute(
        'SELECT * FROM user_mfa WHERE user_id=?',
        (user['id'],)).fetchone()
    if row is None or not row['pending_secret_enc']:
        raise MfaError(
            'No enrolment is in progress. Start enrolment again.')
    if row['enabled']:
        raise MfaError('MFA is already enabled for this account.')
    if (row['pending_expires_at'] or '') < _iso(now_ts):
        raise MfaError(
            'This enrolment expired. Start enrolment again to get '
            'a fresh secret.')
    try:
        secret = secretbox.decrypt_text(
            row['pending_secret_enc'], encryption_key, 'MFA secret',
            previous=previous_keys)
    except secretbox.SecretBoxError as exc:
        raise MfaError(str(exc)) from exc
    matched = _matched_counter(
        secret, (code or '').replace(' ', ''), now_ts)
    if matched is None:
        raise MfaError(
            'That code did not match. Check the authenticator '
            'app clock and try the current code.')
    conn.execute(
        'UPDATE user_mfa SET secret_enc=pending_secret_enc, '
        'enabled=1, enrolled_at=?, last_used_counter=?, '
        'pending_secret_enc=NULL, pending_expires_at=NULL, '
        'updated_at=? WHERE user_id=?',
        (_iso(now_ts), matched, _iso(now_ts), user['id']))
    return _new_recovery_codes(conn, user['id'], now_ts)


# --------------------------------------------------------- verification
def rate_limited(conn, user_id: int, ip: str, cfg: dict,
                 now_ts: Optional[float] = None) -> bool:
    """True when failures in the window hit the cap for this user
    or this source IP. Old attempts are pruned opportunistically."""
    now_ts = time.time() if now_ts is None else now_ts
    cutoff = _iso(now_ts - cfg['window_minutes'] * 60)
    conn.execute('DELETE FROM mfa_attempts WHERE created_at<?',
                 (_iso(now_ts - 86400),))
    # Per-user and per-IP caps are separate: count each dimension.
    by_user = conn.execute(
        'SELECT COUNT(*) n FROM mfa_attempts WHERE success=0 '
        'AND created_at>=? AND user_id=?',
        (cutoff, user_id)).fetchone()['n']
    by_ip = conn.execute(
        'SELECT COUNT(*) n FROM mfa_attempts WHERE success=0 '
        'AND created_at>=? AND ip=? AND ip<>?',
        (cutoff, ip or '', '')).fetchone()['n'] if ip else 0
    return (by_user >= cfg['max_attempts']
            or by_ip >= cfg['max_attempts'])


def record_attempt(conn, user_id: int, ip: str, success: bool,
                   now_ts: Optional[float] = None) -> None:
    now_ts = time.time() if now_ts is None else now_ts
    conn.execute(
        'INSERT INTO mfa_attempts(user_id, ip, success, created_at) '
        'VALUES(?,?,?,?)',
        (user_id, ip or '', 1 if success else 0, _iso(now_ts)))
    if success:
        # A proven user starts clean; the IP dimension keeps its
        # history so credential stuffing across accounts still caps.
        conn.execute(
            'DELETE FROM mfa_attempts WHERE user_id=? AND success=0',
            (user_id,))


def _consume_recovery_code(conn, user_id: int, code: str,
                           now_ts: float) -> bool:
    normalized = code.replace('-', '').replace(' ', '').upper()
    if len(normalized) != 12:
        return False
    rows = conn.execute(
        'SELECT id, salt, code_hash FROM mfa_recovery_codes '
        'WHERE user_id=? AND used_at IS NULL', (user_id,)).fetchall()
    for row in rows:
        digest = hashlib.sha256(
            f"{row['salt']}:{normalized}".encode()).hexdigest()
        if hmac.compare_digest(digest, row['code_hash']):
            cur = conn.execute(
                'UPDATE mfa_recovery_codes SET used_at=? '
                'WHERE id=? AND used_at IS NULL',
                (_iso(now_ts), row['id']))
            return cur.rowcount > 0
    return False


def verify(conn, user_id: int, code: str, encryption_key: str,
           ip: str, cfg: dict,
           now_ts: Optional[float] = None,
           previous_keys=None) -> dict:
    """Verify a TOTP or recovery code. Returns
    ``{'ok', 'method', 'error', 'rate_limited'}``; the caller
    commits and audits (never the code). A correct code is refused
    while rate-limited, and a TOTP code is refused on replay."""
    now_ts = time.time() if now_ts is None else now_ts
    result = {'ok': False, 'method': None, 'error': None,
              'rate_limited': False}
    row = conn.execute(
        'SELECT * FROM user_mfa WHERE user_id=? AND enabled=1',
        (user_id,)).fetchone()
    if row is None:
        result['error'] = 'MFA is not enabled for this account.'
        return result
    if rate_limited(conn, user_id, ip, cfg, now_ts):
        result['rate_limited'] = True
        result['error'] = (
            'Too many MFA attempts; wait and retry.')
        return result
    cleaned = (code or '').replace(' ', '')
    if len(cleaned) == 6 and cleaned.isdigit():
        try:
            secret = secretbox.decrypt_text(
                row['secret_enc'], encryption_key, 'MFA secret',
                previous=previous_keys)
        except secretbox.SecretBoxError:
            # Broken/rotated key: honest state, not a user failure,
            # so it does not burn the rate-limit budget. Recovery
            # codes below still work without the key.
            result['error'] = (
                'The MFA secret cannot be decrypted (check '
                'SIEM_ENCRYPTION_KEY). Use a recovery code, or ask '
                'an Admin to reset MFA.')
            return result
        matched = _matched_counter(secret, cleaned, now_ts)
        if matched is not None:
            last = row['last_used_counter']
            if last is not None and matched <= last:
                record_attempt(conn, user_id, ip, False, now_ts)
                result['error'] = (
                    'That code was already used. Wait for the next '
                    'code from the authenticator app.')
                return result
            cur = conn.execute(
                'UPDATE user_mfa SET last_used_counter=?, '
                'updated_at=? WHERE user_id=? AND '
                '(last_used_counter IS NULL OR '
                'last_used_counter<?)',
                (matched, _iso(now_ts), user_id, matched))
            if cur.rowcount == 0:  # lost a concurrent replay race
                record_attempt(conn, user_id, ip, False, now_ts)
                result['error'] = (
                    'That code was already used. Wait for the next '
                    'code from the authenticator app.')
                return result
            record_attempt(conn, user_id, ip, True, now_ts)
            result.update(ok=True, method='totp')
            return result
    elif _consume_recovery_code(conn, user_id, cleaned, now_ts):
        record_attempt(conn, user_id, ip, True, now_ts)
        result.update(ok=True, method='recovery')
        return result
    record_attempt(conn, user_id, ip, False, now_ts)
    result['error'] = (
        'That code did not match. Try the current authenticator '
        'code or one unused recovery code.')
    return result


# ------------------------------------------------------------ lifecycle
def regenerate_recovery_codes(conn, user_id: int,
                              now_ts: Optional[float] = None) -> list:
    """Invalidate every old recovery code, issue 10 fresh ones
    (shown once). Caller has already verified step-up + password."""
    now_ts = time.time() if now_ts is None else now_ts
    if not is_enabled(conn, user_id):
        raise MfaError('MFA is not enabled for this account.')
    return _new_recovery_codes(conn, user_id, now_ts)


def disable(conn, user_id: int) -> bool:
    """Remove enrolment + recovery codes. Caller verified the
    step-up code and password, commits and audits."""
    conn.execute('DELETE FROM mfa_recovery_codes WHERE user_id=?',
                 (user_id,))
    cur = conn.execute('DELETE FROM user_mfa WHERE user_id=?',
                       (user_id,))
    return cur.rowcount > 0


def reset_user(conn, user_id: int) -> bool:
    """Admin/CLI reset: remove MFA and sign out every session of
    the user (session_version bump), forcing re-enrolment at next
    login when MFA is required for their role."""
    existed = disable(conn, user_id)
    conn.execute(
        'UPDATE users SET session_version=session_version+1 '
        'WHERE id=?', (user_id,))
    return existed


def audit(conn, actor: str, action: str, detail: str = '') -> None:
    """Audit helper so call sites cannot accidentally include a
    secret: detail is a fixed short label, never code material."""
    dbmod.audit(conn, actor, action, detail[:200])
