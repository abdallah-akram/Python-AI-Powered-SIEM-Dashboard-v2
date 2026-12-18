"""Notifications + escalation (v3 Phase 3).

Channels (``telegram`` / ``webhook`` / ``email``) receive a short
summary + deep link when an incident is created, its severity
escalates, or a critical/high incident stays unacknowledged past its
ack SLA. Messages never carry evidence, usernames, emails, IPs or
secrets, and nothing here blocks anything automatically: detection
informs, the analyst decides.

Delivery is a transactional outbox: :func:`enqueue` writes rows in
the caller's transaction (the same one that created the incident),
and a single lease-guarded worker thread delivers them with
exponential backoff, dedup, rate caps and an hourly digest for low
severity. A broken channel can therefore never block or fail ingest;
it only produces failed rows in the delivery log.

Channel secrets (bot token, webhook URL, mail password) are stored
only as Fernet ciphertext under ``SIEM_ENCRYPTION_KEY`` and are
masked in the UI and scrubbed from every error message. Webhook
URLs must be https and resolve only to public addresses; the check
is repeated at send time against the addresses actually dialled
(pinned-IP connect with TLS SNI/cert verification against the
original host name), and redirects are re-validated hop by hop, so
DNS rebinding cannot steer a send at a private address. The
``telegram`` kind talks only to its fixed Bot API host.

Email (SMTP) destinations get the same SSRF treatment since v4
Phase 5: the host must be a public name/address, every resolved
address must be global, the validated address is dialled directly
(pinned IP, TLS SNI/cert verification against the host name), and
TLS (STARTTLS or implicit) is required. This deliberately ends the
old "private SMTP relay is allowed" behaviour. A legitimate
internal relay is still possible only by naming its exact host in
``SIEM_SMTP_ALLOWED_HOSTS`` (comma-separated, default empty); an
allowlisted host may resolve privately and may use plaintext, and
that choice is the operator's explicit SSRF exception.

Test-only override: ``SIEM_NOTIFY_ALLOW_PRIVATE=1`` (or the
``NOTIFY_ALLOW_PRIVATE`` config key) permits an http loopback
webhook endpoint so tests can use a local fake server. It is
honoured ONLY when the resolved config has ``TESTING`` true, it
applies only to the exact configured endpoint (redirect targets
always face the full public guard), and production code paths
(CLI, worker started by the app without TESTING) can never enable
it. Tests may also inject a resolver/transport/SMTP factory.
"""
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import smtplib
import socket
import ssl
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Callable, Iterable, Optional
from urllib.parse import urljoin, urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import db as dbmod, secretbox

SEVERITY_RANK = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}
KINDS = ('telegram', 'webhook', 'email')
TELEGRAM_HOST = 'api.telegram.org'
TELEGRAM_TEXT_LIMIT = 4096
LEASE_NAME = 'notification_worker'
LEASE_SECONDS = 120

# Config keys accepted as overrides (app config / explicit dict).
# Values fall back to the SIEM_* environment variables named in
# resolve_config(), then to the safe defaults there.
CONFIG_KEYS = (
    'SIEM_ENCRYPTION_KEY', 'SIEM_ENCRYPTION_KEY_PREVIOUS',
    'SIEM_SMTP_ALLOWED_HOSTS',
    'SIEM_PUBLIC_URL', 'SIEM_DOMAIN',
    'NOTIFY_MAX_ATTEMPTS', 'NOTIFY_BACKOFF_BASE_SECONDS',
    'NOTIFY_BACKOFF_CAP_SECONDS', 'NOTIFY_GLOBAL_PER_MIN',
    'NOTIFY_CHANNEL_PER_MIN', 'NOTIFY_ACK_SLA_CRITICAL_MINUTES',
    'NOTIFY_ACK_SLA_HIGH_MINUTES', 'NOTIFY_DIGEST_WINDOW_SECONDS',
    'NOTIFY_POLL_SECONDS', 'NOTIFY_TIMEOUT_SECONDS',
    'NOTIFY_TIMEZONE', 'NOTIFY_ALLOW_PRIVATE', 'TESTING',
)

_runtime_config: dict = {}


def set_runtime_config(overrides: Optional[dict]) -> None:
    """Remember the app's config for enqueue calls made deep inside
    detection (which has no app handle). One dashboard instance per
    database is the supported topology, so last writer wins."""
    global _runtime_config
    _runtime_config = dict(overrides or {})


class NotifyError(ValueError):
    """Operator-facing configuration/validation error (no secrets)."""


class NotifyDeliveryError(Exception):
    """A delivery attempt failed; message is already secret-free."""


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _truthy(value) -> bool:
    return value is True or str(value).lower() in ('1', 'true', 'yes')


def _parse_allowed_hosts(value) -> frozenset:
    if isinstance(value, (list, tuple, set, frozenset)):
        items = value
    else:
        items = str(value or '').split(',')
    return frozenset(
        str(h).strip().lower().rstrip('.')
        for h in items if str(h).strip())


def resolve_config(overrides: Optional[dict] = None) -> dict:
    """Effective notification config: explicit overrides, then the
    runtime config set by the app, then environment, then defaults.
    ``allow_private`` is forced off unless TESTING is true."""
    merged = dict(_runtime_config)
    if overrides:
        merged.update(overrides)

    def pick(key, env_name, default):
        if merged.get(key) is not None:
            return merged[key]
        env = os.environ.get(env_name)
        return env if env not in (None, '') else default

    def pick_int(key, env_name, default):
        value = pick(key, env_name, default)
        try:
            return int(value)
        except (TypeError, ValueError):
            return default

    testing = _truthy(merged.get('TESTING', False))
    allow_private = testing and (
        _truthy(merged.get('NOTIFY_ALLOW_PRIVATE', False))
        or _truthy(os.environ.get('SIEM_NOTIFY_ALLOW_PRIVATE', '')))
    return {
        'encryption_key': pick('SIEM_ENCRYPTION_KEY',
                               'SIEM_ENCRYPTION_KEY', ''),
        'encryption_key_previous': pick(
            'SIEM_ENCRYPTION_KEY_PREVIOUS',
            'SIEM_ENCRYPTION_KEY_PREVIOUS', ''),
        'smtp_allowed_hosts': _parse_allowed_hosts(pick(
            'SIEM_SMTP_ALLOWED_HOSTS',
            'SIEM_SMTP_ALLOWED_HOSTS', '')),
        'public_url': pick('SIEM_PUBLIC_URL', 'SIEM_PUBLIC_URL', ''),
        'domain': pick('SIEM_DOMAIN', 'SIEM_DOMAIN', ''),
        'max_attempts': max(1, pick_int(
            'NOTIFY_MAX_ATTEMPTS', 'SIEM_NOTIFY_MAX_ATTEMPTS', 6)),
        'backoff_base': max(0, pick_int(
            'NOTIFY_BACKOFF_BASE_SECONDS',
            'SIEM_NOTIFY_BACKOFF_BASE_SECONDS', 30)),
        'backoff_cap': max(0, pick_int(
            'NOTIFY_BACKOFF_CAP_SECONDS',
            'SIEM_NOTIFY_BACKOFF_CAP_SECONDS', 3600)),
        'global_per_min': max(1, pick_int(
            'NOTIFY_GLOBAL_PER_MIN', 'SIEM_NOTIFY_GLOBAL_PER_MIN', 60)),
        'channel_per_min': max(1, pick_int(
            'NOTIFY_CHANNEL_PER_MIN', 'SIEM_NOTIFY_CHANNEL_PER_MIN',
            20)),
        'ack_sla_critical_minutes': max(1, pick_int(
            'NOTIFY_ACK_SLA_CRITICAL_MINUTES',
            'SIEM_NOTIFY_ACK_SLA_CRITICAL_MINUTES', 15)),
        'ack_sla_high_minutes': max(1, pick_int(
            'NOTIFY_ACK_SLA_HIGH_MINUTES',
            'SIEM_NOTIFY_ACK_SLA_HIGH_MINUTES', 60)),
        'digest_window_seconds': max(0, pick_int(
            'NOTIFY_DIGEST_WINDOW_SECONDS',
            'SIEM_NOTIFY_DIGEST_WINDOW_SECONDS', 3600)),
        'poll_seconds': max(1, pick_int(
            'NOTIFY_POLL_SECONDS', 'SIEM_NOTIFY_POLL_SECONDS', 5)),
        'timeout': max(1, pick_int(
            'NOTIFY_TIMEOUT_SECONDS', 'SIEM_NOTIFY_TIMEOUT_SECONDS',
            10)),
        'timezone': pick('NOTIFY_TIMEZONE', 'SIEM_NOTIFY_TIMEZONE',
                         'UTC'),
        'testing': testing,
        'allow_private': allow_private,
    }


def public_base_url(cfg: dict) -> str:
    """Deep-link base: SIEM_PUBLIC_URL, else https://$SIEM_DOMAIN,
    else '' (messages then carry the relative path only)."""
    url = str(cfg.get('public_url') or '').strip().rstrip('/')
    if url:
        parts = urlsplit(url)
        if parts.scheme in ('http', 'https') and parts.netloc:
            return url
        return ''
    domain = str(cfg.get('domain') or '').strip().strip('/')
    if domain and '://' not in domain and ' ' not in domain:
        return f'https://{domain}'
    return ''


# ------------------------------------------------------------ encryption
# Fernet handling lives in secretbox.py (shared with Phase 8 MFA
# TOTP secrets); these wrappers keep the Phase 3 names/messages.
def _fernet(key: str):
    try:
        return secretbox.fernet(key, 'channel secrets')
    except secretbox.SecretBoxError as exc:
        raise NotifyError(str(exc)) from exc


def generate_key() -> str:
    return secretbox.generate_key()


def encryption_configured(cfg: Optional[dict] = None) -> bool:
    cfg = cfg or resolve_config()
    return secretbox.encryption_configured(cfg['encryption_key'])


def encrypt_config(config: dict, key: str, previous=None) -> str:
    try:
        return secretbox.encrypt_text(
            json.dumps(config, sort_keys=True), key,
            'channel secrets', previous=previous)
    except secretbox.SecretBoxError as exc:
        raise NotifyError(str(exc)) from exc


def decrypt_config(config_enc: str, key: str,
                   previous=None) -> dict:
    try:
        raw = secretbox.decrypt_text(
            config_enc, key, 'channel secret', previous=previous)
        data = json.loads(raw)
    except secretbox.SecretBoxError as exc:
        raise NotifyError(str(exc)) from exc
    except Exception as exc:
        raise NotifyError(
            'channel secret cannot be decrypted (wrong key, or '
            'rotated without SIEM_ENCRYPTION_KEY_PREVIOUS?)') from exc
    if not isinstance(data, dict):
        raise NotifyError('channel secret is malformed')
    return data


def _scrub(text: str, secrets: Iterable[str]) -> str:
    out = str(text)
    for secret in secrets:
        if secret and len(str(secret)) >= 4:
            out = out.replace(str(secret), '••••')
    return out[:300]


# ------------------------------------------------------------- validation
_QUIET_RE = re.compile(
    r'^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$')
_TOKEN_RE = re.compile(r'^\d{5,}:[A-Za-z0-9_-]{20,}$')
_CHAT_RE = re.compile(r'^-?\d{1,20}$|^@[A-Za-z0-9_]{5,64}$')
_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')


def validate_quiet_hours(value: str) -> str:
    value = str(value or '').strip()
    if value and not _QUIET_RE.match(value):
        raise NotifyError(
            'quiet hours must look like 22:00-07:00 (or be empty)')
    return value


def validate_webhook_url(url: str, allow_private: bool = False) -> str:
    """Syntax + scheme + literal-IP checks at save time. Host-name
    resolution is enforced at send time (see _guarded_addresses), so
    a name that later starts resolving privately is still refused."""
    url = str(url or '').strip()
    parts = urlsplit(url)
    if parts.username or parts.password:
        raise NotifyError(
            'webhook URL must not contain a username/password')
    host = parts.hostname or ''
    if not host:
        raise NotifyError('webhook URL needs a host')
    if parts.scheme == 'https':
        pass
    elif allow_private and parts.scheme == 'http' and _is_loopback(host):
        pass  # test-only fake server; see module docstring
    else:
        raise NotifyError('webhook URL must start with https://')
    literal = _literal_ip(host)
    if literal is not None and not allow_private \
            and not literal.is_global:
        raise NotifyError(
            'webhook URL host is a private/loopback/link-local '
            'address; refusing (SSRF guard)')
    return url


def _literal_ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _is_loopback(host: str) -> bool:
    if host in ('localhost',):
        return True
    ip = _literal_ip(host)
    return bool(ip and ip.is_loopback)


_INTERNAL_SUFFIXES = ('.local', '.internal', '.lan', '.home',
                      '.corp', '.intranet', '.localdomain')


def smtp_host_allowed(host: str, allowed_hosts) -> bool:
    return (str(host or '').strip().lower().rstrip('.')
            in _parse_allowed_hosts(allowed_hosts))


def validate_smtp_host(host: str, allowed_hosts=()) -> str:
    """Save-time SMTP destination check (v4 Phase 5).

    Refuses loopback/private/link-local/reserved literal addresses,
    localhost, single-label names and internal suffixes, unless the
    exact host is in the operator allowlist. Name resolution is
    re-checked at send time against the address actually dialled,
    so DNS rebinding after saving is still refused."""
    host = str(host or '').strip()
    if not host or ' ' in host or len(host) > 253 \
            or '/' in host or '@' in host:
        raise NotifyError('SMTP host is required')
    if smtp_host_allowed(host, allowed_hosts):
        return host
    literal = _literal_ip(host.strip('[]'))
    if literal is not None:
        if not literal.is_global:
            raise NotifyError(
                'SMTP host is a private/loopback/link-local/'
                'reserved address; refusing (SSRF guard). Name '
                'the exact host in SIEM_SMTP_ALLOWED_HOSTS only '
                'for a deliberate internal relay.')
        return host
    lowered = host.lower().rstrip('.')
    if (lowered == 'localhost' or '.' not in lowered
            or lowered.endswith(_INTERNAL_SUFFIXES)):
        raise NotifyError(
            'SMTP host looks like an internal hostname; '
            'refusing (SSRF guard). Name the exact host in '
            'SIEM_SMTP_ALLOWED_HOSTS only for a deliberate '
            'internal relay.')
    return host


def validate_channel(kind: str, config: dict,
                     allow_private: bool = False,
                     smtp_allowed_hosts=()) -> dict:
    """Clean + validate one channel's config dict. Raises
    NotifyError with an operator-facing, secret-free message."""
    if kind not in KINDS:
        raise NotifyError(f'unknown channel kind {kind!r}')
    name = str(config.get('name') or '').strip()
    if not name or len(name) > 80:
        raise NotifyError('channel name is required (max 80 chars)')
    clean = {'name': name}
    if kind == 'telegram':
        token = str(config.get('bot_token') or '').strip()
        chat = str(config.get('chat_id') or '').strip()
        if not _TOKEN_RE.match(token):
            raise NotifyError(
                'bot token does not look like a Bot API token '
                '(digits, a colon, then the secret part)')
        if not _CHAT_RE.match(chat):
            raise NotifyError(
                'chat id must be a numeric id or an @name')
        clean.update(bot_token=token, chat_id=chat)
    elif kind == 'webhook':
        clean['url'] = validate_webhook_url(
            config.get('url', ''), allow_private=allow_private)
        signing = str(config.get('signing_secret') or '').strip()
        if signing:
            clean['signing_secret'] = signing
    else:  # email
        host = validate_smtp_host(
            config.get('smtp_host'), smtp_allowed_hosts)
        try:
            port = int(config.get('smtp_port') or 587)
        except (TypeError, ValueError):
            raise NotifyError('SMTP port must be a number')
        if not 1 <= port <= 65535:
            raise NotifyError('SMTP port must be 1-65535')
        from_addr = str(config.get('from_addr') or '').strip()
        raw_to = config.get('to_addrs') or ''
        if isinstance(raw_to, (list, tuple)):
            to_addrs = [str(a).strip() for a in raw_to if str(a).strip()]
        else:
            to_addrs = [a.strip() for a in re.split(r'[,\s]+', str(raw_to))
                        if a.strip()]
        if not _EMAIL_RE.match(from_addr):
            raise NotifyError('a valid From address is required')
        if not to_addrs or any(not _EMAIL_RE.match(a) for a in to_addrs):
            raise NotifyError(
                'at least one valid recipient address is required')
        username = str(config.get('smtp_username') or '').strip()
        password = str(config.get('smtp_password') or '')
        if username and not password:
            raise NotifyError(
                'SMTP password is required when a username is set')
        use_tls = _truthy(config.get('use_tls', True))
        use_ssl = _truthy(config.get('use_ssl', False))
        if not use_tls and not use_ssl and not smtp_host_allowed(
                host, smtp_allowed_hosts):
            raise NotifyError(
                'SMTP TLS is required: enable STARTTLS or '
                'implicit TLS (plaintext is allowed only for a '
                'host named in SIEM_SMTP_ALLOWED_HOSTS)')
        clean.update(
            smtp_host=host, smtp_port=port, from_addr=from_addr,
            to_addrs=to_addrs, smtp_username=username,
            smtp_password=password,
            use_tls=use_tls, use_ssl=use_ssl)
    return clean


def masked_summary(kind: str, config: Optional[dict]) -> str:
    """What the UI may show about a channel's secret config: never
    the secret itself, never recipient addresses."""
    if not config:
        return 'secret unavailable (check SIEM_ENCRYPTION_KEY)'
    if kind == 'telegram':
        chat = str(config.get('chat_id') or '')
        tail = chat[-4:] if len(chat) > 4 else '••••'
        return f'bot token •••• · chat ••••{tail}'
    if kind == 'webhook':
        parts = urlsplit(str(config.get('url') or ''))
        signed = ' · signed' if config.get('signing_secret') else ''
        return f'{parts.scheme}://{parts.hostname}/••••{signed}'
    count = len(config.get('to_addrs') or [])
    return (f"SMTP {config.get('smtp_host', '')}:"
            f"{config.get('smtp_port', '')} · {count} recipient(s)")


# -------------------------------------------------------------- channels
def is_secondary(channel) -> bool:
    return str(channel['user_scope']).endswith(':secondary')


def create_channel(conn, *, target_id, kind: str, config: dict,
                   min_severity: str = 'high', quiet_hours: str = '',
                   enabled: bool = True, secondary: bool = False,
                   created_by: str, cfg: Optional[dict] = None) -> int:
    """Validate, encrypt and insert a channel. Refuses to save when
    no valid SIEM_ENCRYPTION_KEY is configured. Caller commits;
    audited here (kind/target only, never secrets)."""
    cfg = cfg or resolve_config()
    if min_severity not in SEVERITY_RANK:
        raise NotifyError('min severity must be low/medium/high/critical')
    quiet_hours = validate_quiet_hours(quiet_hours)
    clean = validate_channel(
        kind, config, allow_private=cfg['allow_private'],
        smtp_allowed_hosts=cfg.get('smtp_allowed_hosts', ()))
    config_enc = encrypt_config(
        clean, cfg['encryption_key'],
        previous=cfg.get('encryption_key_previous'))
    scope = 'global' if target_id is None else 'target'
    if secondary:
        scope += ':secondary'
    owner = conn.execute(
        'SELECT id FROM users WHERE username=?',
        (created_by,)).fetchone()
    try:
        cur = conn.execute(
            'INSERT INTO notification_channels(target_id,user_scope,'
            'kind,config_enc,min_severity,quiet_hours,enabled,'
            'created_by,created_at,owner_user_id) '
            'VALUES(?,?,?,?,?,?,?,?,?,?)',
            (target_id, scope, kind, config_enc, min_severity,
             quiet_hours, 1 if enabled else 0, created_by,
             dbmod.now_iso(), owner['id'] if owner else None))
    except sqlite3.OperationalError:
        cur = conn.execute(
            'INSERT INTO notification_channels(target_id,user_scope,'
            'kind,config_enc,min_severity,quiet_hours,enabled,'
            'created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)',
            (target_id, scope, kind, config_enc, min_severity,
             quiet_hours, 1 if enabled else 0, created_by,
             dbmod.now_iso()))
    dbmod.audit(conn, created_by, 'notification_channel_created',
                f'channel={cur.lastrowid} kind={kind} '
                f'target={target_id if target_id is not None else "global"} '
                f'min_severity={min_severity} secondary={bool(secondary)}')
    return cur.lastrowid


def list_channels(conn, scope, cfg: Optional[dict] = None) -> list:
    """Channels visible under a target scope (None = Admin/all).
    Global channels are Admin-only; target channels need the target
    in scope. Secrets come back masked only."""
    cfg = cfg or resolve_config()
    rows = conn.execute(
        'SELECT c.*, t.name AS target_name FROM notification_channels c '
        'LEFT JOIN targets t ON t.id=c.target_id '
        'WHERE COALESCE(c.is_selftest,0)=0 ORDER BY c.id').fetchall()
    out = []
    for row in rows:
        if scope is not None and (
                row['target_id'] is None
                or row['target_id'] not in scope):
            continue
        item = {k: row[k] for k in row.keys() if k != 'config_enc'}
        item['secondary'] = is_secondary(row)
        try:
            config = decrypt_config(
                row['config_enc'], cfg['encryption_key'],
                previous=cfg.get('encryption_key_previous'))
            item['name'] = config.get('name') or f"channel {row['id']}"
            item['masked'] = masked_summary(row['kind'], config)
        except NotifyError:
            item['name'] = f"channel {row['id']}"
            item['masked'] = masked_summary(row['kind'], None)
        out.append(item)
    return out


def get_channel(conn, channel_id: int):
    return conn.execute(
        'SELECT c.*, t.name AS target_name FROM notification_channels c '
        'LEFT JOIN targets t ON t.id=c.target_id WHERE c.id=?',
        (channel_id,)).fetchone()


def channel_visible(channel, scope) -> bool:
    if scope is None:
        return True
    return channel['target_id'] is not None \
        and channel['target_id'] in scope


def set_channel_enabled(conn, channel_id: int, enabled: bool,
                        actor: str) -> None:
    conn.execute('UPDATE notification_channels SET enabled=? WHERE id=?',
                 (1 if enabled else 0, channel_id))
    dbmod.audit(conn, actor, 'notification_channel_toggled',
                f'channel={channel_id} enabled={bool(enabled)}')


def set_channel_selftest_enabled(conn, channel_id: int,
                                 enabled: bool, actor: str) -> None:
    """Phase 10: mark a real channel to receive one real test
    message during a pipeline self-test run (Admin-managed)."""
    conn.execute(
        'UPDATE notification_channels SET selftest_enabled=? '
        'WHERE id=? AND COALESCE(is_selftest,0)=0',
        (1 if enabled else 0, channel_id))
    dbmod.audit(conn, actor, 'notification_channel_selftest_toggled',
                f'channel={channel_id} '
                f'selftest_enabled={bool(enabled)}')


def delete_channel(conn, channel_id: int, actor: str) -> None:
    # Pending outbox rows cascade away; delivery log rows survive
    # with channel_id NULL (see db.py).
    conn.execute('DELETE FROM notification_channels WHERE id=?',
                 (channel_id,))
    dbmod.audit(conn, actor, 'notification_channel_deleted',
                f'channel={channel_id}')


def recent_log(conn, scope, limit: int = 50) -> list:
    """Delivery log rows visible under scope. Rows whose channel was
    deleted (channel_id NULL) and global-channel rows are Admin-only."""
    rows = conn.execute(
        'SELECT l.*, c.target_id AS channel_target_id, '
        't.name AS target_name FROM notification_log l '
        'LEFT JOIN notification_channels c ON c.id=l.channel_id '
        'LEFT JOIN targets t ON t.id=c.target_id '
        'ORDER BY l.id DESC LIMIT ?', (limit * 4,)).fetchall()
    out = []
    for row in rows:
        if scope is not None and (
                row['channel_target_id'] is None
                or row['channel_target_id'] not in scope):
            continue
        out.append({k: row[k] for k in row.keys()})
        if len(out) >= limit:
            break
    return out


# --------------------------------------------------------------- messages
_EVENT_PHRASE = {
    'incident_created': 'New incident needs analyst review.',
    'incident_assigned': 'Incident assigned; please review.',
    'severity_escalated':
        'Incident severity escalated; review soon.',
    'ack_sla_escalation':
        'Still unacknowledged past the response target; '
        'please acknowledge.',
    'sla_breach':
        'SLA breached: this incident passed its response or '
        'resolution target; please review.',
    'test': 'Test notification; delivery works.',
    'digest': 'Hourly digest of low-severity incidents.',
    'weekly_digest': 'Weekly security digest for your targets.',
    'selftest_failed':
        'Pipeline self-test failed; ingest, detection or '
        'notification enqueue may be broken.',
    'audit_checkpoint':
        'Daily tamper-evident audit checkpoint stored.',
}


def build_text(*, severity: str, target_name: str, title: str,
               event_kind: str, risk=None, mitre: str = '',
               link: str = '', synthetic: bool = False) -> str:
    """Short English summary + link. Deliberately excludes
    evidence, usernames, IPs and reasons (which can name accounts)."""
    phrase = _EVENT_PHRASE.get(event_kind, 'Security notification.')
    head = f"[{severity.upper()}] {target_name or 'global'} — {title}"
    if synthetic:
        head += ' (synthetic)'
    facts = []
    if risk is not None:
        facts.append(f'risk {risk}/100')
    if mitre:
        facts.append(f'MITRE {mitre}')
    lines = [head]
    if facts:
        lines.append(' · '.join(facts))
    lines.append(phrase)
    if link:
        lines.append(link)
    return '\n'.join(lines)


def incident_link(incident_id, cfg: dict) -> str:
    path = f'/incidents/{incident_id}'
    base = public_base_url(cfg)
    return f'{base}{path}' if base else path


# ---------------------------------------------------------------- enqueue
def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec='microseconds')


def _parse_iso(value) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _tz(cfg: dict):
    try:
        return ZoneInfo(str(cfg.get('timezone') or 'UTC'))
    except (ZoneInfoNotFoundError, ValueError):
        return timezone.utc


def quiet_until(quiet_hours: str, now: datetime, cfg: dict) \
        -> Optional[datetime]:
    """If ``now`` falls inside the channel's quiet window (in the
    configured timezone), return when it ends (UTC); else None.
    Windows may wrap midnight (22:00-07:00)."""
    match = _QUIET_RE.match(str(quiet_hours or ''))
    if not match:
        return None
    start_h, start_m, end_h, end_m = (int(g) for g in match.groups())
    local = now.astimezone(_tz(cfg))
    start = local.replace(hour=start_h, minute=start_m, second=0,
                          microsecond=0)
    end = local.replace(hour=end_h, minute=end_m, second=0,
                        microsecond=0)
    if start == end:
        return None
    if start < end:  # same-day window
        if start <= local < end:
            return end.astimezone(timezone.utc)
        return None
    # wrapping window
    if local >= start:
        return (end + timedelta(days=1)).astimezone(timezone.utc)
    if local < end:
        return end.astimezone(timezone.utc)
    return None


def _digest_due(now: datetime, cfg: dict) -> datetime:
    window = int(cfg['digest_window_seconds'])
    if window <= 0:
        return now
    epoch = int(now.timestamp())
    return datetime.fromtimestamp(
        (epoch // window + 1) * window, tz=timezone.utc)


def enqueue(conn, event_kind: str, *, target_id=None,
            severity: str = 'medium', title: str = '',
            text: Optional[str] = None, link: str = '',
            dedup_base: Optional[str] = None, incident_id=None,
            risk=None, mitre: str = '', target_name: str = '',
            synthetic: bool = False, include_secondary: bool = False,
            cfg: Optional[dict] = None,
            now: Optional[datetime] = None,
            channel_ids: Optional[list] = None) -> list:
    """Route one notification to matching channels and write outbox
    rows in the caller's transaction. Returns inserted outbox ids.

    Generic entry point for later phases (silence expiry, backup
    failure, self-test): pass a stable ``dedup_base`` so repeats of
    the same event collapse per channel. Routing: enabled channels
    whose target matches (global channels match everything), whose
    min_severity is met; secondary (escalation-only) channels are
    skipped unless ``include_secondary``. Low severity goes to the
    hourly digest; quiet hours defer below-critical sends until the
    window ends. Never decrypts channel secrets, so a broken secret
    cannot fail the caller (e.g. ingest)."""
    cfg = cfg or resolve_config()
    now = now or datetime.now(timezone.utc)
    if severity not in SEVERITY_RANK:
        severity = 'medium'
    try:
        channels = conn.execute(
            'SELECT * FROM notification_channels WHERE enabled=1 '
            'ORDER BY id').fetchall()
    except sqlite3.OperationalError:
        return []  # pre-Phase-3 database; migration adds the tables
    if not channels:
        return []
    if target_name == '' and target_id is not None:
        row = conn.execute('SELECT name FROM targets WHERE id=?',
                           (target_id,)).fetchone()
        target_name = row['name'] if row else ''
    if text is None:
        text = build_text(severity=severity, target_name=target_name,
                          title=title, event_kind=event_kind,
                          risk=risk, mitre=mitre, link=link,
                          synthetic=synthetic)
    payload = {
        'event_kind': event_kind, 'severity': severity,
        'target_id': target_id, 'target_name': target_name,
        'incident_id': incident_id, 'title': title, 'risk': risk,
        'mitre': mitre, 'link': link, 'text': text,
    }
    base = dedup_base or f'{event_kind}:{incident_id}:{title}'
    inserted = []
    for channel in channels:
        if channel_ids is not None:
            # Explicit channel list (weekly digest to the owner's
            # own channels): routing filters do not apply, the
            # caller already scoped the list.
            if channel['id'] not in channel_ids:
                continue
        else:
            if channel['target_id'] is not None \
                    and channel['target_id'] != target_id:
                continue
            if SEVERITY_RANK[severity] < \
                    SEVERITY_RANK[channel['min_severity']]:
                continue
            if is_secondary(channel) and not include_secondary:
                continue
        stored_kind = event_kind
        status = 'pending'
        due = now
        if severity == 'low' and event_kind != 'test':
            stored_kind = 'digest'
            status = 'digest'
            due = _digest_due(now, cfg)
        if severity != 'critical':
            until = quiet_until(channel['quiet_hours'], now, cfg)
            if until and until > due:
                due = until
        dedup_key = hashlib.sha256(
            f"{base}|{severity}|{event_kind}|{channel['id']}"
            .encode()).hexdigest()
        cur = conn.execute(
            'INSERT OR IGNORE INTO notification_outbox(channel_id,'
            'event_kind,dedup_key,payload_json,status,attempts,'
            'next_attempt_at,created_at) VALUES(?,?,?,?,?,0,?,?)',
            (channel['id'], stored_kind, dedup_key,
             json.dumps(payload), status, _iso(due), _iso(now)))
        if cur.rowcount:
            inserted.append(cur.lastrowid)
    return inserted


def enqueue_incident(conn, incident_id: int, event_kind: str,
                     cfg: Optional[dict] = None,
                     dedup_suffix: str = '',
                     include_secondary: bool = False,
                     now: Optional[datetime] = None) -> list:
    """Enqueue notifications for one incident row. Same-transaction
    with the incident write; the caller commits."""
    cfg = cfg or resolve_config()
    row = conn.execute(
        'SELECT i.*, t.name AS target_name FROM incidents i '
        'LEFT JOIN targets t ON t.id=i.target_id WHERE i.id=?',
        (incident_id,)).fetchone()
    if row is None:
        return []
    return enqueue(
        conn, event_kind, target_id=row['target_id'],
        severity=row['severity'], title=row['title'],
        link=incident_link(incident_id, cfg),
        dedup_base=f'incident:{incident_id}{dedup_suffix}',
        incident_id=incident_id, risk=row['risk_score'],
        mitre=row['mitre'] or '', target_name=row['target_name'] or '',
        synthetic=bool(row['synthetic']),
        include_secondary=include_secondary, cfg=cfg, now=now)


def check_escalations(conn, cfg: Optional[dict] = None,
                      now: Optional[datetime] = None) -> list:
    """Re-notify (primary + secondary channels) for critical/high
    incidents still NEW (unacknowledged) past their ack SLA.
    Acknowledgement is its own lifecycle state. Repeats once per
    SLA interval; the dedup key carries the round so repeats are
    deliberate, and two workers racing collapse onto the same
    rows. Caller commits."""
    cfg = cfg or resolve_config()
    now = now or datetime.now(timezone.utc)
    sla = {'critical': cfg['ack_sla_critical_minutes'] * 60,
           'high': cfg['ack_sla_high_minutes'] * 60}
    try:
        rows = conn.execute(
            "SELECT id, severity, first_seen FROM incidents "
            "WHERE COALESCE(NULLIF(status,''),'NEW')='NEW' "
            "AND disposition='OPEN' "
            "AND severity IN ('critical','high')").fetchall()
    except sqlite3.OperationalError:
        return []
    inserted = []
    for row in rows:
        first = _parse_iso(row['first_seen'])
        if first is None:
            continue
        age = (now - first).total_seconds()
        window = sla[row['severity']]
        if age < window:
            continue
        round_no = int(age // window)
        inserted += enqueue_incident(
            conn, row['id'], 'ack_sla_escalation', cfg=cfg,
            dedup_suffix=f':ack:{round_no}', include_secondary=True,
            now=now)
    return inserted


def enqueue_test(conn, channel_id: int, actor: str,
                 cfg: Optional[dict] = None) -> int:
    """Queue a test message for exactly one channel (bypasses
    routing/quiet/digest so the operator gets a prompt answer).
    Audited; caller commits, then processes the outbox."""
    cfg = cfg or resolve_config()
    channel = get_channel(conn, channel_id)
    if channel is None:
        raise NotifyError('channel not found')
    text = build_text(severity='medium',
                      target_name=channel['target_name'] or 'global',
                      title='Test notification', event_kind='test',
                      link=public_base_url(cfg))
    payload = {'event_kind': 'test', 'severity': 'medium',
               'target_id': channel['target_id'],
               'target_name': channel['target_name'] or '',
               'incident_id': None, 'title': 'Test notification',
               'risk': None, 'mitre': '', 'link': public_base_url(cfg),
               'text': text}
    now = datetime.now(timezone.utc)
    cur = conn.execute(
        'INSERT INTO notification_outbox(channel_id,event_kind,'
        'dedup_key,payload_json,status,attempts,next_attempt_at,'
        'created_at) VALUES(?,?,?,?,?,0,?,?)',
        (channel_id, 'test', f'test:{uuid.uuid4().hex}',
         json.dumps(payload), 'pending', _iso(now), _iso(now)))
    dbmod.audit(conn, actor, 'notification_test_sent',
                f'channel={channel_id} kind={channel["kind"]}')
    return cur.lastrowid


# ------------------------------------------------------------ SSRF guard
def _default_resolver(host: str, port: int) -> list:
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    seen = []
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.append(addr)
    return seen


def _guarded_addresses(host: str, port: int, resolver=None,
                       label: str = 'webhook') -> list:
    """Resolve ``host`` and require EVERY answer to be a public
    (global) address. The caller dials one of these exact addresses,
    so the name cannot rebind between check and connect."""
    literal = _literal_ip(host)
    if literal is not None:
        addresses = [host]
    else:
        resolve = resolver or _default_resolver
        try:
            addresses = list(resolve(host, port))
        except Exception as exc:
            raise NotifyDeliveryError(
                f'cannot resolve {label} host ({type(exc).__name__})'
            ) from exc
    if not addresses:
        raise NotifyDeliveryError(f'{label} host resolved to nothing')
    for addr in addresses:
        ip = _literal_ip(str(addr))
        if ip is None or not ip.is_global:
            raise NotifyDeliveryError(
                f'{label} host resolves to a private/loopback/'
                'link-local/reserved address; refusing '
                '(SSRF guard)')
    return [str(a) for a in addresses]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to a pre-validated IP, TLS verified against the host
    name (SNI + certificate), Host header set by http.client."""

    def __init__(self, host, ip, port, timeout):
        super().__init__(host, port=port, timeout=timeout,
                         context=ssl.create_default_context())
        self._pinned_ip = ip

    def connect(self):
        raw = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(
            raw, server_hostname=self.host)


def _pinned_request(url: str, body: bytes, headers: dict,
                    timeout: int, allow_private: bool,
                    resolver=None):
    """One HTTP(S) request with the SSRF guard applied to the exact
    address dialled. Returns (status, headers dict, body bytes)."""
    parts = urlsplit(url)
    host = parts.hostname or ''
    port = parts.port or (443 if parts.scheme == 'https' else 80)
    path = parts.path or '/'
    if parts.query:
        path += '?' + parts.query
    if allow_private and _is_loopback(host):
        addresses = [host if _literal_ip(host) else '127.0.0.1']
    else:
        addresses = _guarded_addresses(host, port, resolver)
    last_error = None
    for ip in addresses:
        try:
            if parts.scheme == 'https':
                conn = _PinnedHTTPSConnection(host, ip, port, timeout)
            else:
                conn = http.client.HTTPConnection(
                    ip, port=port, timeout=timeout)
                headers = dict(headers)
                headers.setdefault('Host', host)
            try:
                conn.request('POST', path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read(65536)
                resp_headers = {k.lower(): v for k, v in
                                resp.getheaders()}
                return resp.status, resp_headers, data
            finally:
                conn.close()
        except NotifyDeliveryError:
            raise
        except Exception as exc:  # try the next validated address
            last_error = exc
    raise NotifyDeliveryError(
        f'connection failed ({type(last_error).__name__})')


def http_send(url: str, body: bytes, headers: dict, cfg: dict,
              transport: Optional[Callable] = None,
              resolver=None, fixed_host: Optional[str] = None):
    """POST with redirect handling. Every hop is re-validated: https
    only (except the test-only loopback endpoint), public addresses
    only, and ``fixed_host`` (the telegram Bot API host) may never
    change. Redirect targets never inherit the test override."""
    allow_private = bool(cfg.get('allow_private'))
    current_url, current_body = url, body
    for hop in range(4):
        parts = urlsplit(current_url)
        host = parts.hostname or ''
        if fixed_host and host != fixed_host:
            raise NotifyDeliveryError(
                'refusing to follow a redirect away from the '
                'fixed Bot API host')
        hop_allow_private = allow_private and hop == 0
        validate_webhook_url(current_url,
                             allow_private=hop_allow_private)
        if transport is not None:
            # Injected transport (tests): URL shape/scheme/literal-IP
            # checks above still apply; DNS is the fake's business,
            # but a redirect hop still faces the checks above.
            status, resp_headers, data = transport(
                current_url, current_body, headers, cfg['timeout'])
        else:
            status, resp_headers, data = _pinned_request(
                current_url, current_body, headers, cfg['timeout'],
                allow_private=hop_allow_private, resolver=resolver)
        if status in (301, 302, 303, 307, 308):
            location = resp_headers.get('location') or ''
            if not location:
                return status, resp_headers, data
            if hop == 3:
                raise NotifyDeliveryError('too many redirects')
            current_url = urljoin(current_url, location)
            if status == 303:
                current_body = b''
            continue
        return status, resp_headers, data
    raise NotifyDeliveryError('too many redirects')


# --------------------------------------------------------------- delivery
def deliver(channel, payload: dict, cfg: dict, transport=None,
            resolver=None, smtp_factory=None) -> None:
    """Deliver one payload via one channel. Raises
    NotifyDeliveryError with a secret-free message on failure."""
    kind = channel['kind']
    text = str(payload.get('text') or '')
    secrets = []
    try:
        config = decrypt_config(
            channel['config_enc'], cfg['encryption_key'],
            previous=cfg.get('encryption_key_previous'))
        secrets = [config.get(k) for k in
                   ('bot_token', 'url', 'signing_secret',
                    'smtp_password')]
        if kind == 'telegram':
            body = json.dumps({
                'chat_id': config['chat_id'],
                'text': text[:TELEGRAM_TEXT_LIMIT],
                'disable_web_page_preview': True,
            }).encode()
            url = (f'https://{TELEGRAM_HOST}/bot'
                   f"{config['bot_token']}/sendMessage")
            status, _h, data = http_send(
                url, body, {'Content-Type': 'application/json'}, cfg,
                transport=transport, resolver=resolver,
                fixed_host=TELEGRAM_HOST)
            _require_ok(status, data, secrets)
        elif kind == 'webhook':
            body = json.dumps({
                'text': text,
                'event_kind': payload.get('event_kind'),
                'severity': payload.get('severity'),
                'target': payload.get('target_name'),
                'incident_id': payload.get('incident_id'),
                'title': payload.get('title'),
                'risk': payload.get('risk'),
                'mitre': payload.get('mitre'),
                'link': payload.get('link'),
            }, sort_keys=True).encode()
            headers = {'Content-Type': 'application/json'}
            if config.get('signing_secret'):
                signature = hmac.new(
                    config['signing_secret'].encode(), body,
                    hashlib.sha256).hexdigest()
                headers['X-Signature-256'] = f'sha256={signature}'
            status, _h, data = http_send(
                config['url'], body, headers, cfg,
                transport=transport, resolver=resolver)
            _require_ok(status, data, secrets)
        else:  # email
            _deliver_email(config, payload, text, cfg, smtp_factory,
                           resolver=resolver)
    except NotifyDeliveryError:
        raise
    except NotifyError as exc:
        raise NotifyDeliveryError(_scrub(str(exc), secrets)) from exc
    except Exception as exc:
        raise NotifyDeliveryError(
            _scrub(f'{type(exc).__name__}: {exc}', secrets)) from exc


def _require_ok(status: int, data: bytes, secrets) -> None:
    if 200 <= status < 300:
        return
    snippet = _scrub(data.decode('utf-8', 'replace')[:120], secrets)
    raise NotifyDeliveryError(f'HTTP {status} {snippet}'.strip())


def _resolve_smtp_addresses(host, port, cfg, resolver=None):
    """Addresses to dial for SMTP, SSRF-guarded at connect time.

    Allowlisted hosts (explicit operator exception) may resolve to
    private addresses; every other host must resolve only to global
    addresses (IPv4 and IPv6), exactly like webhooks. The caller
    dials one of these exact addresses, so the name cannot rebind
    between check and connect."""
    if smtp_host_allowed(host, cfg.get('smtp_allowed_hosts', ())):
        literal = _literal_ip(host.strip('[]'))
        if literal is not None:
            return [host.strip('[]')]
        resolve = resolver or _default_resolver
        try:
            addresses = [str(a) for a in resolve(host, port)]
        except Exception as exc:
            raise NotifyDeliveryError(
                f'cannot resolve SMTP host '
                f'({type(exc).__name__})') from exc
        if not addresses:
            raise NotifyDeliveryError(
                'SMTP host resolved to nothing')
        return addresses
    return _guarded_addresses(host, port, resolver, label='SMTP')


def _pinned_smtp(host, ip, port, timeout, use_ssl):
    """SMTP over a pre-validated IP; TLS SNI/cert verification use
    the original host name, never the dialled address."""
    raw = socket.create_connection((ip, port), timeout)
    try:
        if use_ssl:
            sock = ssl.create_default_context().wrap_socket(
                raw, server_hostname=host)
        else:
            sock = raw
        server = smtplib.SMTP(timeout=timeout)
        server.sock = sock
        server.file = sock.makefile('rb')
        server._host = host
        code, _msg = server.getreply()
        if code != 220:
            raise NotifyDeliveryError(
                f'SMTP greeting refused (code {code})')
        return server
    except Exception:
        try:
            raw.close()
        except Exception:
            pass
        raise


def _deliver_email(config: dict, payload: dict, text: str, cfg: dict,
                   smtp_factory=None, resolver=None) -> None:
    message = EmailMessage()
    severity = str(payload.get('severity') or 'medium').upper()
    message['Subject'] = (
        f"[SIEM {severity}] {payload.get('title') or 'notification'}"
    )[:200]
    message['From'] = config['from_addr']
    message['To'] = ', '.join(config['to_addrs'])
    message.set_content(text)
    host = str(config.get('smtp_host') or '').strip()
    port = int(config.get('smtp_port') or 587)
    allowed = cfg.get('smtp_allowed_hosts', ())
    # Re-validate the stored config at send time: a channel saved
    # before this guard existed (or under an allowlist that has
    # since been removed) must not keep reaching internal hosts.
    try:
        validate_smtp_host(host, allowed)
    except NotifyError as exc:
        raise NotifyDeliveryError(str(exc)) from exc
    use_ssl = bool(config.get('use_ssl'))
    use_tls = bool(config.get('use_tls', True))
    if not use_tls and not use_ssl and not smtp_host_allowed(
            host, allowed):
        raise NotifyDeliveryError(
            'SMTP TLS is required (STARTTLS or implicit TLS); '
            'refusing plaintext delivery')
    if smtp_factory is not None:
        # Injected factory (tests): destination/TLS checks above
        # still apply; DNS and dialling are the fake's business.
        server = smtp_factory(host, port, timeout=cfg['timeout'])
        servers = [server]
    else:
        addresses = _resolve_smtp_addresses(
            host, port, cfg, resolver)
        servers = []
        last_error = None
        for ip in addresses:
            try:
                servers = [_pinned_smtp(
                    host, ip, port, cfg['timeout'], use_ssl)]
                break
            except Exception as exc:
                last_error = exc
        if not servers:
            raise NotifyDeliveryError(
                'SMTP connection failed '
                f'({type(last_error).__name__})')
    server = servers[0]
    try:
        if use_tls and not use_ssl:
            # smtplib verifies the certificate against the host
            # name (server._host) with SNI, even though the socket
            # was dialled to the pinned IP. A server that does not
            # offer STARTTLS raises here instead of falling back
            # to plaintext.
            server.starttls(context=ssl.create_default_context())
        if config.get('smtp_username'):
            server.login(config['smtp_username'],
                         config.get('smtp_password') or '')
        server.send_message(message)
    finally:
        try:
            server.quit()
        except Exception:
            pass


# ----------------------------------------------------------------- worker
def _acquire_lease(conn, owner: str, now: datetime) -> bool:
    conn.execute('BEGIN IMMEDIATE')
    try:
        row = conn.execute(
            'SELECT owner, expires_at FROM worker_leases WHERE name=?',
            (LEASE_NAME,)).fetchone()
        expires = _parse_iso(row['expires_at']) if row else None
        if row and row['owner'] != owner and expires and expires > now:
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


def _release_lease(conn, owner: str) -> None:
    conn.execute('DELETE FROM worker_leases WHERE name=? AND owner=?',
                 (LEASE_NAME, owner))
    conn.commit()


def _sent_since(conn, since: datetime, channel_id=None) -> int:
    sql = ("SELECT COUNT(*) n FROM notification_log "
           "WHERE status='sent' AND created_at>=?")
    params = [_iso(since)]
    if channel_id is not None:
        sql += ' AND channel_id=?'
        params.append(channel_id)
    return conn.execute(sql, params).fetchone()['n']


def _last_sent_at(conn, channel_id: int) -> Optional[datetime]:
    row = conn.execute(
        "SELECT MAX(created_at) m FROM notification_log "
        "WHERE status='sent' AND channel_id=?",
        (channel_id,)).fetchone()
    return _parse_iso(row['m']) if row and row['m'] else None


def _log(conn, outbox_id, channel, event_kind, status, detail,
         attempt, now) -> None:
    conn.execute(
        'INSERT INTO notification_log(outbox_id,channel_id,kind,'
        'event_kind,status,detail,attempt,created_at) '
        'VALUES(?,?,?,?,?,?,?,?)',
        (outbox_id, channel['id'], channel['kind'], event_kind,
         status, str(detail)[:300], attempt, _iso(now)))


def _defer(conn, outbox_ids, until: datetime) -> None:
    for outbox_id in outbox_ids:
        conn.execute(
            'UPDATE notification_outbox SET next_attempt_at=? '
            'WHERE id=?', (_iso(until), outbox_id))
    conn.commit()


def _rate_defer_until(conn, channel, cfg, now) -> Optional[datetime]:
    """Rate caps: global + per-channel per minute, plus at most one
    telegram message per second per chat (per channel here, since a
    channel is one chat). Deferral is not a failed attempt."""
    if _sent_since(conn, now - timedelta(seconds=60)) \
            >= cfg['global_per_min']:
        return now + timedelta(seconds=30)
    if _sent_since(conn, now - timedelta(seconds=60), channel['id']) \
            >= cfg['channel_per_min']:
        return now + timedelta(seconds=30)
    if channel['kind'] == 'telegram':
        last = _last_sent_at(conn, channel['id'])
        if last and (now - last).total_seconds() < 1:
            return last + timedelta(seconds=1)
    return None


def _attempt(conn, channel, rows: list, payload: dict, cfg, now,
             transport, resolver, smtp_factory, result: dict,
             digest: bool = False) -> None:
    """One delivery attempt for one outbox row (or one digest group).
    Updates outbox + log and commits; never raises."""
    attempt_no = max(r['attempts'] for r in rows) + 1
    event_kind = 'digest' if digest else rows[0]['event_kind']
    try:
        deliver(channel, payload, cfg, transport=transport,
                resolver=resolver, smtp_factory=smtp_factory)
    except NotifyDeliveryError as exc:
        dead = attempt_no >= cfg['max_attempts']
        backoff = min(cfg['backoff_cap'],
                      cfg['backoff_base'] * (2 ** (attempt_no - 1)))
        for row in rows:
            conn.execute(
                'UPDATE notification_outbox SET attempts=?,'
                'status=?,next_attempt_at=?,last_error=? WHERE id=?',
                (attempt_no, 'dead' if dead else row['status'],
                 _iso(now + timedelta(seconds=backoff)),
                 str(exc)[:300], row['id']))
        _log(conn, rows[0]['id'], channel, event_kind,
             'dead' if dead else 'failed', str(exc), attempt_no, now)
        conn.commit()
        result['dead' if dead else 'failed'] += 1
        return
    for row in rows:
        conn.execute(
            'UPDATE notification_outbox SET attempts=?,status=?,'
            'sent_at=?,last_error=? WHERE id=?',
            (attempt_no, 'digested' if digest else 'sent',
             _iso(now), '', row['id']))
    detail = f'digest of {len(rows)}' if digest else 'delivered'
    _log(conn, rows[0]['id'], channel, event_kind, 'sent', detail,
         attempt_no, now)
    conn.commit()
    result['digests' if digest else 'sent'] += 1


def process_outbox_once(db_path, cfg: Optional[dict] = None,
                        now: Optional[datetime] = None,
                        transport=None, resolver=None,
                        smtp_factory=None, limit: int = 50) -> dict:
    """Deliver due outbox rows once, under the worker lease. Safe to
    call from the worker thread, the CLI and the test-send route:
    if another holder owns the lease this returns immediately with
    ``lease_held`` true. Delivery is at-least-once: a crash between
    send and bookkeeping can repeat one message after lease expiry.
    """
    cfg = cfg or resolve_config()
    now = now or datetime.now(timezone.utc)
    result = {'sent': 0, 'failed': 0, 'dead': 0, 'deferred': 0,
              'digests': 0, 'lease_held': False}
    own_conn = not isinstance(db_path, sqlite3.Connection)
    conn = dbmod.connect(db_path) if own_conn else db_path
    owner = f'{os.getpid()}:{uuid.uuid4().hex[:12]}'
    try:
        try:
            acquired = _acquire_lease(conn, owner, now)
        except sqlite3.OperationalError:
            return result  # tables not migrated yet; nothing to do
        if not acquired:
            result['lease_held'] = True
            return result
        try:
            _process_digests(conn, cfg, now, transport, resolver,
                             smtp_factory, result, owner)
            rows = conn.execute(
                "SELECT o.*, c.kind AS channel_kind FROM "
                "notification_outbox o JOIN notification_channels c "
                "ON c.id=o.channel_id WHERE o.status='pending' "
                "AND COALESCE(c.is_selftest,0)=0 "
                "AND o.next_attempt_at<=? ORDER BY o.id LIMIT ?",
                (_iso(now), limit)).fetchall()
            for row in rows:
                channel = get_channel(conn, row['channel_id'])
                if channel is None or not channel['enabled']:
                    continue
                payload = json.loads(row['payload_json'])
                if payload.get('severity') != 'critical':
                    until = quiet_until(channel['quiet_hours'], now,
                                        cfg)
                    if until:
                        _defer(conn, [row['id']], until)
                        result['deferred'] += 1
                        continue
                defer = _rate_defer_until(conn, channel, cfg, now)
                if defer:
                    _defer(conn, [row['id']], defer)
                    result['deferred'] += 1
                    continue
                _renew_lease(conn, owner, now)
                _attempt(conn, channel, [row], payload, cfg, now,
                         transport, resolver, smtp_factory, result)
            return result
        finally:
            _release_lease(conn, owner)
    finally:
        if own_conn:
            conn.close()


def _process_digests(conn, cfg, now, transport, resolver,
                     smtp_factory, result, owner) -> None:
    rows = conn.execute(
        "SELECT * FROM notification_outbox WHERE status='digest' "
        "AND next_attempt_at<=? ORDER BY channel_id, id",
        (_iso(now),)).fetchall()
    groups: dict = {}
    for row in rows:
        groups.setdefault(row['channel_id'], []).append(row)
    for channel_id, group in groups.items():
        channel = get_channel(conn, channel_id)
        if channel is None or not channel['enabled'] or (
                'is_selftest' in channel.keys()
                and channel['is_selftest']):
            continue
        until = quiet_until(channel['quiet_hours'], now, cfg)
        if until:
            _defer(conn, [r['id'] for r in group], until)
            result['deferred'] += 1
            continue
        defer = _rate_defer_until(conn, channel, cfg, now)
        if defer:
            _defer(conn, [r['id'] for r in group], defer)
            result['deferred'] += 1
            continue
        payloads = [json.loads(r['payload_json']) for r in group]
        lines = [build_text(
            severity='low', target_name='', title='',
            event_kind='digest')]
        for payload in payloads[:20]:
            lines.append(
                f"- [{str(payload.get('severity', 'low')).upper()}] "
                f"{payload.get('target_name') or 'global'} — "
                f"{payload.get('title') or ''} "
                f"{payload.get('link') or ''}".rstrip())
        if len(payloads) > 20:
            lines.append(f'- and {len(payloads) - 20} more')
        payload = {'event_kind': 'digest', 'severity': 'low',
                   'target_name': '', 'incident_id': None,
                   'title': f'{len(group)} low-severity incident(s)',
                   'risk': None, 'mitre': '', 'link': '',
                   'text': '\n'.join(lines)}
        _renew_lease(conn, owner, now)
        _attempt(conn, channel, group, payload, cfg, now, transport,
                 resolver, smtp_factory, result, digest=True)


def run_once(db_path, cfg: Optional[dict] = None, **kwargs) -> dict:
    """Escalation check + Phase 7 case checks (SLA breaches,
    silence) + one outbox pass (CLI / worker tick). Case-check
    notifications enqueue in the same pass and deliver below."""
    cfg = cfg or resolve_config()
    conn = dbmod.connect(db_path)
    case_result = {}
    try:
        enqueued = check_escalations(conn, cfg=cfg)
        try:
            from . import cases  # lazy: cases imports this module
            case_result = cases.check_all(conn)
        except Exception:
            case_result = {}
        conn.commit()
    except sqlite3.OperationalError:
        enqueued = []
    finally:
        conn.close()
    result = process_outbox_once(db_path, cfg=cfg, **kwargs)
    result['escalations_enqueued'] = len(enqueued)
    result['cases'] = case_result
    return result


def drain(db_path, cfg: Optional[dict] = None,
          timeout_seconds: float = 30) -> dict:
    """Graceful-drain hook: keep delivering due rows until none are
    due or the timeout passes. SIGTERM wiring lands in Phase 9;
    this is the function it will call."""
    cfg = cfg or resolve_config()
    deadline = time.monotonic() + timeout_seconds
    total = {'sent': 0, 'failed': 0, 'dead': 0, 'deferred': 0,
             'digests': 0}
    while True:
        result = process_outbox_once(db_path, cfg=cfg)
        for key in total:
            total[key] += result.get(key, 0)
        if result['lease_held'] or time.monotonic() >= deadline:
            return total
        conn = dbmod.connect(db_path)
        try:
            due = conn.execute(
                "SELECT COUNT(*) n FROM notification_outbox WHERE "
                "status IN ('pending','digest') "
                "AND next_attempt_at<=?",
                (_iso(datetime.now(timezone.utc)),)).fetchone()['n']
        except sqlite3.OperationalError:
            due = 0
        finally:
            conn.close()
        if not due:
            return total
        time.sleep(0.2)


class NotificationWorker:
    """Single background thread: escalation check + outbox delivery
    every poll interval, lease-guarded so a second server worker's
    thread idles instead of double-sending."""

    def __init__(self, db_path: str, cfg: Optional[dict] = None):
        self.db_path = db_path
        self.cfg = cfg or resolve_config()
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._loop, name='notification-worker', daemon=True)

    def start(self) -> 'NotificationWorker':
        self._thread.start()
        return self

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                run_once(self.db_path, cfg=self.cfg)
            except Exception:
                # Delivery problems are recorded per-row in the log;
                # the worker itself must keep polling.
                pass
            self._stop.wait(self.cfg['poll_seconds'])

    def stop(self, drain_timeout: float = 10) -> dict:
        self._stop.set()
        self._thread.join(timeout=drain_timeout + 5)
        return drain(self.db_path, cfg=self.cfg,
                     timeout_seconds=drain_timeout)


def start_worker(db_path: str,
                 cfg: Optional[dict] = None) -> NotificationWorker:
    return NotificationWorker(db_path, cfg).start()
