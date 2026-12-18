"""Python AI-Powered SIEM — Dashboard v2 (fresh implementation).

Part A dashboard + Part B SIEM-side service adapters for common
production service types (web frontend, GraphQL API, database, object
storage, payment gateway, text-to-speech, speech-to-text). Adapters run
on synthetic fixtures only; nothing connects to production until an
operator enables each source. No automatic blocking, ever.
"""
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, Response, abort, flash, g, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import (ai_anomaly, analytics, anomaly, cases, catalog,
               db as dbmod, detection, enrich, entities,
               llm_guardrails, mfa, notify, ops, phase10, risk,
               scheduler, scope as scopemod, services, training,
               webdetect)
from .detection import evaluate_event
from .redactor import redact_mapping, redact_text
from .report import case_pdf, incidents_pdf, text_pdf

ROLES = ('Admin', 'Analyst', 'Viewer')


class StreamRegistry:
    """Concurrent SSE stream caps (pre-push audit): per-user and
    global. Each stream holds a server thread, so an unbounded
    number of tabs/clients could exhaust the worker pool. Caps
    are per process (documented); with 2 workers the effective
    cap is at most twice the configured value."""

    def __init__(self, per_user=3, total=32):
        self.per_user = max(1, int(per_user))
        self.total = max(1, int(total))
        self._lock = threading.Lock()
        self._by_user = {}
        self._total = 0

    def acquire(self, user_id) -> bool:
        with self._lock:
            if self._total >= self.total:
                return False
            if self._by_user.get(user_id, 0) >= self.per_user:
                return False
            self._by_user[user_id] = \
                self._by_user.get(user_id, 0) + 1
            self._total += 1
            return True

    def release(self, user_id) -> None:
        with self._lock:
            count = self._by_user.get(user_id, 0)
            if count <= 1:
                self._by_user.pop(user_id, None)
            else:
                self._by_user[user_id] = count - 1
            self._total = max(0, self._total - 1)

    def counts(self) -> dict:
        with self._lock:
            return {'total': self._total,
                    'by_user': dict(self._by_user)}


class IngestFailureBucket:
    """In-memory per-IP unauthenticated-ingest failure bucket
    (pre-push audit). The first ``limit`` failures per IP per
    window still write the data-quality counter row; beyond
    that, counter writes are coalesced away (skipped) so an
    unauthenticated flood cannot force a database write per
    request. Responses are unchanged and legitimate (signed)
    ingest never touches this bucket. Per process; a restart
    resets it, which only re-allows ``limit`` counter writes."""

    def __init__(self, limit=20, window_seconds=60):
        self.limit = max(1, int(limit))
        self.window_seconds = max(1, int(window_seconds))
        self._lock = threading.Lock()
        self._hits = {}

    def should_record(self, ip, now=None) -> bool:
        now = time.time() if now is None else now
        key = hashlib.sha256(
            str(ip or '').encode()).hexdigest()
        with self._lock:
            if len(self._hits) > 10000:
                self._hits = {
                    k: v for k, v in self._hits.items()
                    if now - v[0] < self.window_seconds}
            start, count = self._hits.get(key, (now, 0))
            if now - start >= self.window_seconds:
                start, count = now, 0
            count += 1
            self._hits[key] = (start, count)
            return count <= self.limit

    def reset(self):
        with self._lock:
            self._hits.clear()


def hash_password(password):
    """Hash with an explicit method so a Werkzeug upgrade cannot
    silently change the KDF/parameters for new passwords. Existing
    hashes (any method) still verify via check_password_hash."""
    return generate_password_hash(password, method='scrypt')


_DUMMY_HASH = None


def _dummy_hash():
    """A real scrypt hash of a random password, for login timing
    equalisation when the username does not exist / is disabled."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_hex(32))
    return _DUMMY_HASH
USERNAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$')


def validate_username(username):
    username = (username or '').strip()
    if not USERNAME_RE.fullmatch(username):
        return None, ('Username must be 3-64 characters: letters, numbers, '
                      'dot, underscore or hyphen, starting with a letter '
                      'or number.')
    return username, None


def validate_password(password, username=''):
    password = password or ''
    classes = sum(bool(re.search(pat, password)) for pat in
                  (r'[a-z]', r'[A-Z]', r'[0-9]', r'[^A-Za-z0-9]'))
    if len(password) < 12 or classes < 3:
        return ('Password must be at least 12 characters and use at least '
                'three of: lowercase, uppercase, numbers, symbols.')
    if username and password.lower() == username.lower():
        return 'Password must not match the username.'
    return None
MAX_BODY = 64 * 1024
FIELD_LIMITS = {'event_id': 128, 'event_type': 64, 'username': 128,
                'db_user': 128, 'table_name': 128, 'outcome': 32,
                'query_fingerprint': 128, 'evidence': 2000,
                'http_method': 10, 'method': 10, 'path': 1024,
                'url': 1024, 'request_uri': 1024, 'query_string': 2048,
                'user_agent': 512, 'referer': 512, 'referer_host': 128,
                'service': 32, 'operation_name': 128, 'operation': 128,
                'action': 128, 'operation_type': 16, 'bucket': 128,
                'resource_name': 128, 'metric_name': 64, 'source_ip': 64,
                'usage_unit_kind': 32, 'honeytoken_key': 256,
                'request_id': 128}
EVENT_TYPES = {
    'http_request', 'page_view', 'login_success', 'login_failed',
    'privilege_change', 'data_export', 'connector_heartbeat',
    'db_login_failed', 'db_grant',
    'db_revoke', 'db_drop', 'db_alter', 'db_bulk_export', 'db_query',
    'db_injection_pattern', 'honeytoken_access',
} | services.ALL_SERVICE_EVENT_TYPES
# MITRE ATT&CK tactics/techniques come from the rule catalog
# (single source; includes T1496 and T1562.001). The heatmap
# shows techniques OBSERVED in incidents; rule/tested coverage
# lives on the MITRE page, never claimed from observations.
TACTICS = catalog.TACTICS
TECHNIQUE_TACTIC = catalog.TECHNIQUE_TACTIC

# Internal category codes stay in the DB/API/filters for compatibility;
# everything a person sees uses the famous vulnerability name first, with
# a simple explanation of what happened underneath it.
CATEGORY_LABELS = {
    'A01': ('Broken Access Control',
            'someone may have reached data or pages that are '
            'not theirs (probing and enumeration are visible; '
            'valid-access abuse often is not)'),
    'A02': ('Cryptographic Failures',
            'secrets or data not protected properly; not '
            'visible in these logs'),
    'A03': ('Injection',
            'input shaped like a command or query (SQLi, XSS, '
            'command injection); a pattern match is an attempt, '
            'not proof it worked'),
    'A04': ('Insecure Design',
            'the feature itself may lack safety checks; only '
            'observable shadows (probing, cost abuse, large '
            'amounts) are visible'),
    'A05': ('Security Misconfiguration',
            'settings left open or default, where the logs '
            'show it (scanner probing, public buckets)'),
    'A06': ('Vulnerable and Outdated Components',
            'old libraries with known flaws; no version '
            'inventory is received, so this is not visible'),
    'A07': ('Identification and Authentication Failures',
            'login attacks visible in auth logs (brute force, '
            'stuffing, spraying, impossible travel)'),
    'A08': ('Software and Data Integrity Failures',
            'integrity verdicts the sender reports, such as '
            'webhook signature failures and duplicate '
            'deliveries; the update pipeline itself is not '
            'visible in logs'),
    'A09': ('Security Logging and Monitoring Failures',
            'sources going silent or erroring; this SIEM '
            'watches the telemetry it actually receives'),
    'A10': ('Server-Side Request Forgery (SSRF)',
            'requests shaped to make the server call internal '
            'addresses; success is not proven by the log'),
    'DDoS': ('Denial of Service (DDoS)',
             'flooding that may stop real users reaching the '
             'site; detection only, nothing is blocked'),
}
CATEGORY_FILTER_CODES = ('A01', 'A03', 'A04', 'A05', 'A07', 'A08',
                         'A09', 'A10', 'DDoS')
WEB_CATEGORY_LABELS = {
    'sqli': 'SQL injection',
    'xss': 'Cross-site scripting (XSS)',
    'cmdi': 'Command injection',
    'xxe': 'XML external entity (XXE)',
    'traversal': 'Path traversal',
    'ssrf': 'Server-Side Request Forgery (SSRF)',
    'open_redirect': 'Open redirect',
    'scanner': 'Scanner probing',
}


def category_label(code):
    return CATEGORY_LABELS.get(code or '', (code or '', ''))[0]


def category_description(code):
    return CATEGORY_LABELS.get(code or '', ('', ''))[1]


def status_label(status):
    return cases.STATUS_LABELS.get(status or '', status or '')


def classification_label(value):
    return cases.CLASSIFICATION_LABELS.get(value or '',
                                           value or '')


def owasp_state_label(value):
    return catalog.OWASP_STATE_LABELS.get(value or '',
                                          value or '')


def web_category_label(code):
    return WEB_CATEGORY_LABELS.get(code or '', (code or '').replace('_', ' '))

WINDOWS = {'15m': 900, '1h': 3600, '24h': 86400, 'all': None}
SEVERITIES = ('critical', 'high', 'medium', 'low')
SEV_COLORS = {'critical': '#fb7185', 'high': '#fbbf24',
              'medium': '#60a5fa', 'low': '#2dd4bf'}


def _parse_ts(value):
    try:
        ts = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def _age_label(seconds):
    if seconds is None:
        return 'never'
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f'{seconds}s ago'
    if seconds < 3600:
        return f'{seconds // 60}m ago'
    if seconds < 86400:
        return f'{seconds // 3600}h {(seconds % 3600) // 60}m ago'
    return f'{seconds // 86400}d {(seconds % 86400) // 3600}h ago'


def _env_bool(name, default=False):
    return os.environ.get(name, str(default)).lower() in ('1', 'true', 'yes')


def _pct(part, whole):
    """Honest percentage with a zero-division guard (0 when no base)."""
    return round(100.0 * part / whole, 1) if whole else 0.0


def _smooth_path(values, width=720, height=210, pad_top=18, pad_bottom=14):
    """Catmull-Rom -> cubic Bezier smooth SVG path for a bucket series.

    Returns (path_d, area_d, last_x, last_y, peak). All values are real
    bucket counts; scaling is shared via the caller-supplied peak in
    _series_paths when several series must share one axis.
    """
    peak = max(values) if values else 0
    return _series_paths([values], width, height, pad_top, pad_bottom)[0] \
        + (peak,)


def _series_paths(series_list, width=720, height=210, pad_top=18,
                  pad_bottom=14):
    """Smooth paths for several series on one shared axis."""
    peak = max([max(s) if s else 0 for s in series_list] + [0])
    usable = height - pad_top - pad_bottom
    out = []
    for values in series_list:
        n = len(values)
        pts = []
        for i, v in enumerate(values):
            x = round(i * width / max(n - 1, 1), 1)
            y = round(height - pad_bottom
                      - (v / peak * usable if peak else 0), 1)
            y = max(pad_top - 6, min(height - pad_bottom, y))
            pts.append((x, y))
        if not pts:
            out.append(('', '', 0, height - pad_bottom))
            continue
        d = f'M {pts[0][0]},{pts[0][1]}'
        for i in range(len(pts) - 1):
            p0 = pts[max(i - 1, 0)]
            p1, p2 = pts[i], pts[i + 1]
            p3 = pts[min(i + 2, len(pts) - 1)]
            c1 = (round(p1[0] + (p2[0] - p0[0]) / 6, 1),
                  round(p1[1] + (p2[1] - p0[1]) / 6, 1))
            c2 = (round(p2[0] - (p3[0] - p1[0]) / 6, 1),
                  round(p2[1] - (p3[1] - p1[1]) / 6, 1))
            d += f' C {c1[0]},{c1[1]} {c2[0]},{c2[1]} {p2[0]},{p2[1]}'
        area = (d + f' L {pts[-1][0]},{height - pad_bottom} '
                f'L {pts[0][0]},{height - pad_bottom} Z')
        out.append((d, area, pts[-1][0], pts[-1][1]))
    return out


def _spark(values, width=96, height=30):
    """Tiny sparkline path from real bucket counts (flat when empty)."""
    path, _area, _x, _y, _peak = _smooth_path(values, width, height, 3, 3)
    return path


def _grandfather_ai_rule(app, conn):
    """Preserve pre-Phase-4 production AI behaviour.

    ai_anomaly now defaults to monitor for fresh deployments.
    A deployment that already has a production AI artifact, an
    AI training run, or AI incidents was relying on enforce, so
    seed an explicit enforce row (audited) instead of silently
    demoting it on upgrade. Caller commits."""
    try:
        # One-time decision at the first Phase 4 startup, marked
        # in ops_state: a model trained AFTER this phase must go
        # through monitor + promotion like any new rule, so a
        # later restart must never re-grandfather it.
        marker = conn.execute(
            "SELECT value FROM ops_state "
            "WHERE key='ai_rule_default_v4'").fetchone()
        if marker is not None:
            return
        row = conn.execute(
            "SELECT mode FROM rule_modes WHERE rule_id='ai_anomaly'"
        ).fetchone()
        if row is not None and row['mode'] == 'enforce':
            conn.execute(
                'INSERT OR IGNORE INTO ops_state(key,value,'
                'updated_at) VALUES(?,?,?)',
                ('ai_rule_default_v4', 'already-enforce',
                 dbmod.now_iso()))
            return
        has_artifact = os.path.exists(app.config['AI_MODEL_PATH'])
        has_run = conn.execute(
            "SELECT 1 FROM training_runs WHERE method='ai' "
            'LIMIT 1').fetchone() is not None
        has_incident = conn.execute(
            "SELECT 1 FROM incidents WHERE method='ai_anomaly' "
            'LIMIT 1').fetchone() is not None
        if not (has_artifact or has_run or has_incident):
            conn.execute(
                'INSERT OR IGNORE INTO ops_state(key,value,'
                'updated_at) VALUES(?,?,?)',
                ('ai_rule_default_v4', 'monitor-default',
                 dbmod.now_iso()))
            return
        # Only grandfather when the monitor row is the one just
        # seeded by ensure_rule_modes (no promotion history);
        # an Admin-demoted rule (state_changed_by set) stays.
        if row is not None:
            changed = conn.execute(
                "SELECT state_changed_by, promoted_by FROM "
                "rule_modes WHERE rule_id='ai_anomaly'"
            ).fetchone()
            if changed and (changed['state_changed_by']
                            or changed['promoted_by']):
                conn.execute(
                    'INSERT OR IGNORE INTO ops_state(key,value,'
                    'updated_at) VALUES(?,?,?)',
                    ('ai_rule_default_v4', 'admin-set-monitor',
                     dbmod.now_iso()))
                return
        conn.execute(
            'INSERT INTO rule_modes(rule_id,mode,since,promoted_by,'
            'promoted_at) VALUES(?,?,?,?,?) '
            'ON CONFLICT(rule_id) DO UPDATE SET mode=?, '
            'promoted_by=?, promoted_at=?',
            ('ai_anomaly', 'enforce', dbmod.now_iso(),
             'system-grandfather-v4-phase4', dbmod.now_iso(),
             'enforce', 'system-grandfather-v4-phase4',
             dbmod.now_iso()))
        conn.execute(
            'INSERT OR IGNORE INTO ops_state(key,value,updated_at) '
            'VALUES(?,?,?)',
            ('ai_rule_default_v4', 'grandfathered-enforce',
             dbmod.now_iso()))
        dbmod.audit(conn, 'system', 'ai_rule_grandfathered',
                    'existing production AI model/incidents '
                    'found; ai_anomaly stays Enabled. Fresh '
                    'deployments start in Monitor.')
    except Exception:
        # Never brick startup on the grandfather check; the rule
        # simply keeps its seeded monitor state.
        pass


def create_app(config=None):
    config = config or {}
    # One persistent data directory holds the database, models and
    # backups; a single volume mount there survives redeploys.
    # Explicit config wins, then SIEM_DB_PATH, then SIEM_DATA_DIR.
    data_dir, db_path = dbmod.resolve_paths(config)
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get('SIEM_SECRET_KEY') or secrets.token_hex(32),
        DATA_DIR=data_dir,
        DB_PATH=db_path,
        LAB_MODE=_env_bool('LAB_MODE', False),
        # Secure cookie auto-on in production (v4 Phase 5): when a
        # public domain / https public URL is configured the
        # deployment is behind HTTPS, so default Secure on.
        # SIEM_COOKIE_SECURE=0 is the explicit dev override (plain
        # http localhost); =1 forces it on anywhere.
        COOKIE_SECURE=(
            _env_bool('SIEM_COOKIE_SECURE', False)
            if os.environ.get('SIEM_COOKIE_SECURE') not in (None, '')
            else bool(os.environ.get('SIEM_DOMAIN')
                      or os.environ.get(
                          'SIEM_PUBLIC_URL', '').startswith(
                              'https://'))),
        TRUSTED_PROXIES={p.strip() for p in
                         os.environ.get('SIEM_TRUSTED_PROXIES', '').split(',')
                         if p.strip()},
        INGEST_RATE_PER_MIN=int(os.environ.get('SIEM_INGEST_RATE_PER_MIN', '1000')),
        LOGIN_MAX_ATTEMPTS=int(os.environ.get('SIEM_LOGIN_MAX_ATTEMPTS', '5')),
        # Per-IP login cap across usernames (password spraying),
        # in addition to the per-(IP, username) cap above.
        LOGIN_IP_MAX_ATTEMPTS=int(os.environ.get(
            'SIEM_LOGIN_IP_MAX_ATTEMPTS', '20')),
        EXPORT_MAX_ROWS=max(1, int(os.environ.get(
            'SIEM_EXPORT_MAX_ROWS', '10000'))),
        SSE_MAX_SECONDS=max(10, int(os.environ.get(
            'SIEM_SSE_MAX_SECONDS', '300'))),
        SSE_POLL_SECONDS=max(1, int(os.environ.get(
            'SIEM_SSE_POLL_SECONDS', '5'))),
        SSE_MAX_PER_USER=max(1, int(os.environ.get(
            'SIEM_SSE_MAX_PER_USER', '3'))),
        SSE_MAX_TOTAL=max(1, int(os.environ.get(
            'SIEM_SSE_MAX_TOTAL', '32'))),
        DETECTION_DRAIN_SECONDS=max(5, int(os.environ.get(
            'SIEM_DETECTION_DRAIN_SECONDS', '30'))),
        SETUP_MAX_ATTEMPTS=int(os.environ.get('SIEM_SETUP_MAX_ATTEMPTS', '5')),
        MODEL_PATH=os.environ.get(
            'SIEM_MODEL_PATH',
            os.path.join(data_dir, 'models', 'stat_baseline.json')),
        AI_MODEL_PATH=os.environ.get(
            'SIEM_AI_MODEL_PATH',
            os.path.join(data_dir, 'models', 'ai_isolation_forest.json')),
        # Lab artifacts are isolated files (v4 Phase 4): lab
        # training can never overwrite the production artifacts
        # above. Empty = derive <prod dir>/lab/<name>.lab.json
        # from the (possibly test-overridden) production path.
        LAB_MODEL_PATH=os.environ.get('SIEM_LAB_MODEL_PATH', ''),
        LAB_AI_MODEL_PATH=os.environ.get(
            'SIEM_LAB_AI_MODEL_PATH', ''),
        RETENTION_DAYS=int(os.environ.get('SIEM_RETENTION_DAYS', '0')),
        # Overview auto-refresh poll interval (v4 Phase 2); the
        # stats endpoint is SQL-aggregated, so 15s stays cheap.
        OVERVIEW_REFRESH_SECONDS=max(5, min(300, int(
            os.environ.get('SIEM_OVERVIEW_REFRESH_SECONDS', '15')
            or '15'))),
        # Production training guardrails + monitor-mode period
        # (v3 Phase 1; see training.py / detection.py).
        TRAIN_MIN_EVENTS=training.min_events(),
        TRAIN_MIN_SPAN_DAYS=training.min_span_days(),
        RULE_MONITOR_DAYS=detection.monitor_days(),
        # Notifications (v3 Phase 3; see notify.py). The encryption
        # key is required only when channels are used; the worker
        # thread runs unless TESTING or SIEM_NOTIFY_WORKER=0.
        SIEM_ENCRYPTION_KEY=os.environ.get('SIEM_ENCRYPTION_KEY', ''),
        SIEM_ENCRYPTION_KEY_PREVIOUS=os.environ.get(
            'SIEM_ENCRYPTION_KEY_PREVIOUS', ''),
        SIEM_SMTP_ALLOWED_HOSTS=os.environ.get(
            'SIEM_SMTP_ALLOWED_HOSTS', ''),
        SIEM_PUBLIC_URL=os.environ.get('SIEM_PUBLIC_URL', ''),
        SIEM_DOMAIN=os.environ.get('SIEM_DOMAIN', ''),
        NOTIFY_WORKER=_env_bool('SIEM_NOTIFY_WORKER', True),
        # Geo/ASN enrichment + reputation (v3 Phase 4; see
        # enrich.py). Safe defaults: local files under the data
        # directory, country precision, external reputation OFF.
        SIEM_GEOIP_CITY_DB=os.environ.get('SIEM_GEOIP_CITY_DB', ''),
        SIEM_GEOIP_ASN_DB=os.environ.get('SIEM_GEOIP_ASN_DB', ''),
        SIEM_GEO_PRECISION=os.environ.get('SIEM_GEO_PRECISION',
                                          'country'),
        SIEM_GEOIP_MAX_AGE_DAYS=os.environ.get(
            'SIEM_GEOIP_MAX_AGE_DAYS', ''),
        SIEM_REPUTATION_EXTERNAL=os.environ.get(
            'SIEM_REPUTATION_EXTERNAL', '0'),
        SIEM_ABUSEIPDB_KEY=os.environ.get('SIEM_ABUSEIPDB_KEY', ''),
        SIEM_REPUTATION_DAILY_BUDGET=os.environ.get(
            'SIEM_REPUTATION_DAILY_BUDGET', ''),
        SIEM_REPUTATION_LIST_URLS=os.environ.get(
            'SIEM_REPUTATION_LIST_URLS', ''),
        # Entity risk scoring (v3 Phase 5; see risk.py). Safe
        # defaults live in risk.resolve_config; empty = default.
        SIEM_RISK_THRESHOLD=os.environ.get('SIEM_RISK_THRESHOLD', ''),
        SIEM_RISK_TECHNIQUES_24H=os.environ.get(
            'SIEM_RISK_TECHNIQUES_24H', ''),
        SIEM_RISK_HALF_LIFE_HOURS=os.environ.get(
            'SIEM_RISK_HALF_LIFE_HOURS', ''),
        SIEM_RISK_WINDOW_DAYS=os.environ.get(
            'SIEM_RISK_WINDOW_DAYS', ''),
        SIEM_RISK_WEIGHTS_PATH=os.environ.get(
            'SIEM_RISK_WEIGHTS_PATH', ''),
        # Entity pages / saved searches (v3 Phase 6; see
        # entities.py). Safe defaults live in
        # entities.resolve_config; empty = default.
        SIEM_ENTITY_TIMELINE_PAGE_SIZE=os.environ.get(
            'SIEM_ENTITY_TIMELINE_PAGE_SIZE', ''),
        SIEM_ENTITY_PEER_LIMIT=os.environ.get(
            'SIEM_ENTITY_PEER_LIMIT', ''),
        SIEM_SAVED_SEARCH_MAX_PER_USER=os.environ.get(
            'SIEM_SAVED_SEARCH_MAX_PER_USER', ''),
        # Cases/SLA/assets/silence (v3 Phase 7; see cases.py).
        # Safe defaults live in cases.resolve_config.
        **{key: os.environ.get(key, '')
           for key in cases.CONFIG_KEYS},
        # TOTP MFA + step-up (v3 Phase 8; see mfa.py). Default
        # SIEM_REQUIRE_MFA=admin (v4 Phase 5), enforced only when
        # SIEM_ENCRYPTION_KEY is configured; existing Admins are
        # forced through enrolment, never locked out.
        **{key: os.environ.get(key, '')
           for key in mfa.CONFIG_KEYS},
        # Operational hardening (v3 Phase 9; see ops.py /
        # scheduler.py). Scheduled backups default on; off-box
        # upload and backup encryption are opt-in via env.
        **{key: os.environ.get(key, '')
           for key in ops.CONFIG_KEYS
           if key.startswith('SIEM_')},
        MAX_CONTENT_LENGTH=MAX_BODY,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
    )
    if config:
        app.config.update(config)
    if ('COOKIE_SECURE' not in config
            and os.environ.get('SIEM_COOKIE_SECURE') in (None, '')):
        # Recompute after overrides so a config-provided domain /
        # https public URL also turns Secure on.
        app.config['COOKIE_SECURE'] = bool(
            app.config.get('SIEM_DOMAIN')
            or str(app.config.get('SIEM_PUBLIC_URL') or '')
            .startswith('https://'))
    if 'SESSION_COOKIE_SECURE' not in config:
        app.config['SESSION_COOKIE_SECURE'] = \
            app.config['COOKIE_SECURE']
    if not os.environ.get('SIEM_SECRET_KEY') and not config.get('SECRET_KEY'):
        app.logger.warning('SIEM_SECRET_KEY not set: using an ephemeral key; '
                           'sessions will not survive restart.')
    # Fail loudly here if the data directory cannot be written,
    # instead of silently starting with an empty database.
    dbmod.ensure_writable_dir(app.config['DATA_DIR'])
    dbmod.init_db(app.config['DB_PATH'])
    # Seed monitor rows for monitor-default rules so their shadow
    # period starts at deployment, not at first hit.
    _seed = dbmod.connect(app.config['DB_PATH'])
    try:
        detection.ensure_rule_modes(_seed)
        _grandfather_ai_rule(app, _seed)
        _seed.commit()
    finally:
        _seed.close()
    _gates = training.effective_gates(
        app.config['TRAIN_MIN_EVENTS'],
        app.config['TRAIN_MIN_SPAN_DAYS'])
    if _gates['lowered']:
        app.logger.warning('%s', _gates['warning'])
    app.logger.warning(
        'SIEM database: %s (data dir: %s). Attach a persistent '
        'volume to the data dir or redeploys will wipe it.',
        app.config['DB_PATH'], app.config['DATA_DIR'])
    _bootstrap_admin(app)
    # Fail closed (pre-push audit): an unrecognised
    # SIEM_REQUIRE_MFA raises here at startup instead of silently
    # disabling the requirement.
    _mfa_boot = mfa.resolve_config(
        {key: app.config.get(key) for key in mfa.CONFIG_KEYS})
    if _mfa_boot['require'] != 'off' and not \
            notify.encryption_configured(
                {'encryption_key':
                 app.config.get('SIEM_ENCRYPTION_KEY', '')}):
        app.logger.warning(
            'SIEM_REQUIRE_MFA=%s but SIEM_ENCRYPTION_KEY is not '
            'set/valid: enrolment is impossible without it, so '
            'the requirement is NOT enforced (nobody is locked '
            'out) until the key is set. Generate one with: '
            'python -m siem_dashboard.cli notify-keygen',
            _mfa_boot['require'])
    # Notification config for enqueue calls inside detection, plus
    # the single lease-guarded delivery worker. Tests never start
    # the worker implicitly (TESTING), so delivery in tests happens
    # only through explicit process_outbox_once()/test-send calls.
    notify.set_runtime_config(
        {key: app.config.get(key) for key in notify.CONFIG_KEYS})
    enrich.set_runtime_config(
        {key: app.config.get(key) for key in enrich.CONFIG_KEYS})
    risk.set_runtime_config(
        {key: app.config.get(key) for key in risk.CONFIG_KEYS})
    entities.set_runtime_config(
        {key: app.config.get(key) for key in entities.CONFIG_KEYS})
    cases.set_runtime_config(
        {key: app.config.get(key) for key in cases.CONFIG_KEYS})
    # Stale geo database: ops notification (deduped), fail-open.
    try:
        _geo = dbmod.connect(app.config['DB_PATH'])
        try:
            enrich.check_geoip_age(_geo)
            _geo.commit()
        finally:
            _geo.close()
    except Exception:
        pass
    app.extensions['notify_worker'] = None
    if app.config.get('NOTIFY_WORKER', True) \
            and not app.config.get('TESTING'):
        app.extensions['notify_worker'] = notify.start_worker(
            app.config['DB_PATH'],
            notify.resolve_config(
                {key: app.config.get(key)
                 for key in notify.CONFIG_KEYS}))
    # Ops scheduler (Phase 9): daily backup/retention/checks under
    # its own lease. Never implicit in tests; explicit run_once()
    # calls are the test/CLI path. SIGTERM graceful shutdown is
    # installed only in this serving path (not TESTING, main
    # thread only — see scheduler.install_signal_handlers).
    _ops_cfg = ops.resolve_config(
        {key: app.config.get(key) for key in ops.CONFIG_KEYS})
    app.extensions['ops_cfg'] = _ops_cfg
    app.extensions['ops_scheduler'] = None
    if _ops_cfg['scheduler_enabled'] \
            and not app.config.get('TESTING'):
        app.extensions['ops_scheduler'] = \
            scheduler.start_scheduler(app.config['DB_PATH'],
                                      _ops_cfg)
    if not app.config.get('TESTING'):
        scheduler.install_signal_handlers(app.config['DB_PATH'],
                                          _ops_cfg)
    app.extensions['sse_registry'] = StreamRegistry(
        per_user=app.config['SSE_MAX_PER_USER'],
        total=app.config['SSE_MAX_TOTAL'])
    app.extensions['ingest_failure_bucket'] = \
        IngestFailureBucket()

    # Rate limits are DB-backed (v4 Phase 5, db.rate_limit_*):
    # consistent across gunicorn workers and restarts, bounded
    # growth. Bucket keys hash usernames/IPs where they appear.
    def _rate_bucket(kind, *parts):
        material = '|'.join(str(x) for x in parts)
        digest = hashlib.sha256(material.encode()).hexdigest()
        return f'{kind}:{digest}'

    # ------------------------------------------------------------- helpers
    def conn():
        if 'db' not in g:
            g.db = dbmod.connect(app.config['DB_PATH'])
        return g.db

    @app.teardown_appcontext
    def _close(_exc):
        c = g.pop('db', None)
        if c is not None:
            c.close()

    @app.before_request
    def _load_user():
        g.user = None
        uid = session.get('user_id')
        if uid:
            g.user = conn().execute('SELECT * FROM users WHERE id=?',
                                    (uid,)).fetchone()
            if g.user is not None and (
                    g.user['disabled'] or
                    session.get('session_version') != g.user['session_version']):
                g.user = None
                session.clear()
        if 'csrf' not in session:
            session['csrf'] = secrets.token_hex(16)

    @app.before_request
    def _shutdown_gate():
        # Graceful shutdown (Phase 9): once SIGTERM starts the
        # drain, stop accepting new work; /health stays up so the
        # platform can see the degraded state until exit.
        if ops.is_shutting_down() and request.path != '/health':
            if request.path.startswith('/api/'):
                return {'error': 'shutting down'}, 503
            return 'Shutting down; retry shortly.', 503

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault(
            'Content-Security-Policy',
            "default-src 'self'; style-src 'self'; img-src 'self' data:; "
            "frame-ancestors 'none'")
        resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
        resp.headers.setdefault('Referrer-Policy', 'no-referrer')
        resp.headers.setdefault('X-Frame-Options', 'DENY')
        resp.headers.setdefault(
            'Permissions-Policy',
            'camera=(), microphone=(), geolocation=(), '
            'payment=(), usb=()')
        # HSTS only where HTTPS is actually in play (secure cookie
        # auto-on / domain / https request): sending it over plain
        # http dev would pin the browser to https://localhost.
        if (app.config.get('SESSION_COOKIE_SECURE')
                or app.config.get('SIEM_DOMAIN')
                or request.is_secure):
            resp.headers.setdefault(
                'Strict-Transport-Security',
                'max-age=31536000; includeSubDomains')
        # Authenticated (and auth-flow) pages must never be stored
        # by a shared/browser cache; static assets keep defaults.
        if (getattr(g, 'user', None) is not None
                or session.get('user_id')
                or session.get('mfa_pending_user_id')
                or request.path in ('/login', '/setup')
                or request.path.startswith('/mfa/')
                or request.path.startswith('/account')):
            if 'Cache-Control' not in resp.headers:
                resp.headers['Cache-Control'] = 'no-store'
        return resp

    app.template_filter('category_label')(category_label)
    app.template_filter('category_description')(
        category_description)
    app.template_filter('status_label')(status_label)
    app.template_filter('classification_label')(
        classification_label)
    app.template_filter('owasp_state_label')(owasp_state_label)
    app.template_filter('web_category_label')(web_category_label)
    app.template_filter('pattern_label')(
        lambda value: (value or '').replace('_', ' '))

    @app.context_processor
    def _ctx():
        # Explicit empty state for non-Admins with no assigned
        # target: pages say so instead of looking broken/empty.
        # getattr: error handlers can render before before_request
        # has populated g.user (e.g. a 500 in early request setup).
        current_user = getattr(g, 'user', None)
        no_targets = (current_user is not None
                      and not scopemod.is_admin(current_user)
                      and not scopemod.visible_target_ids(
                          conn(), current_user))
        try:
            geo_attribution = enrich.attribution()
        except Exception:
            geo_attribution = ''
        return {'user': current_user, 'lab_mode': app.config['LAB_MODE'],
                'geo_attribution': geo_attribution,
                'no_targets_assigned': no_targets,
                'csrf_token': session.get('csrf', ''),
                'category_options': [(code, category_label(code))
                                     for code in CATEGORY_FILTER_CODES],
                'web_category_options': list(WEB_CATEGORY_LABELS.items()),
                'service_options': [(k, v[0]) for k, v in
                                    services.SERVICES.items()]}

    def login_required(view):
        @wraps(view)
        def wrapped(*a, **kw):
            if g.user is None:
                # A pending-MFA session (password proven, second
                # factor not) reaches ONLY the MFA pages + logout,
                # never an authenticated route.
                pending = _pending_user()
                if pending is not None:
                    if request.path.startswith('/api/'):
                        return {'error': 'authentication required'}, 401
                    return redirect(url_for(
                        'mfa_enroll_page'
                        if pending[1] == 'enroll'
                        else 'mfa_challenge'))
                if request.path.startswith('/api/'):
                    return {'error': 'authentication required'}, 401
                if _user_count() == 0:
                    return redirect(url_for('setup'))
                return redirect(url_for('login', next=request.path))
            # Full session, but MFA state moved since login (user
            # enrolled in another browser, or the operator turned
            # SIEM_REQUIRE_MFA on): convert to a pending session
            # instead of letting the old session bypass MFA.
            cfg = _mfa_cfg()
            state = mfa.get_state(conn(), g.user['id'])
            if state['enabled'] and not session.get('mfa_verified'):
                _start_pending(g.user, 'challenge',
                               _safe_next(request.path))
                g.user = None
                if request.path.startswith('/api/'):
                    return {'error': 'authentication required'}, 401
                return redirect(url_for('mfa_challenge'))
            if (not state['enabled']
                    and mfa.required_for(g.user['role'], cfg)):
                _start_pending(g.user, 'enroll',
                               _safe_next(request.path))
                g.user = None
                if request.path.startswith('/api/'):
                    return {'error': 'authentication required'}, 401
                return redirect(url_for('mfa_enroll_page'))
            return view(*a, **kw)
        # Machine-checkable policy (v4 Phase 5): tests compare
        # these attributes against scope.ROUTE_POLICIES.
        wrapped._policy_roles = ('Admin', 'Analyst', 'Viewer')
        return wrapped

    def role_required(*roles):
        def deco(view):
            @wraps(view)
            @login_required
            def wrapped(*a, **kw):
                if g.user['role'] not in roles:
                    abort(403)
                return view(*a, **kw)
            wrapped._policy_roles = tuple(roles)
            for attr in ('_policy_csrf', '_policy_stepup'):
                if getattr(view, attr, None) is not None:
                    setattr(wrapped, attr, getattr(view, attr))
            return wrapped
        return deco

    def csrf_protect(view):
        @wraps(view)
        def wrapped(*a, **kw):
            token = request.form.get('csrf_token') or \
                request.headers.get('X-CSRF-Token', '')
            if not hmac.compare_digest(token, session.get('csrf', '')):
                abort(400, 'bad CSRF token')
            return view(*a, **kw)
        wrapped._policy_csrf = True
        # Preserve role annotation from inner decorators (wraps
        # copies the original view's dict, not the inner wrapper).
        if getattr(view, '_policy_roles', None) is not None:
            wrapped._policy_roles = view._policy_roles
        return wrapped

    # Landing page per sensitive endpoint: after a step-up the
    # user returns here and repeats the action (the original POST
    # is never replayed automatically).
    _STEPUP_LANDING = {
        'create_target': 'targets', 'rotate_target': 'targets',
        'revoke_target': 'targets', 'users': 'users',
        'notification_channel_create': 'notifications_page',
        'notification_channel_test': 'notifications_page',
        'notification_channel_delete': 'notifications_page',
        'rule_promote': 'rules_page', 'rule_demote': 'rules_page',
        'asset_update': 'assets_page',
        'maintenance_create': 'assets_page',
        'maintenance_delete': 'assets_page',
        'honeytoken_create': 'honeytokens_page',
        'honeytoken_delete': 'honeytokens_page',
        'selftest_run': 'selftest_page',
        'training_promote_lab_ai': 'training_page',
        'training_promote_lab_statistical': 'training_page',
        'training_ai': 'training_page',
        'training_statistical': 'training_page',
    }

    def _stepup_gate():
        """Redirect response when a fresh MFA proof is needed for
        a sensitive action, else None. Only users WITH MFA
        enrolled are gated; a required-but-not-enrolled user never
        reaches here (forced enrolment happens first), and a
        not-required, not-enrolled user keeps pre-Phase-8
        behaviour."""
        if g.user is None:
            return None
        if not mfa.is_enabled(conn(), g.user['id']):
            return None
        cfg = _mfa_cfg()
        fresh_at = session.get('mfa_stepup_at') or 0
        if time.time() - fresh_at <= cfg['stepup_minutes'] * 60:
            return None
        nxt = _safe_next(
            _referrer_path()
            or url_for(_STEPUP_LANDING.get(request.endpoint,
                                           'index')))
        flash('This action needs a fresh MFA code. Confirm it, then repeat the action.')
        return redirect(url_for('mfa_stepup', next=nxt))

    def stepup_required(view):
        @wraps(view)
        def wrapped(*a, **kw):
            gate = _stepup_gate()
            if gate is not None:
                return gate
            return view(*a, **kw)
        wrapped._policy_stepup = True
        for attr in ('_policy_roles', '_policy_csrf'):
            if getattr(view, attr, None) is not None:
                setattr(wrapped, attr, getattr(view, attr))
        return wrapped

    def client_ip():
        remote = request.remote_addr or ''
        if remote in app.config['TRUSTED_PROXIES']:
            forwarded = request.headers.get('X-Forwarded-For', '')
            if forwarded:
                return forwarded.split(',')[0].strip()
        return remote

    def actor_ip(payload, connection_ip):
        """Actor IP reported by the HMAC-authenticated connector.

        The connector is already authenticated (API key + signature)
        before this runs, so it may report the real client IP it saw
        at login time in the event body. Only a syntactically valid
        IPv4/IPv6 address is accepted, stored in canonical form;
        anything else (missing, malformed, non-string) falls back to
        the ingest connection address. The connection address itself
        is always kept separately in ingest_ip for audit."""
        value = payload.get('source_ip')
        if isinstance(value, str):
            try:
                return str(ipaddress.ip_address(value.strip()))
            except ValueError:
                pass
        return connection_ip

    def _user_count(c=None):
        c = c or conn()
        return c.execute('SELECT COUNT(*) n FROM users').fetchone()['n']

    def _start_session(user, mfa_verified=False):
        session.clear()
        session['user_id'] = user['id']
        session['session_version'] = user['session_version']
        session['csrf'] = secrets.token_hex(16)
        session.permanent = True
        if mfa_verified:
            # Second factor just proven: counts as a fresh
            # step-up for sensitive actions too.
            session['mfa_verified'] = True
            session['mfa_stepup_at'] = time.time()

    # ------------------------------------------------- MFA (Phase 8)
    def _mfa_cfg():
        cfg = mfa.resolve_config(
            {key: app.config.get(key) for key in mfa.CONFIG_KEYS})
        # Default require=admin (v4 Phase 5) must never lock out
        # the only Admin: without an encryption key enrolment is
        # impossible, so the requirement is not enforced until
        # the key exists (startup logs a loud warning). With the
        # key set, a required user is forced through enrolment
        # after password success instead of being locked out.
        if cfg['require'] != 'off' and not \
                notify.encryption_configured(
                    {'encryption_key':
                     app.config.get('SIEM_ENCRYPTION_KEY', '')}):
            cfg = dict(cfg, require='off',
                       require_blocked_no_key=True)
        return cfg

    def _previous_keys():
        return app.config.get(
            'SIEM_ENCRYPTION_KEY_PREVIOUS', '') or None

    def _safe_next(value, default='/'):
        """Same-site path only: no scheme/host, no protocol-
        relative or backslash tricks, no auth-page loops."""
        from urllib.parse import urlsplit
        value = (value or '').strip()
        if (not value.startswith('/') or value.startswith('//')
                or value.startswith('/\\') or '\\' in value):
            return default
        parts = urlsplit(value)
        if parts.scheme or parts.netloc:
            return default
        if parts.path in ('/login', '/logout', '/setup',
                          '/mfa/challenge', '/mfa/enroll',
                          '/mfa/step-up'):
            return default
        return value

    def _referrer_path():
        from urllib.parse import urlsplit
        ref = request.referrer or ''
        if not ref:
            return ''
        parts = urlsplit(ref)
        if parts.netloc and parts.netloc != request.host:
            return ''
        return parts.path or ''

    def _start_pending(user, mode, nxt):
        """Password proven, MFA not: a session that can reach
        only the MFA pages and logout (g.user stays None)."""
        session.clear()
        session['mfa_pending_user_id'] = user['id']
        session['mfa_pending_mode'] = mode
        session['mfa_pending_at'] = time.time()
        session['mfa_pending_version'] = user['session_version']
        session['mfa_pending_next'] = _safe_next(nxt)
        session['csrf'] = secrets.token_hex(16)
        session.permanent = False

    def _pending_user():
        """(user, mode, next) for a live pending session, else
        None (expired/disabled/session-version moved: cleared)."""
        uid = session.get('mfa_pending_user_id')
        if not uid:
            return None
        cfg = _mfa_cfg()
        started = session.get('mfa_pending_at') or 0
        user = conn().execute(
            'SELECT * FROM users WHERE id=?', (uid,)).fetchone()
        if (user is None or user['disabled']
                or session.get('mfa_pending_version')
                != user['session_version']
                or time.time() - started
                > cfg['pending_minutes'] * 60):
            session.clear()
            session['csrf'] = secrets.token_hex(16)
            return None
        mode = session.get('mfa_pending_mode')
        if mode not in ('challenge', 'enroll'):
            session.clear()
            session['csrf'] = secrets.token_hex(16)
            return None
        return user, mode, _safe_next(
            session.get('mfa_pending_next', '/'))

    def _finish_login(user, nxt, mfa_method=None):
        _start_session(user, mfa_verified=bool(mfa_method))
        c = conn()
        dbmod.audit(c, user['username'], 'login',
                    f'mfa:{mfa_method}' if mfa_method else '')
        c.commit()
        return redirect(_safe_next(nxt, url_for('index')))

    def _post_password(user, nxt):
        """After password success: MFA challenge, forced
        enrolment, or (default) straight in exactly as before."""
        cfg = _mfa_cfg()
        state = mfa.get_state(conn(), user['id'])
        if state['enabled']:
            _start_pending(user, 'challenge', nxt)
            c = conn()
            mfa.audit(c, user['username'], 'mfa_challenge_started')
            c.commit()
            return redirect(url_for('mfa_challenge'))
        if mfa.required_for(user['role'], cfg):
            _start_pending(user, 'enroll', nxt)
            c = conn()
            mfa.audit(c, user['username'],
                      'mfa_enrollment_required', cfg['require'])
            c.commit()
            return redirect(url_for('mfa_enroll_page'))
        return _finish_login(user, nxt)

    def _mfa_actor():
        """(user, pending_mode_or_None) for enrolment routes: a
        fully signed-in user, or a pending-enrolment session."""
        if g.user is not None:
            return g.user, None
        pending = _pending_user()
        if pending is not None and pending[1] == 'enroll':
            return pending[0], 'enroll'
        return None, None

    def _username_taken(c, username, exclude_id=None):
        row = c.execute(
            'SELECT id FROM users WHERE lower(username)=lower(?)',
            (username,)).fetchone()
        return row is not None and row['id'] != exclude_id

    def _scope(c=None):
        """Visible-target scope for the signed-in user (Phase 2):
        None = Admin (all targets), else assigned ids only."""
        return scopemod.visible_target_ids(c or conn(), g.user)

    def _quality(c, target_id, kind, detail=''):
        """Additive ingest data-quality counter (v4 Phase 4).
        Same transaction as the outcome; a counter failure must
        never break ingest, so errors are swallowed after a
        rollback of the counter statement only via savepoint."""
        try:
            c.execute('SAVEPOINT quality_counter')
            analytics.record(c, target_id, kind, detail)
            c.execute('RELEASE quality_counter')
        except Exception:
            try:
                c.execute('ROLLBACK TO quality_counter')
                c.execute('RELEASE quality_counter')
            except Exception:
                pass

    def _quality_many(c, target_id, items):
        for kind, detail in items:
            _quality(c, target_id, kind, detail)

    def _quality_unauthenticated(c, kind, detail=''):
        """Data-quality counter for unauthenticated ingest
        failures, coalesced per source IP (pre-push audit):
        beyond the bucket limit the DB write is skipped so a
        flood cannot force one write per request. The response
        to the caller is identical either way."""
        bucket = app.extensions['ingest_failure_bucket']
        if bucket.should_record(client_ip()):
            _quality(c, 0, kind, detail)
            c.commit()

    def _lab_model_path(kind):
        """Isolated lab artifact path for 'ai'/'statistical'.
        Explicit config wins; otherwise derive the lab sibling of
        the production path so test/operator overrides of the
        production path can never make lab == production."""
        if kind == 'ai':
            configured = app.config.get('LAB_AI_MODEL_PATH')
            production = app.config['AI_MODEL_PATH']
        else:
            configured = app.config.get('LAB_MODEL_PATH')
            production = app.config['MODEL_PATH']
        lab = configured or training.lab_path_for(production)
        if os.path.abspath(lab) == os.path.abspath(production):
            lab = training.lab_path_for(production)
        return lab

    # ------------------------------------------------- model detectors
    # Production inference (v3 Phase 1): when a model artifact exists
    # it scores every ingested event, LAB_MODE or not. Artifacts are
    # cached by (path, mtime, size) so retraining is picked up without
    # a restart and the pickle is not re-read per event. A tampered
    # artifact is refused (fail closed), audited once per artifact
    # version, and never breaks ingest.
    _model_cache = {}

    def _load_model_cached(kind, path, loader):
        try:
            stat = os.stat(path)
        except OSError:
            _model_cache.pop(kind, None)
            return None, None
        key = (path, stat.st_mtime_ns, stat.st_size)
        cached = _model_cache.get(kind)
        if cached is not None and cached[0] == key:
            return cached[1], cached[2]
        try:
            model, error = loader(path), None
        except Exception as exc:  # integrity/missing sklearn/corrupt
            model, error = None, str(exc)
        _model_cache[kind] = (key, model, error)
        return model, error

    def _score_models(event):
        """Pure model scoring (no DB writes): safe to run outside
        the detection write transaction so CPU work does not hold
        SQLite's single writer lock (v4 Phase 5). Returns
        (ai_flagged, stat_flagged, errors)."""
        row = dict(event)
        flagged = {'ai': [], 'statistical': []}
        errors = {}
        ai_model, ai_error = _load_model_cached(
            'ai', app.config['AI_MODEL_PATH'], ai_anomaly.load_model)
        if ai_error:
            errors['ai'] = ai_error
        elif ai_model is not None:
            try:
                flagged['ai'] = ai_anomaly.evaluate(ai_model, [row])
            except Exception:
                app.logger.exception('AI detector failed on ingest')
        stat_model, stat_error = _load_model_cached(
            'statistical', app.config['MODEL_PATH'],
            anomaly.load_model)
        if stat_error:
            errors['statistical'] = stat_error
        elif stat_model is not None:
            try:
                flagged['statistical'] = anomaly.evaluate(
                    stat_model, [row])
            except Exception:
                app.logger.exception(
                    'statistical detector failed on ingest')
        return flagged, errors

    def _run_model_detectors(c, event, prescored=None):
        """Create model incidents inside the caller's transaction
        from pre-scored results (scoring itself is _score_models)."""
        touched = []
        flagged, errors = prescored or _score_models(event)
        for kind, error in errors.items():
            _audit_model_refusal(c, kind, error)
        if flagged.get('ai'):
            touched += detection.create_ai_incidents(
                c, flagged['ai'])
        if flagged.get('statistical'):
            touched += detection.create_statistical_incidents(
                c, flagged['statistical'])
        return touched

    # ------------------------------------------ durable detection
    # v4 Phase 5: ingest commits the event + a detection_queue row
    # first (durability before ack, short write transaction), then
    # detection runs in its own transaction and marks the queue
    # row done in that same transaction. A crash/failure between
    # accept and detection leaves a pending row that the next
    # ingest or startup retries (bounded), instead of losing the
    # incident or rolling back an accepted event. The response
    # contract is unchanged: 202 with the incident ids detection
    # touched for this event (empty if detection is queued for
    # retry after a failure).
    def _process_detection(c, event_row_id):
        event = c.execute('SELECT * FROM events WHERE id=?',
                          (event_row_id,)).fetchone()
        if event is None:
            c.execute(
                "UPDATE detection_queue SET status='failed', "
                "last_error='event missing', processed_at=? "
                'WHERE event_row_id=?',
                (dbmod.now_iso(), event_row_id))
            c.commit()
            return []
        prescored = _score_models(event)
        c.execute('BEGIN IMMEDIATE')
        try:
            queue = c.execute(
                'SELECT status FROM detection_queue '
                'WHERE event_row_id=?',
                (event_row_id,)).fetchone()
            if queue is None or queue['status'] != 'pending':
                c.rollback()
                return []
            enrich.enrich_event(c, event)
            event = c.execute('SELECT * FROM events WHERE id=?',
                              (event_row_id,)).fetchone()
            cases.note_activity(
                c, event['target_id'], event['service'] or '')
            incident_ids = evaluate_event(c, event)
            incident_ids += _run_model_detectors(
                c, event, prescored=prescored)
            c.execute(
                "UPDATE detection_queue SET status='done', "
                'attempts=attempts+1, processed_at=? '
                'WHERE event_row_id=?',
                (dbmod.now_iso(), event_row_id))
            c.commit()
            return [i for i in incident_ids if i is not None]
        except Exception as exc:
            c.rollback()
            app.logger.exception(
                'detection failed for event row %s; queued for '
                'retry', event_row_id)
            try:
                c.execute(
                    'UPDATE detection_queue SET '
                    'attempts=attempts+1, last_error=?, '
                    "status=CASE WHEN attempts+1>=5 THEN 'failed' "
                    "ELSE 'pending' END WHERE event_row_id=?",
                    (type(exc).__name__, event_row_id))
                dbmod.audit(
                    c, 'system', 'detection_failed',
                    f'event_row={event_row_id} '
                    f'error={type(exc).__name__}')
                c.commit()
            except Exception:
                c.rollback()
            return []

    def _drain_detection_queue(c, limit=10):
        """Process oldest pending detections (bounded); returns
        {event_row_id: [incident ids]}. Ordering is by event row
        id, matching accept order."""
        try:
            # Done rows are bookkeeping only; prune after 7 days
            # so the queue cannot grow one row per event forever.
            c.execute(
                "DELETE FROM detection_queue WHERE status='done' "
                "AND processed_at < datetime('now','-7 days')")
            c.commit()
            pending = [r['event_row_id'] for r in c.execute(
                "SELECT event_row_id FROM detection_queue "
                "WHERE status='pending' "
                'ORDER BY event_row_id LIMIT ?', (limit,))]
        except Exception:
            return {}
        return {row_id: _process_detection(c, row_id)
                for row_id in pending}

    _refused_artifacts = set()

    def _audit_model_refusal(c, kind, error):
        marker = (kind, _model_cache.get(kind, (None,))[0])
        if marker in _refused_artifacts:
            return
        _refused_artifacts.add(marker)
        app.logger.error('%s model artifact refused: %s', kind, error)
        dbmod.audit(c, 'system', 'model_artifact_refused',
                    f'{kind}: {error}'[:500])

    # ------------------------------------------------------------- public
    @app.route('/health')
    def health():
        # Public and minimal by design: ok/degraded only, never
        # paths, counts or versions (details are Admin-only on
        # /api/v2/status).
        if ops.is_shutting_down():
            return {'status': 'degraded'}, 503
        try:
            conn().execute('SELECT 1').fetchone()
        except Exception:
            return {'status': 'degraded'}, 503
        return {'status': 'ok'}


    @app.route('/setup', methods=['GET', 'POST'])
    def setup():
        """One-time first-Admin creation. Disabled forever once any user
        exists. Complete it immediately over HTTPS or an SSH tunnel;
        there is deliberately no default account or password."""
        if _user_count() > 0:
            abort(404)
        if request.method == 'GET':
            return render_template('setup.html', error=None)
        token = request.form.get('csrf_token', '')
        if not hmac.compare_digest(token, session.get('csrf', '')):
            abort(400, 'bad CSRF token')
        bucket = _rate_bucket('setup', client_ip())
        if dbmod.rate_limit_count(
                conn(), bucket, 900) >= \
                app.config['SETUP_MAX_ATTEMPTS']:
            return render_template(
                'setup.html',
                error='Too many setup attempts; wait and retry.'), 429
        username, error = validate_username(request.form.get('username', ''))
        password = request.form.get('password', '')
        confirm = request.form.get('confirm', '')
        error = error or validate_password(password, username or '')
        if not error and password != confirm:
            error = 'Passwords do not match.'
        if error:
            c = conn()
            dbmod.rate_limit_record(c, bucket, 900)
            c.commit()
            return render_template('setup.html', error=error), 400
        c = conn()
        try:
            c.execute('BEGIN IMMEDIATE')
            if _user_count(c) > 0:
                c.rollback()
                abort(404)
            cur = c.execute(
                'INSERT INTO users(username,password_hash,role,created_at) '
                'VALUES(?,?,?,?)',
                (username, hash_password(password), 'Admin',
                 dbmod.now_iso()))
            user = c.execute('SELECT * FROM users WHERE id=?',
                             (cur.lastrowid,)).fetchone()
            dbmod.audit(c, username, 'first_admin_created',
                        'one-time setup completed')
            c.commit()
        except Exception:
            c.rollback()
            raise
        dbmod.rate_limit_clear(c, bucket)
        c.commit()
        flash('Admin account created. Create a target next, then connect '
              'the website connector with its one-time API key.')
        # Same gate as login: with SIEM_REQUIRE_MFA covering Admin
        # the first Admin enrols before reaching any other page.
        return _post_password(user, url_for('index'))

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            username = request.form.get('username', '')[:128]
            password = request.form.get('password', '')
            token = request.form.get('csrf_token', '')
            if not hmac.compare_digest(token, session.get('csrf', '')):
                abort(400, 'bad CSRF token')
            c = conn()
            ip = client_ip()
            user_bucket = _rate_bucket(
                'login-user', ip, username.lower())
            ip_bucket = _rate_bucket('login-ip', ip)
            if (dbmod.rate_limit_count(c, user_bucket, 300)
                    >= app.config['LOGIN_MAX_ATTEMPTS']
                    or dbmod.rate_limit_count(c, ip_bucket, 300)
                    >= app.config['LOGIN_IP_MAX_ATTEMPTS']):
                return render_template(
                    'login.html',
                    error='Too many attempts; wait and retry.'), 429
            user = c.execute(
                'SELECT * FROM users WHERE lower(username)=lower(?)',
                (username,)).fetchone()
            # Timing equalisation: always run one scrypt verify,
            # against a dummy hash when the user is missing or
            # disabled, so response time does not reveal whether
            # the username exists.
            stored = (user['password_hash']
                      if user is not None and not user['disabled']
                      else _dummy_hash())
            password_ok = check_password_hash(stored, password)
            if user is not None and not user['disabled'] \
                    and password_ok:
                dbmod.rate_limit_clear(c, user_bucket)
                c.commit()
                nxt = _safe_next(request.args.get('next', ''),
                                 url_for('index'))
                return _post_password(user, nxt)
            dbmod.rate_limit_record(c, user_bucket, 300)
            dbmod.rate_limit_record(c, ip_bucket, 300)
            c.commit()
            return render_template(
                'login.html',
                error='Invalid username or password.'), 401
        if _user_count() == 0:
            return redirect(url_for('setup'))
        return render_template('login.html', error=None)

    @app.route('/logout', methods=['POST'])
    @csrf_protect
    def logout():
        # Full and pending-MFA sessions may both log out; anyone
        # else just gets a cleared session and the login page.
        c = conn()
        if g.user is not None:
            dbmod.audit(c, g.user['username'], 'logout')
            c.commit()
        else:
            pending = _pending_user()
            if pending is not None:
                mfa.audit(c, pending[0]['username'],
                          'mfa_pending_logout', pending[1])
                c.commit()
        session.clear()
        return redirect(url_for('login'))

    @app.route('/account', methods=['GET', 'POST'])
    @login_required
    def account():
        if request.method == 'POST':
            token = request.form.get('csrf_token', '')
            if not hmac.compare_digest(token, session.get('csrf', '')):
                abort(400, 'bad CSRF token')
            action = request.form.get('action', '')
            current = request.form.get('current', '')
            if not check_password_hash(g.user['password_hash'], current):
                flash('Current password is wrong.')
                return redirect(url_for('account'))
            c = conn()
            if action == 'change_username':
                username, error = validate_username(
                    request.form.get('username', ''))
                if not error and _username_taken(c, username, g.user['id']):
                    error = 'That username is already taken.'
                if error:
                    flash(error)
                    return redirect(url_for('account'))
                old = g.user['username']
                c.execute(
                    'UPDATE users SET username=?, '
                    'session_version=session_version+1 WHERE id=?',
                    (username, g.user['id']))
                dbmod.audit(c, old, 'username_change',
                            f'{old} -> {username}')
                c.commit()
                user = c.execute('SELECT * FROM users WHERE id=?',
                                 (g.user['id'],)).fetchone()
                _stepup_at = session.get('mfa_stepup_at')
                _start_session(
                    user,
                    mfa_verified=bool(session.get('mfa_verified')))
                # Changing credentials must not mint a fresh MFA
                # step-up proof (pre-push audit): keep the
                # original proof time, however stale it is.
                if _stepup_at:
                    session['mfa_stepup_at'] = _stepup_at
                else:
                    session.pop('mfa_stepup_at', None)
                flash('Username changed. Other sessions were signed out.')
            elif action == 'change_password':
                new = request.form.get('new', '')
                confirm = request.form.get('confirm', '')
                error = validate_password(new, g.user['username'])
                if not error and new != confirm:
                    error = 'New passwords do not match.'
                if not error and check_password_hash(
                        g.user['password_hash'], new):
                    error = 'New password must differ from the current one.'
                if error:
                    flash(error)
                    return redirect(url_for('account'))
                c.execute(
                    'UPDATE users SET password_hash=?, '
                    'session_version=session_version+1 WHERE id=?',
                    (hash_password(new), g.user['id']))
                dbmod.audit(c, g.user['username'], 'password_change')
                c.commit()
                user = c.execute('SELECT * FROM users WHERE id=?',
                                 (g.user['id'],)).fetchone()
                _stepup_at = session.get('mfa_stepup_at')
                _start_session(
                    user,
                    mfa_verified=bool(session.get('mfa_verified')))
                if _stepup_at:
                    session['mfa_stepup_at'] = _stepup_at
                else:
                    session.pop('mfa_stepup_at', None)
                flash('Password changed. Other sessions were signed out.')
            else:
                abort(400, 'unknown account action')
            return redirect(url_for('account'))
        return render_template(
            'account.html',
            mfa_state=mfa.get_state(conn(), g.user['id']),
            mfa_required=mfa.required_for(g.user['role'],
                                          _mfa_cfg()))

    @app.route('/change-password')
    @login_required
    def change_password():
        return redirect(url_for('account'))

    # ------------------------------------------------- MFA pages
    # Phase 8. Every state-changing route: login-or-pending +
    # CSRF + audit; secrets/codes are never audited or re-shown.
    @app.route('/account/mfa')
    @login_required
    def mfa_page():
        cfg = _mfa_cfg()
        return render_template(
            'mfa.html',
            mfa_state=mfa.get_state(conn(), g.user['id']),
            mfa_required=mfa.required_for(g.user['role'], cfg),
            require_mode=cfg['require'],
            encryption_ready=notify.encryption_configured(
                {'encryption_key':
                 app.config.get('SIEM_ENCRYPTION_KEY', '')}))

    @app.route('/mfa/enroll')
    def mfa_enroll_page():
        """Forced-enrolment landing for a pending session: the
        only pages reachable are this, enrolment and logout."""
        if g.user is not None:
            return redirect(url_for('mfa_page'))
        pending = _pending_user()
        if pending is None:
            return redirect(url_for('login'))
        if pending[1] != 'enroll':
            return redirect(url_for('mfa_challenge'))
        return render_template(
            'mfa_enroll.html', forced=True, secret=None, uri=None,
            error=None, username=pending[0]['username'],
            encryption_ready=notify.encryption_configured(
                {'encryption_key':
                 app.config.get('SIEM_ENCRYPTION_KEY', '')}))

    @app.route('/account/mfa/enroll', methods=['POST'])
    @csrf_protect
    def mfa_enroll_start():
        user, pending_mode = _mfa_actor()
        if user is None:
            return redirect(url_for('login'))
        c = conn()
        if not pending_mode:
            # Voluntary enrolment from a live session requires
            # current-password re-entry (pre-push audit): a
            # hijacked session alone must not be able to attach
            # an attacker's authenticator. Forced enrolment
            # (pending session) just proved the password at
            # login, so it is not asked again.
            if not check_password_hash(
                    user['password_hash'],
                    request.form.get('password', '')):
                mfa.audit(c, user['username'],
                          'mfa_enrollment_start_failed',
                          'bad_password')
                c.commit()
                flash('Current password is wrong; MFA enrolment '
                      'was not started.')
                return redirect(url_for('mfa_page'))
        try:
            secret, uri = mfa.begin_enrollment(
                c, user, app.config.get('SIEM_ENCRYPTION_KEY', ''),
                _mfa_cfg()['issuer'],
                previous_keys=_previous_keys())
        except mfa.MfaError as exc:
            c.rollback()
            flash(str(exc))
            return redirect(url_for(
                'mfa_enroll_page' if pending_mode else 'mfa_page'))
        mfa.audit(c, user['username'], 'mfa_enrollment_started',
                  'forced' if pending_mode else 'voluntary')
        c.commit()
        # One-time display: the secret/URI render in THIS response
        # only; nothing stores them in the session or re-shows them.
        return render_template(
            'mfa_enroll.html', forced=bool(pending_mode),
            secret=secret, uri=uri, error=None,
            username=user['username'], encryption_ready=True)

    @app.route('/account/mfa/enroll/confirm', methods=['POST'])
    @csrf_protect
    def mfa_enroll_confirm():
        user, pending_mode = _mfa_actor()
        if user is None:
            return redirect(url_for('login'))
        c = conn()
        cfg = _mfa_cfg()
        if mfa.rate_limited(c, user['id'], client_ip(), cfg):
            c.commit()
            return render_template(
                'mfa_enroll.html', forced=bool(pending_mode),
                secret=None, uri=None, username=user['username'],
                encryption_ready=True,
                error='Too many MFA attempts; wait and retry, '
                      'then start enrolment again.'), 429
        try:
            codes = mfa.confirm_enrollment(
                c, user, request.form.get('code', ''),
                app.config.get('SIEM_ENCRYPTION_KEY', ''),
                previous_keys=_previous_keys())
        except mfa.MfaError as exc:
            c.rollback()
            mfa.record_attempt(c, user['id'], client_ip(), False)
            mfa.audit(c, user['username'],
                      'mfa_enrollment_confirm_failed')
            c.commit()
            return render_template(
                'mfa_enroll.html', forced=bool(pending_mode),
                secret=None, uri=None, username=user['username'],
                encryption_ready=True, error=str(exc)), 400
        mfa.record_attempt(c, user['id'], client_ip(), True)
        mfa.audit(c, user['username'], 'mfa_enrolled',
                  'forced' if pending_mode else 'voluntary')
        nxt = '/'
        if pending_mode:
            pending = _pending_user()
            nxt = pending[2] if pending else '/'
            # Enrolment completes the login that was pending.
            _start_session(user, mfa_verified=True)
            dbmod.audit(c, user['username'], 'login',
                        'mfa:enrollment')
        else:
            session['mfa_verified'] = True
            session['mfa_stepup_at'] = time.time()
            session['csrf'] = secrets.token_hex(16)
        c.commit()
        return render_template(
            'mfa_recovery.html', codes=codes,
            continue_url=_safe_next(nxt, url_for('index'))
            if pending_mode else url_for('mfa_page'),
            regenerated=False)

    @app.route('/mfa/challenge', methods=['GET', 'POST'])
    def mfa_challenge():
        if g.user is not None:
            return redirect(url_for('index'))
        pending = _pending_user()
        if pending is None:
            return redirect(url_for('login'))
        user, mode, nxt = pending
        if mode != 'challenge':
            return redirect(url_for('mfa_enroll_page'))
        if request.method == 'GET':
            return render_template(
                'mfa_challenge.html', error=None,
                username=user['username'])
        token = request.form.get('csrf_token', '')
        if not hmac.compare_digest(token, session.get('csrf', '')):
            abort(400, 'bad CSRF token')
        c = conn()
        result = mfa.verify(
            c, user['id'], request.form.get('code', ''),
            app.config.get('SIEM_ENCRYPTION_KEY', ''),
            client_ip(), _mfa_cfg(),
            previous_keys=_previous_keys())
        if not result['ok']:
            mfa.audit(c, user['username'], 'mfa_login_failed',
                      'rate_limited' if result['rate_limited']
                      else 'bad_code')
            c.commit()
            status = 429 if result['rate_limited'] else 401
            return render_template(
                'mfa_challenge.html', error=result['error'],
                username=user['username']), status
        mfa.audit(c, user['username'], 'mfa_login_ok',
                  result['method'])
        c.commit()
        return _finish_login(user, nxt,
                             mfa_method=result['method'])

    @app.route('/mfa/step-up', methods=['GET', 'POST'])
    @login_required
    def mfa_stepup():
        nxt = _safe_next(
            request.args.get('next') or request.form.get('next', ''),
            url_for('index'))
        if not mfa.is_enabled(conn(), g.user['id']):
            return redirect(nxt)
        if request.method == 'GET':
            return render_template(
                'mfa_stepup.html', error=None, next=nxt,
                stepup_minutes=_mfa_cfg()['stepup_minutes'])
        token = request.form.get('csrf_token', '')
        if not hmac.compare_digest(token, session.get('csrf', '')):
            abort(400, 'bad CSRF token')
        c = conn()
        result = mfa.verify(
            c, g.user['id'], request.form.get('code', ''),
            app.config.get('SIEM_ENCRYPTION_KEY', ''),
            client_ip(), _mfa_cfg(),
            previous_keys=_previous_keys())
        if not result['ok']:
            mfa.audit(c, g.user['username'], 'mfa_stepup_failed',
                      'rate_limited' if result['rate_limited']
                      else 'bad_code')
            c.commit()
            status = 429 if result['rate_limited'] else 401
            return render_template(
                'mfa_stepup.html', error=result['error'], next=nxt,
                stepup_minutes=_mfa_cfg()['stepup_minutes']), status
        session['mfa_stepup_at'] = time.time()
        session['mfa_verified'] = True
        mfa.audit(c, g.user['username'], 'mfa_stepup_ok',
                  result['method'])
        c.commit()
        flash('MFA confirmed. Repeat the action to complete it.')
        return redirect(nxt)

    def _mfa_password_and_code():
        """Shared gate for disable/regenerate: password re-entry
        AND a fresh TOTP/recovery code, every time (DECISIONS).
        Returns (ok, error, status); caller commits on success."""
        if not check_password_hash(
                g.user['password_hash'],
                request.form.get('password', '')):
            c = conn()
            mfa.audit(c, g.user['username'],
                      'mfa_sensitive_action_failed', 'bad_password')
            c.commit()
            return False, 'Current password is wrong.', 401
        c = conn()
        result = mfa.verify(
            c, g.user['id'], request.form.get('code', ''),
            app.config.get('SIEM_ENCRYPTION_KEY', ''),
            client_ip(), _mfa_cfg(),
            previous_keys=_previous_keys())
        if not result['ok']:
            mfa.audit(c, g.user['username'],
                      'mfa_sensitive_action_failed',
                      'rate_limited' if result['rate_limited']
                      else 'bad_code')
            c.commit()
            return (False, result['error'],
                    429 if result['rate_limited'] else 401)
        return True, result['method'], 200

    @app.route('/account/mfa/disable', methods=['POST'])
    @login_required
    @csrf_protect
    def mfa_disable():
        if not mfa.is_enabled(conn(), g.user['id']):
            flash('MFA is not enabled for this account.')
            return redirect(url_for('mfa_page'))
        ok, detail, status = _mfa_password_and_code()
        if not ok:
            flash(detail)
            return redirect(url_for('mfa_page')), status \
                if status == 429 else 302
        c = conn()
        mfa.disable(c, g.user['id'])
        mfa.audit(c, g.user['username'], 'mfa_disabled', detail)
        c.commit()
        session.pop('mfa_verified', None)
        session.pop('mfa_stepup_at', None)
        if mfa.required_for(g.user['role'], _mfa_cfg()):
            flash('MFA disabled. Your role requires MFA, so you '
                  'must enrol again before using the dashboard.')
        else:
            flash('MFA disabled for this account.')
        return redirect(url_for('mfa_page'))

    @app.route('/account/mfa/recovery/regenerate',
               methods=['POST'])
    @login_required
    @csrf_protect
    def mfa_recovery_regenerate():
        if not mfa.is_enabled(conn(), g.user['id']):
            flash('MFA is not enabled for this account.')
            return redirect(url_for('mfa_page'))
        ok, detail, status = _mfa_password_and_code()
        if not ok:
            flash(detail)
            return redirect(url_for('mfa_page')), status \
                if status == 429 else 302
        c = conn()
        codes = mfa.regenerate_recovery_codes(c, g.user['id'])
        session['mfa_stepup_at'] = time.time()
        mfa.audit(c, g.user['username'],
                  'mfa_recovery_regenerated', detail)
        c.commit()
        return render_template(
            'mfa_recovery.html', codes=codes,
            continue_url=url_for('mfa_page'), regenerated=True)

    @app.route('/users', methods=['GET', 'POST'])
    @role_required('Admin')
    def users():
        c = conn()
        if request.method == 'POST':
            token = request.form.get('csrf_token', '')
            if not hmac.compare_digest(token, session.get('csrf', '')):
                abort(400, 'bad CSRF token')
            # User management is step-up gated (Phase 8) when the
            # acting Admin has MFA enrolled.
            gate = _stepup_gate()
            if gate is not None:
                return gate
            action = request.form.get('action', '')
            actor = g.user['username']
            if action == 'create':
                username, error = validate_username(
                    request.form.get('username', ''))
                password = request.form.get('password', '')
                role = request.form.get('role', 'Viewer')
                error = error or validate_password(password, username or '')
                if role not in ROLES:
                    error = 'Invalid role.'
                if not error and _username_taken(c, username):
                    error = 'That username is already taken.'
                if error:
                    flash(error)
                    return redirect(url_for('users'))
                c.execute(
                    'INSERT INTO users(username,password_hash,role,created_at) '
                    'VALUES(?,?,?,?)',
                    (username, hash_password(password), role,
                     dbmod.now_iso()))
                dbmod.audit(c, actor, 'user_created', f'{username} ({role})')
                c.commit()
                note = ('' if role == 'Admin' else
                        ' They see no target data until you assign '
                        'targets below.')
                flash(f'User {username} created as {role}. Share the '
                      'initial password securely and ask them to '
                      f'change it.{note}')
                return redirect(url_for('users'))
            try:
                user_id = int(request.form.get('user_id', ''))
            except ValueError:
                abort(400, 'bad user id')
            target = c.execute('SELECT * FROM users WHERE id=?',
                               (user_id,)).fetchone()
            if target is None:
                abort(404)
            if action == 'mfa_reset':
                if target['id'] == g.user['id']:
                    flash('Use Account security to disable your '
                          'own MFA, or the mfa-reset CLI as '
                          'break-glass.')
                    return redirect(url_for('users'))
                existed = mfa.reset_user(c, user_id)
                mfa.audit(c, actor, 'mfa_reset_by_admin',
                          target['username'])
                c.commit()
                flash(
                    f"MFA reset for {target['username']}. "
                    + ('Their sessions were signed out; they must '
                       'enrol again at next login if MFA is '
                       'required for their role.'
                       if existed else
                       'They had no MFA enrolled; their sessions '
                       'were still signed out.'))
            elif action in ('disable', 'enable'):
                if action == 'disable' and target['id'] == g.user['id']:
                    flash('You cannot disable your own account.')
                    return redirect(url_for('users'))
                if action == 'disable' and target['role'] == 'Admin':
                    admins = c.execute(
                        "SELECT COUNT(*) n FROM users WHERE role='Admin' "
                        'AND disabled=0').fetchone()['n']
                    if admins <= 1:
                        flash('Cannot disable the last active Admin.')
                        return redirect(url_for('users'))
                c.execute(
                    'UPDATE users SET disabled=?, '
                    'session_version=session_version+1 WHERE id=?',
                    (1 if action == 'disable' else 0, user_id))
                dbmod.audit(c, actor, f"user_{action}d", target['username'])
                c.commit()
                flash(f"User {target['username']} {action}d.")
            elif action == 'reset_password':
                password = request.form.get('password', '')
                error = validate_password(password, target['username'])
                if error:
                    flash(error)
                    return redirect(url_for('users'))
                c.execute(
                    'UPDATE users SET password_hash=?, '
                    'session_version=session_version+1 WHERE id=?',
                    (hash_password(password), user_id))
                dbmod.audit(c, actor, 'user_password_reset',
                            target['username'])
                c.commit()
                flash(f"Password reset for {target['username']}. "
                      'Existing sessions were signed out.')
            elif action in ('assign_target', 'unassign_target'):
                try:
                    target_id = int(request.form.get('target_id', ''))
                except ValueError:
                    abort(400, 'bad target id')
                target_row = c.execute(
                    'SELECT id,name,is_selftest FROM targets '
                    'WHERE id=?', (target_id,)).fetchone()
                if target_row is None:
                    abort(404)
                if action == 'assign_target' and \
                        target_row['is_selftest']:
                    flash('The internal pipeline self-test target '
                          'cannot be assigned to a user.')
                    return redirect(url_for('users'))
                if action == 'assign_target':
                    changed = scopemod.grant(
                        c, user_id, target_id, actor, dbmod.now_iso())
                    verb = 'assigned to'
                else:
                    changed = scopemod.revoke(c, user_id, target_id)
                    verb = 'unassigned from'
                if changed:
                    dbmod.audit(
                        c, actor, f'target_{action}',
                        f"{target['username']} {verb} "
                        f"{target_row['name']}")
                    c.commit()
                    flash(f"Target {target_row['name']} {verb} "
                          f"{target['username']}.")
                else:
                    flash(f"No change: {target['username']} was "
                          f"{'already assigned to' if action == 'assign_target' else 'not assigned to'} "
                          f"{target_row['name']}.")
            else:
                abort(400, 'unknown user action')
            return redirect(url_for('users'))
        rows = c.execute(
            'SELECT id,username,role,created_at,disabled FROM users '
            'ORDER BY username').fetchall()
        all_targets = c.execute(
            'SELECT id,name FROM targets '
            'WHERE COALESCE(is_selftest,0)=0 ORDER BY name'
        ).fetchall()
        assignments = {}
        for r in c.execute(
                'SELECT user_id,target_id FROM user_targets'):
            assignments.setdefault(r['user_id'], set()).add(
                r['target_id'])
        return render_template('users.html', users=rows, roles=ROLES,
                               all_targets=all_targets,
                               assignments=assignments,
                               mfa_status=mfa.status_map(c))

    # ------------------------------------------------------------- ingest
    @app.route('/api/v2/ingest', methods=['POST'])
    def ingest():
        c = conn()
        api_key = request.headers.get('X-API-Key', '')
        timestamp = request.headers.get('X-Timestamp', '')
        signature = request.headers.get('X-Signature', '')
        # Credential failures share one message (v4 Phase 5) so
        # probing cannot distinguish unknown/revoked keys, wrong
        # secrets and bad signatures; the internal data-quality
        # counter still records the precise reason for Admins.
        if '.' not in api_key:
            _quality_unauthenticated(
                c, 'dropped_auth', 'malformed_api_key')
            return {'error': 'invalid API key'}, 401
        key_id, secret = api_key.split('.', 1)
        target = c.execute(
            'SELECT * FROM targets WHERE key_id=? AND revoked=0',
            (key_id,)).fetchone()
        if target is None:
            _quality_unauthenticated(
                c, 'dropped_auth', 'unknown_or_revoked_key')
            return {'error': 'invalid API key'}, 401
        digest = hashlib.sha256(
            (target['key_salt'] + secret).encode()).hexdigest()
        if not hmac.compare_digest(digest, target['key_hash']):
            _quality_unauthenticated(
                c, 'dropped_auth', 'invalid_api_key')
            return {'error': 'invalid API key'}, 401
        # anti-replay: timestamp within 5 minutes
        try:
            ts = int(timestamp)
        except ValueError:
            _quality_unauthenticated(
                c, 'dropped_auth', 'bad_x_timestamp')
            return {'error': 'bad X-Timestamp'}, 400
        if abs(time.time() - ts) > 300:
            _quality_unauthenticated(
                c, 'dropped_auth', 'anti_replay_window')
            return {'error': 'timestamp outside anti-replay window'}, 400
        body = request.get_data(cache=True) or b''
        expected = hmac.new(api_key.encode(),
                            timestamp.encode() + b'.' + body,
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            _quality_unauthenticated(
                c, 'dropped_auth', 'bad_signature')
            return {'error': 'invalid API key'}, 401
        # Per-key rate limit, DB-backed and serialized with
        # BEGIN IMMEDIATE so both gunicorn workers share one
        # budget and a restart does not reset it.
        c.execute('BEGIN IMMEDIATE')
        allowed = dbmod.rate_limit_hit(
            c, f'ingest:{key_id}',
            app.config['INGEST_RATE_PER_MIN'], 60)
        if not allowed:
            dbmod.bump(c, 'dropped_events')
            _quality(c, target['id'], 'dropped_rate_limit')
            c.commit()
            return {'error': 'rate limit exceeded'}, 429
        c.commit()
        try:
            payload = json.loads(body.decode('utf-8'))
            if not isinstance(payload, dict):
                raise ValueError('payload must be an object')
        except (ValueError, UnicodeDecodeError):
            dbmod.bump(c, 'parse_errors')
            _quality(c, target['id'], 'parse_error', 'invalid_json')
            c.commit()
            return {'error': 'invalid JSON'}, 400
        # Contract v2.1 web fields: classify transiently on decoded
        # path/parameter values BEFORE redaction; only category,
        # pattern name, path template, parameter NAMES and hashes are
        # stored — raw query values/payloads never reach the DB.
        web = webdetect.normalize_http(payload)
        svc = services.normalize_service(payload)
        # Phase 10 decoy key: hashed transiently, raw never stored
        # (redactor also strips the field from the payload).
        honeytoken_key = payload.get('honeytoken_key')
        honeytoken_key_hash = (
            phase10.decoy_key_hash(honeytoken_key)
            if isinstance(honeytoken_key, str) and honeytoken_key
            else '')
        # v4 Phase 3 optional correlation ids (additive; absent =
        # previous behaviour). A raw session_id is a credential:
        # only its SHA-256 hash is stored, extracted here before
        # redaction like the decoy key. request_id is a plain
        # correlation attribute, bounded and redacted.
        raw_session = payload.get('session_id')
        if isinstance(raw_session, str) and len(raw_session) > 256:
            _quality(c, target['id'], 'parse_error',
                     'field_too_long:session_id')
            c.commit()
            return {'error': 'field session_id too long'}, 400
        session_id_hash = (
            hashlib.sha256(raw_session.encode()).hexdigest()
            if isinstance(raw_session, str) and raw_session
            else '')
        raw_request = payload.get('request_id')
        request_id = (redact_text(raw_request)[:128]
                      if isinstance(raw_request, str) else '')
        payload = redact_mapping(payload)
        # payload target_id is NEVER trusted. payload source_ip is
        # accepted only from this HMAC-authenticated connector and
        # only after validation (see actor_ip); the ingest connection
        # address is kept separately in ingest_ip.
        event_id = str(payload.get('event_id', ''))
        event_type = str(payload.get('event_type', ''))
        if not event_id or event_type not in EVENT_TYPES:
            dbmod.bump(c, 'parse_errors')
            if not event_id:
                _quality(c, target['id'], 'missing_field',
                         'event_id')
            if not event_type:
                _quality(c, target['id'], 'missing_field',
                         'event_type')
            elif event_type not in EVENT_TYPES:
                _quality(c, target['id'], 'unknown_event_type',
                         event_type)
            c.commit()
            return {'error': 'event_id and a known event_type are required'}, 400
        for field, limit in FIELD_LIMITS.items():
            if len(str(payload.get(field, ''))) > limit:
                _quality(c, target['id'], 'parse_error',
                         f'field_too_long:{field}')
                c.commit()
                return {'error': f'field {field} too long'}, 400
        if isinstance(payload.get('query_params'), dict) and (
                len(payload['query_params']) > webdetect.MAX_PARAMS
                or any(len(str(k)) > webdetect.MAX_PARAM_NAME
                       or len(str(v)) > webdetect.MAX_VALUE_SCAN
                       for k, v in payload['query_params'].items())):
            _quality(c, target['id'], 'parse_error',
                     'query_params_too_large')
            c.commit()
            return {'error': 'query_params too large'}, 400
        raw_ts = payload.get('timestamp')
        ts_iso = str(raw_ts or dbmod.now_iso())[:40]
        try:
            event_dt = datetime.fromisoformat(
                ts_iso.replace('Z', '+00:00'))
            if event_dt.tzinfo is None:
                event_dt = event_dt.replace(tzinfo=timezone.utc)
        except ValueError:
            _quality(c, target['id'], 'invalid_timestamp')
            c.commit()
            return {'error': 'bad event timestamp'}, 400
        rows_returned = payload.get('rows_returned')
        if rows_returned is not None and not isinstance(rows_returned, int):
            _quality(c, target['id'], 'parse_error',
                     'rows_returned_not_integer')
            c.commit()
            return {'error': 'rows_returned must be an integer'}, 400
        connection_ip = client_ip()
        cur = c.execute(
            """INSERT OR IGNORE INTO events(event_id,target_id,ts,received_at,
               username,source_ip,ingest_ip,event_type,outcome,http_status,
               db_user,table_name,rows_returned,query_fingerprint,
               duration_ms,synthetic,evidence,http_method,path,
               path_template,param_names,ua_family,referer_host,bytes_out,
               request_fingerprint,web_category,web_pattern,
               web_confidence,object_ref_hash,service,service_operation,
               operation_type,resource_name,resource_hash,metric_name,
               metric_value,amount_bucket,operation_fingerprint,
               usage_units,usage_unit_kind,cost_estimate,
               honeytoken_key_hash,session_id_hash,request_id)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (event_id, target['id'], ts_iso, dbmod.now_iso(),
             str(payload.get('username', '')),
             actor_ip(payload, connection_ip), connection_ip, event_type,
             str(payload.get('outcome', '')),
             payload.get('http_status') if isinstance(
                 payload.get('http_status'), int) else None,
             str(payload.get('db_user', '')),
             str(payload.get('table_name', '')), rows_returned,
             svc['operation_fingerprint'],
             payload.get('duration_ms') if isinstance(
                 payload.get('duration_ms'), int) else None,
             1 if payload.get('synthetic') else 0,
             redact_text(str(payload.get('evidence', '')))[:2000],
             web['http_method'], web['path'], web['path_template'],
             web['param_names'], web['ua_family'], web['referer_host'],
             web['bytes_out'], web['request_fingerprint'],
             web['web_category'], web['web_pattern'],
             web['web_confidence'], web['object_ref_hash'],
             svc['service'], svc['service_operation'],
             svc['operation_type'], svc['resource_name'],
             svc['resource_hash'], svc['metric_name'],
             svc['metric_value'], svc['amount_bucket'],
             svc['operation_fingerprint'], svc['usage_units'],
             svc['usage_unit_kind'], svc['cost_estimate'],
             honeytoken_key_hash, session_id_hash, request_id))
        if cur.rowcount == 0:  # duplicate event_id: idempotent
            _quality(c, target['id'], 'duplicate')
            c.commit()
            # A connector retry after a crash may find detection
            # still queued; drain it (bounded) before answering.
            _drain_detection_queue(c, limit=10)
            return {'status': 'duplicate', 'event_id': event_id}, 200
        event_row_id = cur.lastrowid
        # Data-quality counters for the accepted event, in the
        # same transaction (additive; contract unchanged).
        _quality_items = [('accepted', '')]
        for _field in ('username', 'outcome', 'service',
                       'source_ip'):
            if not str(payload.get(_field) or '').strip():
                _quality_items.append(('missing_field', _field))
        if not raw_ts:
            _quality_items.append(('missing_field', 'timestamp'))
        _lag_s = (datetime.now(timezone.utc)
                  - event_dt).total_seconds()
        if _lag_s > 300:
            _quality_items.append(('late_arriving', ''))
        elif _lag_s < -300:
            _quality_items.append(('future_timestamp', ''))
        _quality_many(c, target['id'], _quality_items)
        # Durable accept: event + detection queue row + counters
        # commit together, before any detection work or ack.
        c.execute(
            'INSERT OR IGNORE INTO detection_queue'
            '(event_row_id,status,created_at) '
            "VALUES(?,'pending',?)",
            (event_row_id, dbmod.now_iso()))
        c.execute('UPDATE targets SET last_used_at=? WHERE id=?',
                  (dbmod.now_iso(), target['id']))
        dbmod.bump(c, 'ingested_events')
        c.commit()
        # Detection in its own transaction(s), oldest first so a
        # previously queued event is never overtaken unboundedly.
        results = _drain_detection_queue(c, limit=10)
        incident_ids = results.get(event_row_id, [])
        # Phase 4 reputation: only when an incident was created/
        # touched, after commit, fail-open with a <=3s external
        # timeout. Monitor-mode hits create no incident and trigger
        # no lookup; private IPs are never sent anywhere.
        if incident_ids:
            try:
                for incident_id in incident_ids:
                    enrich.check_incident_reputation(c, incident_id)
                c.commit()
            except Exception:
                c.rollback()
        return {'status': 'accepted', 'event_id': event_id,
                'incidents': incident_ids}, 202

    # ------------------------------------------------------------- pages
    def _target_health(c, scope):
        # scope is required (Phase 2): None = Admin/all, else only
        # the assigned target ids; empty scope = no rows at all.
        clause, params = scopemod.clause('t.id', scope)
        rows = c.execute(
            f"""SELECT t.id,t.name,t.url,t.revoked,t.last_used_at,
               (SELECT MAX(received_at) FROM events e WHERE e.target_id=t.id)
                 AS last_event,
               (SELECT e.ts FROM events e WHERE e.target_id=t.id
                 ORDER BY e.received_at DESC, e.id DESC LIMIT 1)
                 AS last_event_ts,
               (SELECT COUNT(*) FROM events e WHERE e.target_id=t.id
                 AND e.received_at >= datetime('now','-1 minute'))
                 AS events_last_min
               FROM targets t WHERE {clause}
                 AND COALESCE(t.is_selftest,0)=0
               ORDER BY t.name""",
            params).fetchall()
        health = []
        for r in rows:
            state = 'NO_LOG_SOURCE'
            lag_s = skew_warning = None
            if r['last_event']:
                last = _parse_ts(r['last_event'])
                age = (datetime.now(timezone.utc) - last).total_seconds()
                state = 'Connected' if age <= 120 else 'LOST'
                event_ts = _parse_ts(r['last_event_ts'])
                if event_ts is not None:
                    # Ingest lag = received - event time. A large negative
                    # value means the sender clock is ahead (skew).
                    lag_s = round((last - event_ts).total_seconds())
                    skew_warning = abs(lag_s) > 300
            health.append({**dict(r), 'state': state, 'lag_s': lag_s,
                           'skew_warning': bool(skew_warning)})
        return health

    def _soc_stats(c, window, scope, heat_tz='utc'):
        """Every Overview statistic, aggregated in SQL (v4 Phase 2).

        Events are windowed by received_at, incidents by first_seen.
        No full-history row loads: every figure below is a bounded
        aggregate (COUNT/SUM/GROUP BY/LIMIT) over the selected
        window plus a few all-time counters, so the 15s refresh
        stays cheap as history grows. Percentages always carry
        their definition in the template. ``scope`` is required:
        every aggregate is computed only from rows in scope.
        Global ingest counters (dropped/parse/ingested) cannot be
        split per target, so they are shown to Admins only and are
        None for scoped users (DECISIONS #13). ``heat_tz`` is
        'utc' or a fixed '+HH:MM'/'-HH:MM' offset for the
        weekday x hour heatmap only.
        """
        now = datetime.now(timezone.utc)
        window_s = WINDOWS[window]
        cutoff = now - timedelta(seconds=window_s) if window_s else None
        cutoff_iso = (cutoff.isoformat(timespec='seconds')
                      if cutoff else None)
        counters = dbmod.counters(c) if scope is None else None
        health = _target_health(c, scope)
        target_names = {h['id']: h['name'] for h in health}

        clause, params = scopemod.clause('target_id', scope)
        # Phase 10: pipeline self-test data never enters KPIs.
        clause += (' AND COALESCE(target_id,-1) NOT IN '
                   '(SELECT id FROM targets WHERE is_selftest=1)')
        # Window predicates. Rows with unparseable timestamps are
        # excluded from window statistics (as before), never
        # counted by lexicographic accident.
        ev_win = clause + " AND strftime('%s',received_at) IS NOT NULL"
        ev_win_params = list(params)
        inc_win = clause + " AND strftime('%s',first_seen) IS NOT NULL"
        inc_win_params = list(params)
        if cutoff_iso:
            ev_win += ' AND received_at>=?'
            ev_win_params.append(cutoff_iso)
            inc_win += ' AND first_seen>=?'
            inc_win_params.append(cutoff_iso)

        def one(sql, sql_params):
            return c.execute(sql, sql_params).fetchone()

        def rows(sql, sql_params):
            return c.execute(sql, sql_params).fetchall()

        # ---- headline counts -------------------------------------------
        ev_tot = one(
            'SELECT COUNT(*) n, '
            "SUM(CASE WHEN event_type='login_failed' THEN 1 ELSE 0 END) failed, "
            "SUM(CASE WHEN event_type='login_success' THEN 1 ELSE 0 END) success, "
            'SUM(synthetic) synthetic '
            f'FROM events WHERE {ev_win}', ev_win_params)
        total_ev = ev_tot['n'] or 0
        failed_total = ev_tot['failed'] or 0
        auth_success = ev_tot['success'] or 0
        synthetic_n = ev_tot['synthetic'] or 0
        events_all = one(f'SELECT COUNT(*) n FROM events WHERE {clause}',
                         params)['n']
        inc_tot = one(
            'SELECT COUNT(*) n, AVG(risk_score) mean_risk, '
            'SUM(synthetic) synthetic '
            f'FROM incidents WHERE {inc_win}', inc_win_params)
        total_inc = inc_tot['n'] or 0
        # Open/active are all-time queue state, not window state.
        status_expr = cases.status_sql()
        queue = one(
            f"SELECT SUM({status_expr}='NEW') open_n, "
            f"SUM({status_expr} IN "
            "('NEW','ACKNOWLEDGED','INVESTIGATING')) active_n, "
            f"SUM({status_expr}='NEW' AND severity IN "
            "('critical','high')) crit_high_open, "
            f"SUM({status_expr} IN "
            "('NEW','ACKNOWLEDGED','INVESTIGATING') AND "
            "severity='critical') critical_active, "
            f"MAX(CASE WHEN {status_expr} IN "
            "('NEW','ACKNOWLEDGED','INVESTIGATING') "
            "THEN risk_score END) max_open_risk, "
            f"AVG(CASE WHEN {status_expr} IN "
            "('NEW','ACKNOWLEDGED','INVESTIGATING') "
            "THEN risk_score END) mean_open_risk, "
            f"MIN(CASE WHEN {status_expr} IN "
            "('NEW','ACKNOWLEDGED','INVESTIGATING') "
            "THEN first_seen END) oldest_open "
            f'FROM incidents WHERE {clause}', params)
        open_n = queue['open_n'] or 0
        active_n = queue['active_n'] or 0
        crit_high_open = queue['crit_high_open'] or 0
        critical_active = queue['critical_active'] or 0

        # ---- time buckets (30) for velocity + severity trend -----------
        if window_s:
            span_s, start = window_s, cutoff
        else:
            first_ev = one(
                'SELECT MIN(received_at) m FROM events '
                f'WHERE {ev_win}', ev_win_params)['m']
            first_inc = one(
                'SELECT MIN(first_seen) m FROM incidents '
                f'WHERE {inc_win}', inc_win_params)['m']
            stamps = [t for t in (_parse_ts(first_ev),
                                  _parse_ts(first_inc)) if t]
            start = min(stamps) if stamps else now - timedelta(hours=1)
            span_s = max(60, (now - start).total_seconds())
        n_buckets = 30
        bucket_s = span_s / n_buckets
        start_epoch = int(start.timestamp())
        total_b = [0] * n_buckets
        failed_b = [0] * n_buckets
        for r in rows(
                "SELECT CAST((strftime('%s',received_at)-?)/? "
                'AS INTEGER) b, COUNT(*) n, '
                "SUM(event_type='login_failed') f "
                f'FROM events WHERE {ev_win} GROUP BY b',
                [start_epoch, bucket_s] + ev_win_params):
            if r['b'] is not None and 0 <= r['b'] < n_buckets:
                total_b[r['b']] = r['n']
                failed_b[r['b']] = r['f'] or 0
        inc_b = [0] * n_buckets
        sev_b = {s: [0] * n_buckets for s in SEVERITIES}
        for r in rows(
                "SELECT CAST((strftime('%s',first_seen)-?)/? "
                'AS INTEGER) b, severity, COUNT(*) n '
                f'FROM incidents WHERE {inc_win} '
                'GROUP BY b, severity',
                [start_epoch, bucket_s] + inc_win_params):
            if r['b'] is None or not 0 <= r['b'] < n_buckets:
                continue
            inc_b[r['b']] += r['n']
            if r['severity'] in sev_b:
                sev_b[r['severity']][r['b']] = r['n']
        bucket_label = (f'{bucket_s:.0f}s buckets' if bucket_s < 120
                        else f'{bucket_s / 60:.0f}m buckets')
        window_label = {'15m': 'last 15 minutes', '1h': 'last 1 hour',
                        '24h': 'last 24 hours',
                        'all': 'all recorded data'}[window]
        # Previous-period overlay (v4 Phase 4): the same bucket
        # shape for the window immediately before this one, so
        # the event rate has a baseline. All-time has no previous
        # period and says so instead of inventing one.
        prev_b = [0] * n_buckets
        prev_total = None
        if window_s:
            prev_start = start - timedelta(seconds=window_s)
            prev_clause = clause + (
                " AND strftime('%s',received_at) IS NOT NULL "
                'AND received_at>=? AND received_at<?')
            for r in rows(
                    "SELECT CAST((strftime('%s',received_at)-?)/? "
                    'AS INTEGER) b, COUNT(*) n FROM events '
                    f'WHERE {prev_clause} GROUP BY b',
                    [int(prev_start.timestamp()), bucket_s] + params
                    + [prev_start.isoformat(timespec='seconds'),
                       start.isoformat(timespec='seconds')]):
                if r['b'] is not None and 0 <= r['b'] < n_buckets:
                    prev_b[r['b']] = r['n']
            prev_total = sum(prev_b)
        paths = _series_paths([total_b, failed_b, inc_b, prev_b])
        chart = {
            'label': f'{window_label} · {bucket_label}',
            'total_window': sum(total_b), 'failed_window': sum(failed_b),
            'inc_window': sum(inc_b), 'peak': max(total_b) if total_b else 0,
            'series': [
                {'name': 'All events', 'color': '#2dd4bf',
                 'path': paths[0][0], 'area': paths[0][1],
                 'x': paths[0][2], 'y': paths[0][3]},
                {'name': 'Failed logins', 'color': '#a78bfa',
                 'path': paths[1][0], 'area': '',
                 'x': paths[1][2], 'y': paths[1][3]},
                {'name': 'Incidents created', 'color': '#60a5fa',
                 'path': paths[2][0], 'area': '',
                 'x': paths[2][2], 'y': paths[2][3]},
                {'name': 'Previous period (all events)',
                 'color': '#8fa3a8',
                 'path': paths[3][0] if prev_total is not None
                 else '', 'area': '',
                 'x': paths[3][2], 'y': paths[3][3]},
            ],
            'previous_total': prev_total,
            'previous_note': (
                f'Previous period: {prev_total} events in the '
                'equal-length window before this one (dashed).'
                if prev_total is not None else
                'No previous period for the all-time window.'),
        }
        # Severity trend: stacked cumulative areas, low at the bottom.
        cumulative, running = [], [0] * n_buckets
        for sev in ('low', 'medium', 'high', 'critical'):
            running = [a + b for a, b in zip(running, sev_b[sev])]
            cumulative.append((sev, list(running)))
        sev_paths = _series_paths([vals for _s, vals in cumulative],
                                  width=720, height=190)
        sev_trend = [{'severity': sev, 'color': SEV_COLORS[sev],
                      'area': sev_paths[k][1], 'path': sev_paths[k][0],
                      'n': sum(sev_b[sev])}
                     for k, (sev, _v) in enumerate(cumulative)]
        sev_trend.reverse()  # paint critical band last (on top)

        # ---- donut + KPIs -------------------------------------------------
        sev_counts = {s: 0 for s in SEVERITIES}
        for r in rows('SELECT severity, COUNT(*) n FROM incidents '
                      f'WHERE {inc_win} GROUP BY severity',
                      inc_win_params):
            if r['severity'] in sev_counts:
                sev_counts[r['severity']] = r['n']
        donut, offset = [], 0.0
        circumference = 439.8  # 2*pi*70
        for sev in SEVERITIES:
            n = sev_counts[sev]
            share = _pct(n, total_inc)
            dash = round(share / 100 * circumference, 1)
            donut.append({'severity': sev, 'n': n, 'pct': share,
                          'color': SEV_COLORS[sev], 'dash': dash,
                          'gap': round(circumference - dash, 1),
                          'offset': round(-offset, 1)})
            offset += dash
        targets_n = sum(1 for h in health if not h['revoked'])
        connected = sum(1 for h in health
                        if not h['revoked'] and h['state'] == 'Connected')
        parse_errors = (counters.get('parse_errors', 0)
                        if counters is not None else None)
        # Real connected-targets sparkline: targets with at least
        # one event per bucket (replaces the old flat-zero line).
        connected_b = [0] * n_buckets
        for r in rows(
                "SELECT CAST((strftime('%s',received_at)-?)/? "
                'AS INTEGER) b, COUNT(DISTINCT target_id) n '
                f'FROM events WHERE {ev_win} GROUP BY b',
                [start_epoch, bucket_s] + ev_win_params):
            if r['b'] is not None and 0 <= r['b'] < n_buckets:
                connected_b[r['b']] = r['n']
        stats = {
            'crit_high_pct': _pct(crit_high_open, open_n),
            'connected_pct': _pct(connected, targets_n),
            'parse_rate_pct': (_pct(parse_errors,
                                    events_all + parse_errors)
                               if parse_errors is not None else None),
            'failed_share_pct': _pct(failed_total, total_ev),
            'synthetic_share_pct': _pct(synthetic_n, total_ev),
            'failed_total': failed_total,
            'spark_events': _spark(total_b),
            'spark_incidents': _spark(inc_b),
            'spark_failed': _spark(failed_b),
            'wave_failed': _spark(failed_b, width=320, height=84),
            'spark_targets': _spark(connected_b),
        }
        kpis = {'events': total_ev, 'events_all': events_all,
                'open_incidents': open_n,
                'active_incidents': active_n,
                'critical_active': critical_active,
                'targets': targets_n,
                'counters': counters}

        # ---- incident risk gauge (separate from visibility) -------------
        # Documented formula: 0.6*highest open risk + 0.4*mean open risk.
        max_risk = queue['max_open_risk'] or 0
        mean_risk = queue['mean_open_risk'] or 0
        risk_score = round(0.6 * max_risk + 0.4 * mean_risk) \
            if active_n else 0
        gauge_arc = 251.3  # pi*80 semicircle
        risk = {'score': risk_score,
                'formula': 'round(0.6 x highest active incident '
                           'risk + 0.4 x mean active incident '
                           'risk); 0 when nothing is active. '
                           'Incident risk only: it says nothing '
                           'about visibility or detection '
                           'health.',
                'level': ('critical' if risk_score >= 80 else
                          'high' if risk_score >= 60 else
                          'medium' if risk_score >= 35 else
                          'low' if risk_score > 0 else 'none'),
                'dash': round(gauge_arc * risk_score / 100, 1),
                'gap': round(gauge_arc * (1 - risk_score / 100), 1),
                'open_n': open_n,
                'max_risk': max_risk,
                'mean_risk': round(mean_risk, 1) if active_n else 0,
                'active_n': active_n}

        # ---- MITRE tactic heatmap (observed in incidents) -----------------
        tactic_counts = {t: 0 for t in TACTICS}
        tactic_synthetic = {t: 0 for t in TACTICS}
        technique_counts = {}
        technique_synthetic = {}
        for r in rows("SELECT mitre, synthetic, COUNT(*) n "
                      "FROM incidents "
                      f"WHERE {inc_win} AND COALESCE(mitre,'')<>'' "
                      'GROUP BY mitre, synthetic', inc_win_params):
            seen_tactics = set()
            for tech in [t.strip() for t in (r['mitre'] or '').split(',')
                         if t.strip()]:
                if r['synthetic']:
                    technique_synthetic[tech] = \
                        technique_synthetic.get(tech, 0) + r['n']
                else:
                    technique_counts[tech] = \
                        technique_counts.get(tech, 0) + r['n']
                tactic = TECHNIQUE_TACTIC.get(tech)
                if tactic and tactic not in seen_tactics:
                    if r['synthetic']:
                        tactic_synthetic[tactic] += r['n']
                    else:
                        tactic_counts[tactic] += r['n']
                    seen_tactics.add(tactic)
        tactic_peak = max(tactic_counts.values()) if tactic_counts else 0
        mitre = [{'tactic': t, 'n': tactic_counts[t],
                  'synthetic_n': tactic_synthetic[t],
                  'pct': _pct(tactic_counts[t], total_inc),
                  'level': (0 if not tactic_counts[t] else
                            min(4, 1 + int(3 * tactic_counts[t]
                                           / tactic_peak)))}
                 for t in TACTICS]
        top_techniques = sorted(technique_counts.items(),
                                key=lambda kv: (-kv[1], kv[0]))[:6]

        # ---- top entities + entity risk -----------------------------------
        def top_list(column, limit=6):
            found = rows(
                f'SELECT {column} name, COUNT(*) n FROM events '
                f"WHERE {ev_win} AND COALESCE({column},'')<>'' "
                f'GROUP BY {column} ORDER BY n DESC, name LIMIT ?',
                ev_win_params + [limit])
            peak = found[0]['n'] if found else 0
            return [{'name': r['name'], 'n': r['n'],
                     'pct': _pct(r['n'], total_ev),
                     'width': round(100 * r['n'] / peak) if peak else 0}
                    for r in found]

        top_ips = top_list('source_ip')
        top_users = top_list('username')
        target_rows = rows(
            'SELECT target_id, COUNT(*) n FROM events '
            f'WHERE {ev_win} GROUP BY target_id '
            'ORDER BY n DESC, target_id LIMIT 6', ev_win_params)
        target_peak = target_rows[0]['n'] if target_rows else 0
        top_targets = [
            {'name': target_names.get(r['target_id'], ''),
             'target_id': r['target_id'], 'n': r['n'],
             'pct': _pct(r['n'], total_ev),
             'width': round(100 * r['n'] / target_peak)
             if target_peak else 0}
            for r in target_rows
            if target_names.get(r['target_id'])]
        entity = {}
        for kind, column in (('user', 'username'), ('ip', 'source_ip')):
            for r in rows(
                    f'SELECT {column} name, COUNT(*) n, '
                    'SUM(risk_score) risk_sum, MAX(risk_score) max_risk '
                    f'FROM incidents WHERE {inc_win} '
                    f"AND COALESCE({column},'')<>'' "
                    f'GROUP BY {column}', inc_win_params):
                entity[(kind, r['name'])] = {
                    'kind': kind, 'name': r['name'], 'n': r['n'],
                    'risk_sum': r['risk_sum'] or 0,
                    'max_risk': r['max_risk'] or 0}
        entity_risk = sorted(entity.values(),
                             key=lambda r: -r['risk_sum'])[:6]
        for row in entity_risk:
            row['mean_risk'] = round(row['risk_sum'] / row['n'], 1)

        # ---- authentication ------------------------------------------------
        # Successes after >=3 earlier failures (same user+target,
        # in window, chronological) as one bounded aggregate.
        saf = one(
            'SELECT COUNT(*) n FROM events e '
            f"WHERE {clause.replace('target_id', 'e.target_id')} "
            "AND e.event_type='login_success' "
            "AND COALESCE(e.username,'')<>'' "
            + ("AND e.received_at>=? " if cutoff_iso else '')
            + 'AND (SELECT COUNT(*) FROM events f '
              'WHERE f.target_id=e.target_id '
              'AND f.username=e.username '
              "AND f.event_type='login_failed' "
              + ("AND f.received_at>=? " if cutoff_iso else '')
              + 'AND (f.received_at<e.received_at OR '
              '(f.received_at=e.received_at AND f.id<e.id)))>=3',
            params + ([cutoff_iso] if cutoff_iso else [])
            + ([cutoff_iso] if cutoff_iso else []))
        distinct = one(
            "SELECT COUNT(DISTINCT CASE WHEN username<>'' "
            'THEN username END) users, '
            "COUNT(DISTINCT CASE WHEN source_ip<>'' "
            'THEN source_ip END) ips FROM events '
            f"WHERE {ev_win} AND event_type='login_failed'",
            ev_win_params)
        auth = {'success': auth_success, 'failed': failed_total,
                'total': auth_success + failed_total,
                'success_pct': _pct(auth_success,
                                    auth_success + failed_total),
                'failed_pct': _pct(failed_total,
                                   auth_success + failed_total),
                'success_after_failures': saf['n'] or 0,
                'distinct_failed_users': distinct['users'] or 0,
                'distinct_failed_ips': distinct['ips'] or 0}

        # ---- incident operations -------------------------------------------
        funnel_counts = {r['status']: r['n'] for r in rows(
            f'SELECT {status_expr} status, COUNT(*) n '
            'FROM incidents '
            f'WHERE {inc_win} GROUP BY status', inc_win_params)}
        funnel = [{'status': st,
                   'label': cases.STATUS_LABELS[st],
                   # Legacy key kept for API consumers.
                   'disposition': st,
                   'n': funnel_counts.get(st, 0),
                   'pct': _pct(funnel_counts.get(st, 0),
                               total_inc)}
                  for st in cases.STATUSES]
        aging_row = one(
            'SELECT '
            "SUM(age>=0 AND age<900) a0, "
            "SUM(age>=900 AND age<3600) a1, "
            "SUM(age>=3600 AND age<86400) a2, SUM(age>=86400) a3 "
            'FROM (SELECT (?-strftime(\'%s\',first_seen)) age '
            f'FROM incidents WHERE {clause} '
            f"AND {status_expr} IN "
            "('NEW','ACKNOWLEDGED','INVESTIGATING') "
            "AND strftime('%s',first_seen) IS NOT NULL)",
            [int(now.timestamp())] + params)
        aging = [{'label': label, 'n': aging_row[key] or 0,
                  'pct': _pct(aging_row[key] or 0, active_n)}
                 for label, key in (('< 15m', 'a0'), ('15m–1h', 'a1'),
                                    ('1h–24h', 'a2'), ('> 24h', 'a3'))]
        oldest_open = _parse_ts(queue['oldest_open'])
        ops = {'funnel': funnel, 'aging': aging,
               'active_n': active_n,
               'mean_risk_window': round(inc_tot['mean_risk'], 1)
               if total_inc and inc_tot['mean_risk'] is not None else 0,
               'oldest_open_age': _age_label(
                   (now - oldest_open).total_seconds())
               if oldest_open else 'none open',
               'synthetic_inc_pct': _pct(
                   inc_tot['synthetic'] or 0, total_inc)}

        # ---- detector hits + database activity ------------------------------
        # Detector hits by rule_id (v4 Phase 4), with verdict
        # counts so a noisy rule is visible where it fires.
        detector_rows = rows(
            "SELECT COALESCE(NULLIF(rule_id,''),'unnamed_rule') "
            'rule_id, MAX(title) title, MAX(method) method, '
            'COUNT(*) n, '
            "SUM(resolution_classification='false_positive') fp, "
            "SUM(resolution_classification="
            "'confirmed_security_incident') confirmed, "
            "SUM(resolution_classification="
            "'benign_true_positive') benign "
            f'FROM incidents WHERE {inc_win} '
            'GROUP BY rule_id ORDER BY n DESC, rule_id LIMIT 7',
            inc_win_params)
        rule_peak = detector_rows[0]['n'] if detector_rows else 0
        detectors = []
        for r in detector_rows:
            decided = (r['fp'] or 0) + (r['confirmed'] or 0)
            detectors.append({
                'rule_id': r['rule_id'], 'title': r['title'],
                'method': r['method'],
                'kind': detection.detection_kind(r['method']),
                'n': r['n'], 'pct': _pct(r['n'], total_inc),
                'width': round(100 * r['n'] / rule_peak)
                if rule_peak else 0,
                'false_positives': r['fp'] or 0,
                'confirmed': r['confirmed'] or 0,
                'benign': r['benign'] or 0,
                'fp_rate': (round(100.0 * (r['fp'] or 0)
                                  / decided, 1)
                            if decided >= 5 else None),
                'fp_note': ('' if decided >= 5 else
                            f'FP share needs 5 decided '
                            f'({decided}/5)')})
        db_types = ('db_login_failed', 'db_grant', 'db_revoke', 'db_drop',
                    'db_alter', 'db_bulk_export', 'db_query',
                    'db_injection_pattern', 'honeytoken_access')
        db_counts = {r['event_type']: r['n'] for r in rows(
            'SELECT event_type, COUNT(*) n FROM events '
            f'WHERE {ev_win} AND event_type IN '
            f"({','.join('?' for _ in db_types)}) "
            'GROUP BY event_type', ev_win_params + list(db_types))}
        db_total = sum(db_counts.values())
        db_peak = max(db_counts.values()) if db_counts else 0
        hot_titles = ('Honeytoken table accessed',
                      'Bulk database export',
                      'Database privilege GRANT',
                      'Database DROP statement',
                      'SQL injection pattern in DB audit event')
        db_panel = {'total': db_total,
                    'share_pct': _pct(db_total, total_ev),
                    'rows': [{'type': t, 'label': t.replace('_', ' '),
                              'n': db_counts.get(t, 0),
                              'pct': _pct(db_counts.get(t, 0), db_total),
                              'width': round(
                                  100 * db_counts.get(t, 0) / db_peak)
                              if db_peak else 0,
                              'hot': t in ('honeytoken_access',
                                           'db_bulk_export', 'db_grant',
                                           'db_drop',
                                           'db_injection_pattern')}
                             for t in db_types if db_counts.get(t)],
                    'hot_incidents': [dict(r) for r in rows(
                        'SELECT id, title FROM incidents '
                        f'WHERE {inc_win} AND title IN '
                        f"({','.join('?' for _ in hot_titles)}) "
                        'ORDER BY first_seen DESC, id DESC LIMIT 5',
                        inc_win_params + list(hot_titles))]}

        # ---- weekday x hour heatmap -----------------------------------------
        modifier = None if heat_tz == 'utc' else heat_tz
        heat = [[0] * 24 for _ in range(7)]
        if modifier:
            heat_rows = rows(
                "SELECT CAST(strftime('%w',datetime(received_at,?)) "
                'AS INTEGER) dow, '
                "CAST(strftime('%H',datetime(received_at,?)) "
                'AS INTEGER) hour, COUNT(*) n FROM events '
                f'WHERE {ev_win} GROUP BY dow, hour',
                [modifier, modifier] + ev_win_params)
        else:
            heat_rows = rows(
                "SELECT CAST(strftime('%w',received_at) AS INTEGER) "
                'dow, '
                "CAST(strftime('%H',received_at) AS INTEGER) hour, "
                f'COUNT(*) n FROM events WHERE {ev_win} '
                'GROUP BY dow, hour', ev_win_params)
        for r in heat_rows:
            if r['dow'] is None or r['hour'] is None:
                continue
            # SQLite %w: Sunday=0; template rows start Monday.
            heat[(r['dow'] + 6) % 7][r['hour']] = r['n']
        heat_peak = max([max(row) for row in heat] + [0])
        heatmap = [{'day': day,
                    'cells': [{'hour': h, 'n': heat[d][h],
                               'level': 0 if not heat[d][h] else
                               min(4, 1 + int(3 * heat[d][h] / heat_peak))}
                              for h in range(24)]}
                   for d, day in enumerate(
                       ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'))]
        distinct_days = one(
            'SELECT COUNT(DISTINCT date(received_at)) n FROM events '
            f'WHERE {ev_win}', ev_win_params)['n'] or 0

        # ---- ingest health + ticker + bars ----------------------------------
        minute_ago = (now - timedelta(minutes=1)).isoformat(
            timespec='seconds')
        ingest_row = one(
            'SELECT MAX(received_at) last_event, '
            'SUM(received_at>=?) per_min FROM events '
            f'WHERE {clause}', [minute_ago] + params)
        last_event = _parse_ts(ingest_row['last_event'])
        ingest = {'events_per_min': ingest_row['per_min'] or 0,
                  'dropped': (counters.get('dropped_events', 0)
                              if counters is not None else None),
                  'parse_errors': parse_errors,
                  'ingested_total': (counters.get('ingested_events', 0)
                                     if counters is not None else None),
                  'last_event_age': _age_label(
                      (now - last_event).total_seconds())
                  if last_event else 'never',
                  'targets': health}
        ticker = [dict(r) for r in rows(
            'SELECT id, title, risk_score, username, source_ip, '
            'synthetic FROM incidents '
            f"WHERE {clause} AND severity='critical' "
            f"AND {status_expr} IN "
            "('NEW','ACKNOWLEDGED','INVESTIGATING') "
            'ORDER BY first_seen DESC, id DESC LIMIT 5', params)]
        bar_rows = rows(
            'SELECT event_type, COUNT(*) n FROM events '
            f'WHERE {ev_win} GROUP BY event_type '
            'ORDER BY n DESC, event_type LIMIT 8', ev_win_params)
        type_peak = bar_rows[0]['n'] if bar_rows else 0
        bars = [{'type': r['event_type'], 'n': r['n'],
                 'pct': _pct(r['n'], total_ev),
                 'height': max(6, round(108 * r['n'] / type_peak))
                 if type_peak else 0,
                 'label': r['event_type'].replace('_', ' ')}
                for r in bar_rows]
        recent = [dict(r) for r in rows(
            'SELECT ts, received_at, source_ip, event_type, '
            'http_status, username, synthetic FROM events '
            f'WHERE {ev_win} '
            'ORDER BY received_at DESC, id DESC LIMIT 12',
            ev_win_params)]

        # ---- OWASP panel: telemetry-aware, evidence states ----
        # A category is only "watched" when at least one catalog
        # rule for it has its required telemetry in scope. With
        # login-only telemetry, web categories read Insufficient
        # Telemetry instead of pretending to be detected.
        # A02/A06 have no log rules at all (not visible in logs);
        # A08 is the sender-reported integrity verdicts.
        availability = catalog.telemetry_availability(c, scope)
        category_counts = {}
        category_states = {}
        for r in rows(
                'SELECT category, owasp_state, COUNT(*) n '
                f'FROM incidents WHERE {inc_win} '
                'GROUP BY category, owasp_state', inc_win_params):
            category_counts[r['category']] = \
                category_counts.get(r['category'], 0) + r['n']
            if r['owasp_state'] in catalog.OWASP_STATES:
                bucket = category_states.setdefault(
                    r['category'], {})
                bucket[r['owasp_state']] = \
                    bucket.get(r['owasp_state'], 0) + r['n']
        owasp_rows = []
        for code in ('A01', 'A02', 'A03', 'A04', 'A05', 'A06',
                     'A07', 'A08', 'A09', 'A10', 'DDoS'):
            label, description = CATEGORY_LABELS[code]
            rules = [e for e in catalog.CATALOG.values()
                     if e['category'] == code]
            watched = [e for e in rules
                       if catalog.rule_telemetry_status(
                           e, availability)['state'] == 'available']
            n = category_counts.get(code, 0)
            if not rules:
                state = 'not visible in logs'
            elif not watched:
                state = 'Insufficient Telemetry'
            elif len(watched) < len(rules):
                state = 'partial telemetry'
            else:
                state = 'watched'
            owasp_rows.append({
                'code': code, 'label': label,
                'description': description, 'state': state,
                'n': n, 'pct': _pct(n, total_inc),
                'width': min(100, n * 20) if n else 0,
                'rules': len(rules), 'watched_rules': len(watched),
                'states': category_states.get(code, {})})
        web_rows = rows(
            'SELECT web_category, COUNT(*) n FROM events '
            f"WHERE {ev_win} AND COALESCE(web_category,'')<>'' "
            'GROUP BY web_category ORDER BY n DESC, web_category',
            ev_win_params)
        owasp = {'rows': owasp_rows,
                 'web_events': sum(r['n'] for r in web_rows),
                 'web_by_category': [(r['web_category'], r['n'])
                                     for r in web_rows]}
        flood_clause = (f"{clause} AND received_at>=? AND "
                        "event_type IN ('http_request','page_view')")
        flood_params = params + [minute_ago]
        flood_tot = one(
            'SELECT COUNT(*) n, '
            "COUNT(DISTINCT CASE WHEN source_ip<>'' "
            'THEN source_ip END) ips '
            f'FROM events WHERE {flood_clause}', flood_params)
        peak_target_rate = one(
            'SELECT MAX(n) m FROM (SELECT COUNT(*) n FROM events '
            f'WHERE {flood_clause} GROUP BY target_id)',
            flood_params)['m'] or 0
        talkers = rows(
            'SELECT source_ip name, COUNT(*) n FROM events '
            f"WHERE {flood_clause} AND COALESCE(source_ip,'')<>'' "
            'GROUP BY source_ip ORDER BY n DESC, source_ip LIMIT 5',
            flood_params)
        peak_ip_rate = talkers[0]['n'] if talkers else 0
        flood_base = analytics.flood_baseline(c, scope, now=now)
        adaptive_threshold = flood_base['adaptive_threshold']
        flood_state = ('flood' if peak_target_rate
                       >= adaptive_threshold
                       or peak_ip_rate >= detection.FLOOD_IP_PER_MIN
                       else 'elevated' if peak_target_rate
                       >= adaptive_threshold // 2
                       else 'normal')
        flood = {
            'state': flood_state,
            'rate_per_min': flood_tot['n'] or 0,
            'peak_target_rate': peak_target_rate,
            'peak_ip_rate': peak_ip_rate,
            'target_threshold': detection.FLOOD_TARGET_PER_MIN,
            'adaptive_threshold': adaptive_threshold,
            'baseline_per_min': flood_base['baseline_per_min'],
            'baseline_note': flood_base['note'],
            'ip_threshold': detection.FLOOD_IP_PER_MIN,
            'distinct_ips': flood_tot['ips'] or 0,
            'top_talkers': [{'name': r['name'], 'n': r['n'],
                             'pct': _pct(r['n'], flood_tot['n'] or 0),
                             'width': round(100 * r['n'] / peak_ip_rate)
                             if peak_ip_rate else 0}
                            for r in talkers],
            'incidents_window': category_counts.get('DDoS', 0),
        }

        # ---- monitored services panel -------------------------------------
        # Health is honest: NO_LOG_SOURCE until a connector actually
        # sends events for that service; Connected/LOST by last event.
        asset_rows = cases.list_assets(c, scope)
        unconfirmed_by_service = {}
        for asset in asset_rows:
            if not asset['confirmed']:
                unconfirmed_by_service[asset['service']] = \
                    unconfirmed_by_service.get(asset['service'], 0) + 1
        svc_ev = {r['service']: r['n'] for r in rows(
            'SELECT service, COUNT(*) n FROM events '
            f'WHERE {ev_win} GROUP BY service', ev_win_params)}
        svc_inc = {r['service']: r for r in rows(
            'SELECT service, COUNT(*) n, '
            f"SUM({status_expr} IN "
            "('NEW','ACKNOWLEDGED','INVESTIGATING')) open_n "
            f'FROM incidents WHERE {inc_win} GROUP BY service',
            inc_win_params)}
        svc_last = {r['service']: r['m'] for r in rows(
            'SELECT service, MAX(received_at) m FROM events '
            f'WHERE {clause} GROUP BY service', params)}
        service_rows = []
        for key, (label, description) in services.SERVICES.items():
            last = _parse_ts(svc_last.get(key))
            if last is None:
                state = 'NO_LOG_SOURCE'
            elif (now - last).total_seconds() <= 120:
                state = 'Connected'
            else:
                state = 'LOST'
            inc_row = svc_inc.get(key)
            service_rows.append({
                'key': key, 'label': label,
                'description': description, 'state': state,
                'events': svc_ev.get(key, 0),
                'events_pct': _pct(svc_ev.get(key, 0), total_ev),
                'incidents': inc_row['n'] if inc_row else 0,
                'incidents_pct': _pct(
                    inc_row['n'] if inc_row else 0, total_inc),
                'open_incidents': (inc_row['open_n'] or 0)
                if inc_row else 0,
                'last_event_age': _age_label(
                    (now - last).total_seconds()) if last else 'never',
                'unconfirmed_assets': unconfirmed_by_service.get(
                    key, 0),
                'width': min(100, svc_ev.get(key, 0))
                if svc_ev.get(key) else 0})
        services_panel = {'rows': service_rows,
                          'connected': sum(
                              1 for r in service_rows
                              if r['state'] == 'Connected'),
                          'unconfirmed_assets': sum(
                              unconfirmed_by_service.values()),
                          'total': len(service_rows)}

        # ---- AI anomaly panel (honest state, never faked) ------------------
        ai_status, ai_error = None, None
        try:
            ai_status = ai_anomaly.model_status(app.config['AI_MODEL_PATH'])
        except Exception as exc:
            ai_error = str(exc)
        ai_row = one(
            'SELECT COUNT(*) n, '
            f"SUM({status_expr} IN "
            "('NEW','ACKNOWLEDGED','INVESTIGATING')) open_n "
            f"FROM incidents WHERE {inc_win} AND method='ai_anomaly'",
            inc_win_params)
        ai_panel = {
            'trained': ai_status is not None,
            'sklearn_available': ai_anomaly.sklearn_available(),
            'error': ai_error,
            'status': ai_status,
            'health': training.model_health(
                c, ai_status, scope=scope, now=now),
            'rule_mode': detection.rule_mode(c, 'ai_anomaly'),
            'rule_state': detection.rule_state_label(
                detection.rule_mode(c, 'ai_anomaly')),
            'incidents_window': ai_row['n'] or 0,
            'incidents_pct': _pct(ai_row['n'] or 0, total_inc),
            'open': ai_row['open_n'] or 0,
        }

        # ---- security visibility + detection health -----------------------
        # Blindness must never read as safety: with no (or stale)
        # telemetry the headline is an explicit insufficient-
        # visibility state, separate from incident risk.
        last_age_s = ((now - last_event).total_seconds()
                      if last_event else None)
        stale_after_s = 15 * 60
        if targets_n == 0:
            visibility = {
                'state': 'insufficient',
                'label': 'Insufficient Security Visibility',
                'detail': 'No monitored targets are registered in '
                          'your scope, so there is no telemetry to '
                          'judge safety from. A risk score of 0 here '
                          'means "not watching", not "safe".'}
        elif last_event is None:
            visibility = {
                'state': 'insufficient',
                'label': 'Insufficient Security Visibility',
                'detail': 'Targets are registered but no events '
                          'have ever arrived. Check the connector; '
                          'until telemetry flows, absence of '
                          'incidents proves nothing.'}
        elif last_age_s > stale_after_s and connected == 0:
            visibility = {
                'state': 'insufficient',
                'label': 'Insufficient Security Visibility',
                'detail': f'No target has sent an event in the '
                          f'last {stale_after_s // 60} minutes '
                          f'(last event {ingest["last_event_age"]}). '
                          'Telemetry may be down; treat the quiet '
                          'as blindness, not safety.'}
        elif connected < targets_n:
            visibility = {
                'state': 'partial',
                'label': 'Partial Security Visibility',
                'detail': f'{connected} of {targets_n} target(s) '
                          'sent an event in the last 2 minutes. '
                          'Silent targets are not covered right now.'}
        else:
            visibility = {
                'state': 'good',
                'label': 'Security Visibility: Good',
                'detail': f'All {targets_n} target(s) sent an event '
                          'in the last 2 minutes.'}
        visibility.update({
            'targets': targets_n, 'connected': connected,
            'connected_pct': stats['connected_pct'],
            'last_event_age': ingest['last_event_age'],
            'events_per_min': ingest['events_per_min'],
            'services_connected': services_panel['connected'],
            'services_total': services_panel['total'],
            'score': analytics.visibility_score(
                targets_n, connected, last_age_s),
            'formula': 'round(100 x (0.7 x connected targets / '
                       'targets + 0.3 x recency)); recency 1.0 '
                       'if newest event <= 2 min, 0.5 if '
                       '<= 15 min, else 0. No targets or no '
                       'events ever: 0 and insufficient.',
            'factors': [
                f"{connected}/{targets_n} target(s) connected "
                '(event in last 2 minutes)',
                f"newest event {ingest['last_event_age']}",
                f"{services_panel['connected']}/"
                f"{services_panel['total']} generic services "
                'connected (shown, not in the score)'],
        })
        # Detection health: are the detectors themselves alive?
        try:
            rule_rows = detection.list_rules(
                c, scope=scope, availability=availability)
        except Exception:
            rule_rows = []
        enforce_rules = sum(1 for r in rule_rows
                            if r.get('mode') == 'enforce')
        monitor_rules = sum(1 for r in rule_rows
                            if r.get('mode') == 'monitor')
        disabled_rules = sum(1 for r in rule_rows
                             if r.get('mode') == 'disabled')
        blind_rules = sum(
            1 for r in rule_rows
            if r.get('mode') == 'enforce'
            and r.get('telemetry_state') == 'insufficient')
        enforce_with_telemetry = sum(
            1 for r in rule_rows
            if r.get('mode') == 'enforce'
            and r.get('telemetry_state') != 'insufficient')
        monitor_with_telemetry = sum(
            1 for r in rule_rows
            if r.get('mode') == 'monitor'
            and r.get('telemetry_state') != 'insufficient')
        detection_health = {
            'score': analytics.detection_health_score(
                len(rule_rows), enforce_with_telemetry,
                monitor_with_telemetry, ai_error=bool(ai_error)),
            'formula': 'round(100 x (enabled rules with '
                       'telemetry + 0.5 x monitor rules with '
                       'telemetry) / total rules); disabled and '
                       'blind rules earn nothing; a refused AI '
                       'artifact caps the score at 50.',
            'factors': [
                f'{enforce_with_telemetry} enabled rule(s) with '
                'telemetry',
                f'{monitor_with_telemetry} monitor rule(s) with '
                'telemetry (half weight)',
                f'{blind_rules} enabled but blind '
                '(Insufficient Telemetry)',
                f'{disabled_rules} disabled rule(s)',
                'AI model ' + ('refused (score capped at 50)'
                               if ai_error else
                               'trained' if ai_panel['trained']
                               else 'not trained')],
            'rules_enforce_with_telemetry':
                enforce_with_telemetry,
            'rules_monitor_with_telemetry':
                monitor_with_telemetry,
            'rules_total': len(rule_rows),
            'rules_enforce': enforce_rules,
            'rules_monitor': monitor_rules,
            'rules_disabled': disabled_rules,
            'rules_insufficient_telemetry': blind_rules,
            'ai_trained': ai_panel['trained'],
            'ai_error': ai_error,
            'ai_open': ai_panel['open'],
            'state': ('degraded' if ai_error else
                      'monitor-only' if rule_rows
                      and enforce_rules == 0 else 'active'),
            'label': ('Detection degraded' if ai_error else
                      'Detection in monitor mode only'
                      if rule_rows and enforce_rules == 0 else
                      'Detection active'),
        }

        posture = analytics.overall_posture(
            risk_score, visibility['state'], visibility['score'],
            detection_health['score'])
        posture['factors'] = [
            f"incident risk {risk_score}/100",
            f"security visibility {visibility['score']}/100 "
            f"({visibility['label']})",
            f"detection health {detection_health['score']}/100 "
            f"({detection_health['label']})"]
        return {'window': window, 'window_label': window_label,
                'scope_admin': scope is None,
                'scope_targets': (None if scope is None
                                  else len(scope)),
                'generated_at': now.isoformat(timespec='seconds'),
                'heat_tz': heat_tz,
                'kpis': kpis, 'stats': stats, 'chart': chart,
                'sev_trend': sev_trend, 'donut': donut,
                'donut_total': total_inc, 'bars': bars, 'recent': recent,
                'health': health, 'risk': risk, 'mitre': mitre,
                'top_techniques': top_techniques, 'top_ips': top_ips,
                'top_users': top_users, 'top_targets': top_targets,
                'entity_risk': entity_risk, 'auth': auth, 'ops': ops,
                'detectors': detectors, 'db_panel': db_panel,
                'heatmap': heatmap, 'distinct_days': distinct_days,
                'ingest': ingest, 'ticker': ticker, 'owasp': owasp,
                'ai': ai_panel, 'cases': cases.metrics(c, scope,
                                                       now=now),
                'flood': flood, 'services': services_panel,
                'visibility': visibility,
                'detection_health': detection_health,
                'posture': posture}

    def _heat_tz():
        # 'utc' (default) or a fixed offset like '+02:00' for the
        # activity heatmap; anything else falls back to UTC.
        raw = (request.args.get('heat_tz') or 'utc').strip()
        if raw == 'utc':
            return 'utc'
        match = re.fullmatch(r'([+-])(\d{2}):(\d{2})', raw)
        if match and int(match.group(2)) <= 14 \
                and int(match.group(3)) < 60:
            return raw
        return 'utc'

    @app.route('/')
    @login_required
    def index():
        window = request.args.get('window', '24h')
        if window not in WINDOWS:
            window = '24h'
        soc = _soc_stats(conn(), window, _scope(),
                         heat_tz=_heat_tz())
        # Phase 5 leaderboard: decayed entity risk, scoped, with
        # shadow (monitor-mode) points shown separately.
        soc['risk_entities'] = risk.top_risky_entities(
            conn(), _scope())
        return render_template(
            'index.html', soc=soc, window=window,
            refresh_seconds=app.config['OVERVIEW_REFRESH_SECONDS'],
            windows=('15m', '1h', '24h', 'all'),
            **{k: soc[k] for k in (
                'kpis', 'recent', 'health', 'chart',
                'stats', 'donut', 'donut_total', 'bars')})

    @app.route('/api/stats')
    @login_required
    def api_stats():
        window = request.args.get('window', '24h')
        if window not in WINDOWS:
            window = '24h'
        soc = _soc_stats(conn(), window, _scope(),
                         heat_tz=_heat_tz())
        return {'window': window, 'window_label': soc['window_label'],
                'risk_entities': risk.top_risky_entities(
                    conn(), _scope()),
                'generated_at': soc['generated_at'],
                'events': soc['kpis']['events'],
                'events_all': soc['kpis']['events_all'],
                'open_incidents': soc['kpis']['open_incidents'],
                'active_incidents': soc['kpis']['active_incidents'],
                'critical_active': soc['kpis']['critical_active'],
                'visibility': soc['visibility'],
                'detection_health': soc['detection_health'],
                'posture': soc['posture'],
                'chart_previous_total':
                    soc['chart']['previous_total'],
                'incidents_window': soc['donut_total'],
                'targets': soc['kpis']['targets'],
                'risk': soc['risk'], 'auth': soc['auth'],
                'funnel': soc['ops']['funnel'],
                'mitre': soc['mitre'],
                'top_ips': soc['top_ips'], 'top_users': soc['top_users'],
                'detectors': soc['detectors'],
                'ingest': {k: v for k, v in soc['ingest'].items()
                           if k != 'targets'},
                'synthetic_share_pct': soc['stats']['synthetic_share_pct'],
                'owasp': soc['owasp'], 'flood': soc['flood'],
                'cases': soc['cases'], 'ai': soc['ai'],
                'services': soc['services']}

    @app.route('/incidents')
    @login_required
    def incidents():
        c = conn()
        filters = {k: request.args.get(k, '').strip()
                   for k in ('username', 'source_ip', 'severity',
                             'target_id', 'q', 'category', 'service',
                             'disposition', 'status', 'mitre')}
        filters['q'] = filters['q'][:512]
        page = max(1, request.args.get('page', 1, type=int))
        per_page = 20
        scope_clause, scope_params = scopemod.clause('i.target_id',
                                                     _scope(c))
        clauses, params = [scope_clause], list(scope_params)
        # Phase 6 mini query syntax (user:alice severity:>=high
        # after:-24h) compiles to parameterized SQL; plain text
        # keeps the old free-text search. A query error runs
        # nothing (no partial execution) and says why.
        query_error = ''
        if filters['q']:
            if entities.is_query_syntax(filters['q']):
                try:
                    q_clauses, q_params = entities.compile_filters(
                        entities.parse_query(filters['q'],
                                             'incidents'),
                        'incidents')
                    clauses += q_clauses
                    params += q_params
                except entities.QueryError as exc:
                    query_error = str(exc)
            else:
                clause, bound = entities.plain_text_clause(
                    'incidents', filters['q'])
                clauses.append(clause)
                params += bound
        if filters['username']:
            clause, bound = entities.contains_clause(
                'i.username', filters['username'])
            clauses.append(clause)
            params += bound
        if filters['source_ip']:
            clauses.append('i.source_ip=?')
            params.append(filters['source_ip'])
        if filters['severity']:
            clauses.append('i.severity=?')
            params.append(filters['severity'])
        if filters['target_id'].isdigit():
            clauses.append('i.target_id=?')
            params.append(int(filters['target_id']))
        if filters['category'] in ('A01', 'A02', 'A03', 'A04', 'A05',
                                    'A06', 'A07', 'A08', 'A09', 'A10',
                                    'DDoS'):
            clauses.append('i.category=?')
            params.append(filters['category'])
        if filters['service'] in services.SERVICES:
            clauses.append('i.service=?')
            params.append(filters['service'])
        if filters['disposition'] in ('OPEN', 'INVESTIGATING',
                                      'CONTAINED',
                                      'FALSE_POSITIVE'):
            clauses.append('i.disposition=?')
            params.append(filters['disposition'])
        if filters['status'] in cases.STATUSES:
            clauses.append(f"{cases.status_sql('i.')} = ?")
            params.append(filters['status'])
        if re.fullmatch(r'T\d{4}(\.\d{3})?', filters['mitre']):
            # Technique drill-down: mitre is a comma list, so match
            # the technique as a whole list element.
            clauses.append(
                "(',' || REPLACE(COALESCE(i.mitre,''),' ','') "
                "|| ',') LIKE ?")
            params.append(f"%,{filters['mitre']},%")
        where = 'WHERE ' + ' AND '.join(clauses)
        # Keyset pagination (v4 Phase 5): cursor = last id of the
        # previous page; trail carries earlier cursors for prev.
        # Old ?page=N URLs still work via a one-off OFFSET fallback.
        cursor = request.args.get('cursor', '', type=str)
        trail = request.args.get('trail', '', type=str)[:512]
        next_cursor = prev_cursor = prev_trail = ''
        has_next = False
        if query_error:
            total, rows = 0, []
        else:
            total = c.execute(
                f'SELECT COUNT(*) n FROM incidents i '
                f'LEFT JOIN targets t ON t.id=i.target_id {where}',
                params).fetchone()['n']
            if cursor.isdigit():
                page_where = where + ' AND i.id<?'
                page_params = params + [int(cursor)]
                offset = 0
            else:
                page_where, page_params = where, params
                offset = (page - 1) * per_page
            rows = [dict(r) for r in c.execute(
                f"""SELECT i.*, t.name AS target_name,
                    u.username AS assignee_name FROM incidents i
                    LEFT JOIN targets t ON t.id=i.target_id
                    LEFT JOIN users u ON u.id=i.assignee_id
                    {page_where}
                    ORDER BY i.id DESC LIMIT ? OFFSET ?""",
                page_params + [per_page + 1, offset])]
            has_next = len(rows) > per_page
            rows = rows[:per_page]
            if rows and has_next:
                next_cursor = str(rows[-1]['id'])
            if page > 1:
                parts = [t for t in trail.split(',') if t]
                prev_cursor = parts[-1] if parts else ''
                prev_trail = ','.join(parts[:-1])
            for row in rows:
                row['sla'] = cases.sla_state(row)
                row['priority'] = row.get('priority') or \
                    cases.priority_for_severity(row['severity'])
        t_clause, t_params = scopemod.clause('id', _scope(c))
        targets = c.execute(
            f'SELECT id,name FROM targets WHERE {t_clause} '
            'ORDER BY name', t_params).fetchall()
        try:
            current_query = entities.page_query(
                'incidents', filters, filters['q'])
        except entities.QueryError:
            current_query = filters['q']
        return render_template(
            'incidents.html', rows=rows, filters=filters,
            page=page, total=total, per_page=per_page,
            cursor=cursor, trail=trail, next_cursor=next_cursor,
            prev_cursor=prev_cursor, prev_trail=prev_trail,
            has_next=has_next,
            targets=targets, query_error=query_error,
            saved_searches=entities.list_saved_searches(
                c, g.user, _scope(c), kind='incidents'),
            current_query=current_query)

    @app.route('/events')
    @login_required
    def events():
        """Live-events search/filter, server-side and paginated."""
        c = conn()
        filters = {k: request.args.get(k, '').strip()[:128]
                   for k in ('username', 'source_ip', 'event_type',
                             'target_id', 'since', 'until',
                             'web_category', 'service')}
        filters['q'] = request.args.get('q', '').strip()[:512]
        page = max(1, request.args.get('page', 1, type=int))
        per_page = 25
        scope_clause, scope_params = scopemod.clause('e.target_id',
                                                     _scope(c))
        clauses, params = [scope_clause], list(scope_params)
        # Phase 6 search box: mini query syntax or plain text,
        # same rules as incidents (error = nothing runs).
        query_error = ''
        if filters['q']:
            if entities.is_query_syntax(filters['q']):
                try:
                    q_clauses, q_params = entities.compile_filters(
                        entities.parse_query(filters['q'], 'events'),
                        'events')
                    clauses += q_clauses
                    params += q_params
                except entities.QueryError as exc:
                    query_error = str(exc)
            else:
                clause, bound = entities.plain_text_clause(
                    'events', filters['q'])
                clauses.append(clause)
                params += bound
        if filters['username']:
            clause, bound = entities.contains_clause(
                'e.username', filters['username'])
            clauses.append(clause)
            params += bound
        if filters['source_ip']:
            clauses.append('e.source_ip=?')
            params.append(filters['source_ip'])
        if filters['event_type'] in EVENT_TYPES:
            clauses.append('e.event_type=?')
            params.append(filters['event_type'])
        if filters['target_id'].isdigit():
            clauses.append('e.target_id=?')
            params.append(int(filters['target_id']))
        if filters['web_category'] in ('sqli', 'xss', 'cmdi', 'xxe',
                                        'traversal', 'ssrf',
                                        'open_redirect', 'scanner'):
            clauses.append('e.web_category=?')
            params.append(filters['web_category'])
        if filters['service'] in services.SERVICES:
            clauses.append('e.service=?')
            params.append(filters['service'])
        if filters['since']:
            clauses.append('e.received_at>=?')
            params.append(filters['since'])
        if filters['until']:
            clauses.append('e.received_at<=?')
            params.append(filters['until'])
        where = 'WHERE ' + ' AND '.join(clauses)
        # Keyset pagination on (received_at, id); see incidents.
        cursor = request.args.get('cursor', '', type=str)[:128]
        trail = request.args.get('trail', '', type=str)[:1024]
        next_cursor = prev_cursor = prev_trail = ''
        has_next = False
        if query_error:
            total, rows = 0, []
        else:
            total = c.execute(
                f'SELECT COUNT(*) n FROM events e '
                f'LEFT JOIN targets t ON t.id=e.target_id {where}',
                params).fetchone()['n']
            page_where, page_params = where, list(params)
            offset = (page - 1) * per_page
            if '|' in cursor:
                cur_ts, _sep, cur_id = cursor.rpartition('|')
                if cur_id.isdigit() and cur_ts:
                    page_where = (where + ' AND (e.received_at<? '
                                  'OR (e.received_at=? AND e.id<?))')
                    page_params = params + [cur_ts, cur_ts,
                                            int(cur_id)]
                    offset = 0
            rows = c.execute(
                f"""SELECT e.*, t.name AS target_name FROM events e
                    LEFT JOIN targets t ON t.id=e.target_id
                    {page_where}
                    ORDER BY e.received_at DESC, e.id DESC
                    LIMIT ? OFFSET ?""",
                page_params + [per_page + 1, offset]).fetchall()
            has_next = len(rows) > per_page
            rows = rows[:per_page]
            if rows and has_next:
                next_cursor = (f"{rows[-1]['received_at']}|"
                               f"{rows[-1]['id']}")
            if page > 1:
                parts = [t for t in trail.split(',') if t]
                prev_cursor = parts[-1] if parts else ''
                prev_trail = ','.join(parts[:-1])
        t_clause, t_params = scopemod.clause('id', _scope(c))
        targets = c.execute(
            f'SELECT id,name FROM targets WHERE {t_clause} '
            'ORDER BY name', t_params).fetchall()
        try:
            current_query = entities.page_query(
                'events', filters, filters['q'])
        except entities.QueryError:
            current_query = filters['q']
        return render_template(
            'events.html', rows=rows, filters=filters,
            page=page, total=total, per_page=per_page,
            cursor=cursor, trail=trail, next_cursor=next_cursor,
            prev_cursor=prev_cursor, prev_trail=prev_trail,
            has_next=has_next,
            targets=targets, event_types=sorted(EVENT_TYPES),
            query_error=query_error,
            saved_searches=entities.list_saved_searches(
                c, g.user, _scope(c), kind='events'),
            current_query=current_query)

    # --------------------------------- entity pages + saved searches
    # Phase 6: one page per user/IP/service entity, scoped like
    # every other data read. An entity with no data in the
    # viewer's scope renders the same honest empty state as a
    # nonexistent entity (200, no existence oracle across scopes;
    # see DECISIONS). Field values pivot into pre-filtered
    # Events/Incidents views via the mini query syntax.
    def _entity_page(entity_type, key):
        c = conn()
        scope = _scope(c)
        key = (key or '').strip()[:128]
        summary = entities.entity_summary(c, scope, entity_type,
                                          key)
        timeline_items, next_cursor = [], None
        peer_map = {}
        cursor_error = ''
        if summary['has_data']:
            try:
                timeline_items, next_cursor = entities.timeline(
                    c, scope, entity_type, key,
                    cursor=request.args.get('cursor') or None)
            except entities.QueryError as exc:
                cursor_error = str(exc)
            peer_map = entities.peers(c, scope, entity_type, key)
        return render_template(
            'entity.html', summary=summary,
            timeline_items=timeline_items,
            next_cursor=next_cursor, peers=peer_map,
            cursor_error=cursor_error)

    @app.route('/entities/user/<path:key>')
    @login_required
    def entity_user(key):
        return _entity_page('user', key)

    @app.route('/entities/ip/<path:key>')
    @login_required
    def entity_ip(key):
        return _entity_page('ip', key)

    @app.route('/entities/service/<path:key>')
    @login_required
    def entity_service(key):
        return _entity_page('service', key)

    # --------------------------------- grouped-nav landing pages (v4)
    # Monitor / Investigate / Detect / Manage / System groups in
    # the sidebar map onto these plus the existing pages; URLs of
    # existing pages are unchanged. Every read below is scoped
    # exactly like the Overview aggregates.
    @app.route('/entities')
    @login_required
    def entities_index():
        c = conn()
        scope = _scope(c)
        entity_type = request.args.get('type', '').strip()
        key = request.args.get('key', '').strip()[:128]
        if entity_type in ('user', 'ip', 'service') and key:
            return redirect(url_for(f'entity_{entity_type}', key=key))
        clause, params = scopemod.clause('target_id', scope)
        clause += (' AND COALESCE(target_id,-1) NOT IN '
                   '(SELECT id FROM targets WHERE is_selftest=1)')

        def top(column):
            return [dict(r) for r in c.execute(
                f'SELECT {column} name, COUNT(*) n FROM events '
                f"WHERE {clause} AND COALESCE({column},'')<>'' "
                f'GROUP BY {column} ORDER BY n DESC, name LIMIT 10',
                params)]

        return render_template(
            'entities.html',
            risk_entities=risk.top_risky_entities(c, scope),
            top_users=top('username'), top_ips=top('source_ip'),
            service_options=[(k, v[0]) for k, v in
                             services.SERVICES.items()])

    @app.route('/cases')
    @login_required
    def cases_page():
        c = conn()
        scope = _scope(c)
        clause, params = scopemod.clause('i.target_id', scope)
        rows = [dict(r) for r in c.execute(
            'SELECT i.id, i.title, i.severity, i.priority, '
            'i.disposition, i.status, i.category, i.owasp_state, '
            'i.risk_score, i.username, i.source_ip, '
            'i.first_seen, i.synthetic, i.assignee_id, '
            't.name AS target_name, u.username AS assignee_name, '
            'i.sla_ack_due, i.sla_resolve_due, i.acked_at, '
            'i.resolved_at FROM incidents i '
            'LEFT JOIN targets t ON t.id=i.target_id '
            'LEFT JOIN users u ON u.id=i.assignee_id '
            f'WHERE {clause} '
            'AND COALESCE(i.target_id,-1) NOT IN '
            '(SELECT id FROM targets WHERE is_selftest=1) '
            f"AND {cases.status_sql('i.')} IN "
            "('NEW','ACKNOWLEDGED','INVESTIGATING') "
            'ORDER BY CASE i.priority '
            "WHEN 'P1' THEN 0 WHEN 'P2' THEN 1 "
            "WHEN 'P3' THEN 2 ELSE 3 END, i.first_seen, i.id "
            'LIMIT 50', params)]
        for row in rows:
            row['sla'] = cases.sla_state(row)
            row['priority'] = row.get('priority') or \
                cases.priority_for_severity(row['severity'])
        return render_template(
            'cases.html', cases=rows,
            metrics=cases.metrics(c, scope))

    @app.route('/threat-intelligence')
    @login_required
    def threat_intelligence_page():
        c = conn()
        scope = _scope(c)
        clause, params = scopemod.clause('target_id', scope)
        clause += (' AND COALESCE(target_id,-1) NOT IN '
                   '(SELECT id FROM targets WHERE is_selftest=1)')
        since = (datetime.now(timezone.utc)
                 - timedelta(days=7)).isoformat(timespec='seconds')
        techniques = {}
        synthetic_techniques = {}
        for r in c.execute(
                'SELECT mitre, synthetic, COUNT(*) n FROM incidents '
                f"WHERE {clause} AND first_seen>=? "
                "AND COALESCE(mitre,'')<>'' "
                'GROUP BY mitre, synthetic',
                params + [since]):
            bucket = synthetic_techniques if r['synthetic'] \
                else techniques
            for tech in [t.strip() for t in r['mitre'].split(',')
                         if t.strip()]:
                bucket[tech] = bucket.get(tech, 0) + r['n']
        web_patterns = [dict(r) for r in c.execute(
            'SELECT web_category, COUNT(*) n FROM events '
            f"WHERE {clause} AND received_at>=? "
            "AND COALESCE(web_category,'')<>'' "
            'GROUP BY web_category ORDER BY n DESC, web_category',
            params + [since])]
        categories = [dict(r) for r in c.execute(
            'SELECT category, COUNT(*) n FROM incidents '
            f"WHERE {clause} AND first_seen>=? "
            "AND COALESCE(category,'')<>'' "
            'GROUP BY category ORDER BY n DESC, category',
            params + [since])]
        try:
            enrich_status = enrich.status(c)
        except Exception:
            enrich_status = {'available': False, 'stale': False,
                             'reputation_external': False}
        reputation = None
        if scope is None:
            # Global cache counters are Admin-only, like the
            # global ingest counters (DECISIONS #13).
            try:
                row = c.execute(
                    'SELECT COUNT(*) n, '
                    'SUM(COALESCE(score,0)>0) positive '
                    'FROM ip_reputation').fetchone()
                reputation = {'cached': row['n'] or 0,
                              'positive': row['positive'] or 0}
            except Exception:
                reputation = {'cached': 0, 'positive': 0}
        return render_template(
            'threat_intelligence.html',
            techniques=sorted(techniques.items(),
                              key=lambda kv: (-kv[1], kv[0]))[:15],
            synthetic_techniques=sorted(
                synthetic_techniques.items(),
                key=lambda kv: (-kv[1], kv[0]))[:15],
            web_patterns=web_patterns, categories=categories,
            enrich_available=enrich_status.get('available'),
            enrich_stale=enrich_status.get('stale'),
            reputation_external=enrich_status.get(
                'reputation_external'),
            reputation=reputation)

    @app.route('/mitre')
    @login_required
    def mitre_page():
        window = request.args.get('window', '24h')
        if window not in WINDOWS:
            window = '24h'
        soc = _soc_stats(conn(), window, _scope())
        return render_template(
            'mitre.html', soc=soc, window=window,
            coverage=catalog.mitre_coverage(conn(), _scope()),
            windows=('15m', '1h', '24h', 'all'))

    @app.route('/data-sources')
    @login_required
    def data_sources_page():
        soc = _soc_stats(conn(), '24h', _scope())
        return render_template('data_sources.html', soc=soc)

    def _saved_redirect(kind):
        return redirect(url_for(
            'events' if kind == 'events' else 'incidents'))

    @app.route('/saved-searches', methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    def saved_search_create():
        c = conn()
        kind = request.form.get('kind', 'events')
        try:
            entities.create_saved_search(
                c, g.user, _scope(c),
                request.form.get('name', ''), kind,
                request.form.get('query', ''),
                shared=request.form.get('shared') == 'yes')
            c.commit()
            flash('Saved search stored. It always runs under '
                  'your own target scope; sharing never widens '
                  'what anyone can see.')
        except entities.QueryError as exc:
            c.rollback()
            flash(f'Saved search not stored: {exc}')
        return _saved_redirect(kind)

    @app.route('/saved-searches/<int:search_id>/edit',
               methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    def saved_search_edit(search_id):
        c = conn()
        saved = entities.get_saved_search(c, search_id, g.user,
                                          _scope(c))
        if saved is None:
            abort(404)
        if not saved['is_owner']:
            abort(403)  # visible shared search: owner-only edit
        kind = request.form.get('kind', saved['kind'])
        try:
            entities.update_saved_search(
                c, g.user, _scope(c), search_id,
                request.form.get('name', ''), kind,
                request.form.get('query', ''),
                shared=request.form.get('shared') == 'yes')
            c.commit()
            flash('Saved search updated.')
        except entities.QueryError as exc:
            c.rollback()
            flash(f'Saved search not updated: {exc}')
        return _saved_redirect(kind)

    @app.route('/saved-searches/<int:search_id>/delete',
               methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    def saved_search_delete(search_id):
        c = conn()
        saved = entities.get_saved_search(c, search_id, g.user,
                                          _scope(c))
        if saved is None:
            abort(404)
        if not saved['is_owner']:
            abort(403)
        entities.delete_saved_search(c, g.user, search_id)
        c.commit()
        flash('Saved search deleted.')
        return _saved_redirect(saved['kind'])

    @app.route('/saved-searches/<int:search_id>/run')
    @login_required
    def saved_search_run(search_id):
        c = conn()
        saved = entities.get_saved_search(c, search_id, g.user,
                                          _scope(c))
        if saved is None:
            abort(404)
        # Runs through the normal search box, so the viewer's
        # scope clause applies exactly as for a typed query.
        return redirect(url_for(
            'events' if saved['kind'] == 'events' else 'incidents',
            q=saved['query']))

    @app.route('/incidents/<int:incident_id>')
    @login_required
    def incident_detail(incident_id):
        c = conn()
        incident = c.execute(
            """SELECT i.*, t.name AS target_name FROM incidents i
               LEFT JOIN targets t ON t.id=i.target_id WHERE i.id=?""",
            (incident_id,)).fetchone()
        if incident is None or not scopemod.can_see(
                _scope(c), incident['target_id']):
            abort(404)
        ev_clause, ev_params = scopemod.clause('e.target_id',
                                               _scope(c))
        timeline = c.execute(
            f"""SELECT e.* FROM events e JOIN incident_events ie
               ON ie.event_id=e.id WHERE ie.incident_id=?
               AND {ev_clause} ORDER BY e.ts""",
            [incident_id] + ev_params).fetchall()
        history = [dict(r) for r in c.execute(
            'SELECT * FROM triage_history WHERE incident_id=? '
            'ORDER BY id DESC', (incident_id,))]
        for row in history:
            if row['analyst'] == 'system':
                row['notes'] = detection.present_text(row['notes'])
        assignee_name = None
        if incident['assignee_id']:
            row = c.execute('SELECT username FROM users WHERE id=?',
                            (incident['assignee_id'],)).fetchone()
            assignee_name = row['username'] if row else None
        return render_template(
            'incident_detail.html', incident=incident, timeline=timeline,
            history=history,
            # Phase 7 case panel: priority/assignee/SLA, notes,
            # links + same-entity suggestions, evidence snapshot
            # (or labelled current evidence), merged timeline.
            case_sla=cases.sla_state(incident),
            case_priority=incident['priority'] or
            cases.priority_for_severity(incident['severity']),
            assignee_name=assignee_name,
            assignable=cases.assignable_users(
                c, incident['target_id']),
            notes=cases.list_notes(c, incident_id),
            linked=cases.linked_incidents(c, incident_id,
                                          _scope(c)),
            link_suggestions=cases.link_suggestions(
                c, incident, _scope(c)),
            evidence=cases.evidence_view(c, incident),
            case_timeline=cases.incident_timeline(c, incident_id),
            incident_status=cases.incident_status(incident),
            allowed_transitions=cases.TRANSITIONS.get(
                cases.incident_status(incident), ()),
            audit_history=cases.incident_audit(c, incident_id),
            rule_catalog=catalog.get(incident['rule_id'])
            if 'rule_id' in incident.keys() else None,
            detection_kind=detection.detection_kind(
                incident['method']),
            # Phase 5: "why this score" contributors on risk
            # incidents (None for other incidents), scoped.
            risk_detail=risk.incident_risk_detail(
                c, _scope(c), incident),
            enrichment=enrich.incident_enrichment(c, incident,
                                                  timeline),
            explanation=llm_guardrails.explain(
                incident, [e['evidence'] for e in timeline]))

    @app.route('/incidents/<int:incident_id>/triage',
               methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    def triage(incident_id):
        c = conn()
        row = c.execute('SELECT * FROM incidents WHERE id=?',
                        (incident_id,)).fetchone()
        if row is None or not scopemod.can_see(_scope(c),
                                               row['target_id']):
            abort(404)
        notes = request.form.get('notes', '')[:2000]
        status = request.form.get('status', '').strip().upper()
        try:
            if status:
                result = cases.apply_transition(
                    c, row, status, g.user['username'],
                    classification=request.form.get(
                        'classification', ''),
                    explanation=request.form.get(
                        'explanation', '')[:2000],
                    notes=notes)
                flash(
                    f"Incident {cases.STATUS_LABELS[result['status']]}. "
                    'The system blocked nothing; this records a '
                    'human decision.')
            else:
                disposition = request.form.get('disposition', '')
                if disposition not in ('OPEN', 'INVESTIGATING',
                                       'CONTAINED',
                                       'FALSE_POSITIVE'):
                    abort(400, 'bad disposition')
                cases.apply_disposition(
                    c, row, disposition, g.user['username'],
                    notes=notes)
                flash('Triage decision saved. This records a '
                      'human action; the system blocked nothing.')
            c.commit()
        except cases.CaseError as exc:
            c.rollback()
            flash(str(exc))
        return redirect(url_for('incident_detail',
                                incident_id=incident_id))

    @app.route('/export/incidents.csv')
    @role_required('Admin', 'Analyst')
    def export_csv():
        c = conn()
        scope = _scope(c)
        clause, params = scopemod.clause('target_id', scope)
        clause += (' AND COALESCE(target_id,-1) NOT IN '
                   '(SELECT id FROM targets WHERE is_selftest=1)')
        cap = app.config['EXPORT_MAX_ROWS']
        total = c.execute(
            f'SELECT COUNT(*) n FROM incidents WHERE {clause}',
            params).fetchone()['n']
        if total > cap:
            return {'error': (
                f'export too large: {total} incidents exceeds '
                f'the {cap}-row cap (SIEM_EXPORT_MAX_ROWS); '
                'narrow the scope or raise the cap')}, 413
        dbmod.audit(c, g.user['username'], 'export_incidents_csv',
                    f'rows={total}')
        c.commit()
        fields = ('id', 'title', 'severity', 'risk_score',
                  'username', 'source_ip', 'disposition', 'status',
                  'resolution_classification', 'category',
                  'owasp_state', 'first_seen', 'last_seen',
                  'closed_at', 'synthetic')

        def safe(value):
            text = redact_text(str(value))
            return "'" + text if text[:1] in ('=', '+', '-', '@') \
                else text

        def generate():
            # Streamed in batches from a dedicated connection;
            # the whole export is never held in memory.
            stream_conn = dbmod.connect(app.config['DB_PATH'])
            try:
                out = io.StringIO()
                writer = csv.writer(out)
                writer.writerow(list(fields))
                yield out.getvalue()
                cursor = stream_conn.execute(
                    f'SELECT * FROM incidents WHERE {clause} '
                    'ORDER BY id LIMIT ?', params + [cap])
                while True:
                    batch = cursor.fetchmany(500)
                    if not batch:
                        break
                    out = io.StringIO()
                    writer = csv.writer(out)
                    for r in batch:
                        writer.writerow([safe(
                            r[k] if k in r.keys() else '')
                            for k in fields])
                    yield out.getvalue()
            finally:
                stream_conn.close()

        return Response(generate(), mimetype='text/csv', headers={
            'Content-Disposition':
                'attachment; filename=incidents.csv'})

    @app.route('/export/incidents.pdf')
    @role_required('Admin', 'Analyst')
    def export_pdf():
        c = conn()
        clause, params = scopemod.clause('target_id', _scope(c))
        clause += (' AND COALESCE(target_id,-1) NOT IN '
                   '(SELECT id FROM targets WHERE is_selftest=1)')
        cap = app.config['EXPORT_MAX_ROWS']
        rows = c.execute(
            f'SELECT * FROM incidents WHERE {clause} '
            'ORDER BY id LIMIT ?', params + [cap + 1]).fetchall()
        if len(rows) > cap:
            return {'error': (
                f'export too large: more than {cap} incidents '
                '(SIEM_EXPORT_MAX_ROWS); narrow the scope or '
                'raise the cap')}, 413
        dbmod.audit(c, g.user['username'], 'export_incidents_pdf',
                    f'rows={len(rows)}')
        c.commit()
        return Response(incidents_pdf(rows),
                        mimetype='application/pdf',
                        headers={'Content-Disposition':
                                 'attachment; '
                                 'filename=incidents.pdf'})

    # ------------------------------------------- cases + assets
    # Phase 7: notes/assignment/priority/links/exports on the
    # incident (scoped, Admin/Analyst writes, Viewer read-only),
    # plus the assets page (scoped read, Admin confirm/edit and
    # maintenance windows). Out-of-scope ids are 404, never 403.
    def _scoped_incident(c, incident_id):
        row = c.execute('SELECT * FROM incidents WHERE id=?',
                        (incident_id,)).fetchone()
        if row is None or not scopemod.can_see(_scope(c),
                                               row['target_id']):
            abort(404)
        return row

    @app.route('/incidents/<int:incident_id>/notes',
               methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    def incident_note_create(incident_id):
        c = conn()
        _scoped_incident(c, incident_id)
        try:
            cases.add_note(c, incident_id, g.user,
                           request.form.get('body', ''))
            c.commit()
            flash('Note added. Notes are append-only; correct a mistake with a new note.')
        except cases.CaseError as exc:
            c.rollback()
            flash(str(exc))
        return redirect(url_for('incident_detail',
                                incident_id=incident_id))

    @app.route('/incidents/<int:incident_id>/assign',
               methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    def incident_assign(incident_id):
        c = conn()
        incident = _scoped_incident(c, incident_id)
        try:
            cases.assign_incident(
                c, incident, request.form.get('assignee_id', ''),
                g.user['username'])
            c.commit()
            flash('Assignee updated.')
        except cases.CaseError as exc:
            c.rollback()
            flash(str(exc))
        return redirect(url_for('incident_detail',
                                incident_id=incident_id))

    @app.route('/incidents/<int:incident_id>/priority',
               methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    def incident_priority(incident_id):
        c = conn()
        incident = _scoped_incident(c, incident_id)
        try:
            cases.set_priority(c, incident,
                               request.form.get('priority', ''),
                               g.user['username'])
            c.commit()
            flash('Priority updated.')
        except cases.CaseError as exc:
            c.rollback()
            flash(str(exc))
        return redirect(url_for('incident_detail',
                                incident_id=incident_id))

    @app.route('/incidents/<int:incident_id>/links',
               methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    def incident_link_create(incident_id):
        c = conn()
        incident = _scoped_incident(c, incident_id)
        try:
            cases.link_incidents(
                c, incident, request.form.get('other_id', ''),
                g.user['username'], _scope(c))
            c.commit()
            flash('Incidents linked.')
        except cases.CaseError as exc:
            c.rollback()
            flash(str(exc))
        return redirect(url_for('incident_detail',
                                incident_id=incident_id))

    @app.route('/incidents/<int:incident_id>/links/'
               '<int:other_id>/delete', methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    def incident_link_delete(incident_id, other_id):
        c = conn()
        incident = _scoped_incident(c, incident_id)
        cases.unlink_incidents(c, incident, other_id,
                               g.user['username'])
        c.commit()
        flash('Link removed.')
        return redirect(url_for('incident_detail',
                                incident_id=incident_id))

    @app.route('/incidents/<int:incident_id>/export.json')
    @role_required('Admin', 'Analyst')
    def incident_export_json(incident_id):
        c = conn()
        incident = _scoped_incident(c, incident_id)
        payload = cases.case_export(c, incident, _scope(c))
        dbmod.audit(c, g.user['username'], 'case_export_json',
                    f'incident={incident_id}')
        c.commit()
        return Response(
            json.dumps(payload, ensure_ascii=False, indent=2),
            mimetype='application/json', headers={
                'Content-Disposition':
                f'attachment; filename=case-{incident_id}.json'})

    @app.route('/incidents/<int:incident_id>/export.pdf')
    @role_required('Admin', 'Analyst')
    def incident_export_pdf(incident_id):
        c = conn()
        incident = _scoped_incident(c, incident_id)
        payload = cases.case_export(c, incident, _scope(c))
        dbmod.audit(c, g.user['username'], 'case_export_pdf',
                    f'incident={incident_id}')
        c.commit()
        return Response(case_pdf(payload),
                        mimetype='application/pdf', headers={
                            'Content-Disposition':
                            'attachment; '
                            f'filename=case-{incident_id}.pdf'})

    @app.route('/assets')
    @login_required
    def assets_page():
        c = conn()
        scope = _scope(c)
        t_clause, t_params = scopemod.clause('id', scope)
        targets = c.execute(
            f'SELECT id,name FROM targets WHERE {t_clause} '
            'AND COALESCE(is_selftest,0)=0 ORDER BY name',
            t_params).fetchall()
        return render_template(
            'assets.html', assets=cases.list_assets(c, scope),
            maintenance=cases.list_maintenance_windows(c, scope),
            targets=targets,
            usage_budget=phase10.usage_vs_budget(c, scope),
            unconfirmed=cases.unconfirmed_asset_count(c, scope))

    @app.route('/assets/<int:asset_id>', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def asset_update(asset_id):
        c = conn()
        try:
            cases.update_asset(
                c, asset_id,
                criticality=request.form.get('criticality', ''),
                data_class=request.form.get('data_class', ''),
                expected_heartbeat_seconds=request.form.get(
                    'expected_heartbeat_seconds', ''),
                owner=request.form.get('owner', ''),
                confirmed=request.form.get('confirmed') == 'yes',
                actor=g.user['username'],
                daily_budget_cost=request.form.get(
                    'daily_budget_cost', ''))
            c.commit()
            flash('Asset saved. Only confirmed assets affect risk points, severity floors and silence detection.')
        except cases.CaseError as exc:
            c.rollback()
            flash(str(exc))
        return redirect(url_for('assets_page'))

    @app.route('/assets/maintenance', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def maintenance_create():
        c = conn()
        target_id = request.form.get('target_id', '')
        if not target_id.isdigit() or c.execute(
                'SELECT 1 FROM targets WHERE id=?',
                (int(target_id),)).fetchone() is None:
            abort(404)
        try:
            cases.create_maintenance_window(
                c, target_id=int(target_id),
                service=request.form.get('service', ''),
                starts_at=request.form.get('starts_at', ''),
                ends_at=request.form.get('ends_at', ''),
                reason=request.form.get('reason', ''),
                actor=g.user['username'])
            c.commit()
            flash('Maintenance window saved; silence detection is suppressed inside it.')
        except cases.CaseError as exc:
            c.rollback()
            flash(str(exc))
        return redirect(url_for('assets_page'))

    @app.route('/assets/maintenance/<int:window_id>/delete',
               methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def maintenance_delete(window_id):
        c = conn()
        cases.delete_maintenance_window(c, window_id,
                                        g.user['username'])
        c.commit()
        flash('Maintenance window deleted.')
        return redirect(url_for('assets_page'))

    # ------------------------------------------------------------- targets
    def _new_key(c, target_id):
        key_id = secrets.token_hex(6)
        secret = secrets.token_urlsafe(32)
        salt = secrets.token_hex(16)
        digest = hashlib.sha256((salt + secret).encode()).hexdigest()
        c.execute('UPDATE targets SET key_id=?,key_salt=?,key_hash=?,revoked=0 '
                  'WHERE id=?', (key_id, salt, digest, target_id))
        return f'{key_id}.{secret}'

    @app.route('/targets')
    @login_required
    def targets():
        # Admin: every target + key management. Analyst/Viewer: only
        # assigned targets, and key columns are not even selected,
        # so no key material can render for them (Phase 2).
        c = conn()
        if scopemod.is_admin(g.user):
            rows = c.execute(
                'SELECT * FROM targets ORDER BY name').fetchall()
        else:
            clause, params = scopemod.clause('id', _scope(c))
            rows = c.execute(
                'SELECT id,name,url,revoked,last_used_at FROM targets '
                f'WHERE {clause} ORDER BY name', params).fetchall()
        return render_template('targets.html', rows=rows, new_key=None)

    @app.route('/targets', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def create_target():
        name = request.form.get('name', '').strip()[:128]
        url = request.form.get('url', '').strip()[:512]
        if not name:
            abort(400, 'name required')
        # No log_path, no trust flags: the caller can never set them here.
        c = conn()
        cur = c.execute(
            'INSERT INTO targets(name,url,key_id,key_salt,key_hash,created_at) '
            'VALUES(?,?,?,?,?,?)',
            (name, url, secrets.token_hex(6), '', '', dbmod.now_iso()))
        api_key = _new_key(c, cur.lastrowid)
        dbmod.audit(c, g.user['username'], 'target_create', name)
        c.commit()
        rows = c.execute('SELECT * FROM targets ORDER BY name').fetchall()
        return render_template('targets.html', rows=rows, new_key=api_key,
                               new_key_for=name)

    @app.route('/targets/<int:target_id>/rotate', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def rotate_target(target_id):
        c = conn()
        row = c.execute('SELECT * FROM targets WHERE id=?',
                        (target_id,)).fetchone()
        if row is None:
            abort(404)
        api_key = _new_key(c, target_id)
        dbmod.audit(c, g.user['username'], 'target_key_rotate', row['name'])
        c.commit()
        rows = c.execute('SELECT * FROM targets ORDER BY name').fetchall()
        return render_template('targets.html', rows=rows, new_key=api_key,
                               new_key_for=row['name'])

    @app.route('/targets/<int:target_id>/revoke', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def revoke_target(target_id):
        c = conn()
        row = c.execute('SELECT * FROM targets WHERE id=?',
                        (target_id,)).fetchone()
        if row is None:
            abort(404)
        c.execute('UPDATE targets SET revoked=1 WHERE id=?', (target_id,))
        dbmod.audit(c, g.user['username'], 'target_key_revoke', row['name'])
        c.commit()
        return redirect(url_for('targets'))

    @app.route('/audit-log')
    @role_required('Admin')
    def audit_log():
        c = conn()
        rows = c.execute(
            'SELECT * FROM audit_log ORDER BY id DESC LIMIT 200'
        ).fetchall()
        checkpoints = []
        try:
            checkpoints = c.execute(
                'SELECT * FROM audit_checkpoints ORDER BY day DESC '
                'LIMIT 14').fetchall()
        except Exception:
            checkpoints = []
        return render_template(
            'audit_log.html', rows=rows,
            chain=phase10.verify_audit_chain(c),
            checkpoints=checkpoints)

    # ------------------------------------------------- status (Phase 9)
    def _ops_status():
        cfg = ops.resolve_config(
            {key: app.config.get(key) for key in ops.CONFIG_KEYS})
        worker = app.extensions.get('notify_worker')
        sched = app.extensions.get('ops_scheduler')
        return ops.collect_status(
            conn(), cfg, worker_states={
                'notification_worker': {
                    'running': bool(worker and worker._thread
                                    .is_alive())},
                'ops_scheduler': {
                    'running': bool(sched and sched.alive),
                    'holds_lease': bool(sched
                                        and sched.holds_lease)},
            })

    @app.route('/status')
    @role_required('Admin')
    def status_page():
        status = _ops_status()
        c = conn()
        dbmod.audit(c, g.user['username'], 'ops_status_viewed',
                    'page')
        c.commit()
        return render_template('status.html', status=status)

    @app.route('/api/v2/status')
    @role_required('Admin')
    def api_status():
        status = _ops_status()
        c = conn()
        dbmod.audit(c, g.user['username'], 'ops_status_viewed',
                    'api')
        c.commit()
        return status

    # ------------------------------------------------------------- api / sse
    @app.route('/api/health/detail')
    @login_required
    def health_detail():
        c = conn()
        scope = _scope(c)
        return {'counters': (dbmod.counters(c) if scope is None
                             else None),
                'counters_note': (None if scope is None else
                                  'global ingest counters are '
                                  'Admin-only; they cannot be split '
                                  'per target'),
                'targets': [dict(h) for h in _target_health(c, scope)],
                'enrichment': (enrich.status(c) if scope is None
                               else {
                                   'available': enrich.status(
                                       c)['available'],
                                   'stale': enrich.status(c)['stale']}),
                'lab_mode': app.config['LAB_MODE']}

    @app.route('/api/stream')
    @login_required
    def stream():
        """Authenticated SSE: snapshot, then new events/incidents as they
        land, with heartbeats. ?once=1 returns one snapshot (tests).

        Concurrent streams are capped per user and globally
        (pre-push audit; each stream holds a server thread).
        Over the cap: 503 with a poll fallback message. The
        session is revalidated on every poll, so disabling a
        user or bumping their session_version ends live streams
        within one poll interval."""
        once = bool(request.args.get('once'))
        stream_user = {'id': g.user['id'], 'role': g.user['role']}
        stream_session_version = session.get('session_version')
        registry = app.extensions['sse_registry']
        _released = []

        def _release_stream():
            # Idempotent: generator finally + response close may
            # both fire; a never-iterated generator still frees
            # its slot via call_on_close below.
            if not _released:
                _released.append(True)
                registry.release(stream_user['id'])

        if not registry.acquire(stream_user['id']):
            return {'error': 'too many live streams; close a '
                             'dashboard tab or poll '
                             '/api/stats instead',
                    'fallback': 'poll'}, 503

        def _stream_scope(c):
            # Re-read assignments on every poll so an unassignment
            # takes effect on a live stream, not just next login.
            return scopemod.visible_target_ids(c, stream_user)

        def snapshot(c):
            clause, params = scopemod.clause('target_id',
                                             _stream_scope(c))
            clause += (' AND COALESCE(target_id,-1) NOT IN '
                       '(SELECT id FROM targets '
                       'WHERE is_selftest=1)')
            return {
                'events': c.execute(
                    f'SELECT COUNT(*) n FROM events WHERE {clause}',
                    params).fetchone()['n'],
                'incidents': c.execute(
                    f'SELECT COUNT(*) n FROM incidents WHERE {clause}',
                    params).fetchone()['n'],
                'open_incidents': c.execute(
                    'SELECT COUNT(*) n FROM incidents '
                    f"WHERE {cases.status_sql()}='NEW' "
                    f"AND {clause}",
                    params).fetchone()['n'],
                'last_event_id': c.execute(
                    'SELECT COALESCE(MAX(id),0) n FROM events '
                    f'WHERE {clause}', params).fetchone()['n'],
                'last_incident_id': c.execute(
                    'SELECT COALESCE(MAX(id),0) n FROM incidents '
                    f'WHERE {clause}', params).fetchone()['n'],
                'generated_at': dbmod.now_iso(),
            }

        def gen():
            # Bounded stream (v4 Phase 5): one gunicorn thread per
            # client, polling with id-cursor queries only, for at
            # most SSE_MAX_SECONDS; EventSource reconnects after
            # the server closes, so thread lifetime is capped.
            deadline = time.time() + app.config['SSE_MAX_SECONDS']
            poll = app.config['SSE_POLL_SECONDS']
            c = dbmod.connect(app.config['DB_PATH'])
            try:
                snap = snapshot(c)
                yield f'event: snapshot\ndata: {json.dumps(snap)}\n\n'
                if once:
                    return
                last_event, last_incident = (snap['last_event_id'],
                                             snap['last_incident_id'])
                idle = 0
                while time.time() < deadline:
                    time.sleep(poll)
                    # Revalidate the session (disabled user /
                    # session_version bump ends the stream).
                    row = c.execute(
                        'SELECT disabled, session_version '
                        'FROM users WHERE id=?',
                        (stream_user['id'],)).fetchone()
                    if row is None or row['disabled'] or \
                            row['session_version'] != \
                            stream_session_version:
                        return
                    clause, params = scopemod.clause(
                        'target_id', _stream_scope(c))
                    clause += (' AND COALESCE(target_id,-1) '
                               'NOT IN (SELECT id FROM targets '
                               'WHERE is_selftest=1)')
                    new_events = c.execute(
                        'SELECT id,event_type,username,source_ip,'
                        'received_at,synthetic FROM events WHERE id>? '
                        f'AND {clause} '
                        'ORDER BY id LIMIT 50',
                        [last_event] + params).fetchall()
                    new_incidents = c.execute(
                        'SELECT id,title,severity,risk_score,method,'
                        'synthetic FROM incidents WHERE id>? '
                        f'AND {clause} '
                        'ORDER BY id LIMIT 50',
                        [last_incident] + params).fetchall()
                    # Advance cursors past out-of-scope rows too, so
                    # they are not rescanned forever; their ids alone
                    # reveal nothing (snapshot counts stay scoped).
                    if len(new_events) < 50:
                        last_event = max(last_event, c.execute(
                            'SELECT COALESCE(MAX(id),0) n FROM events'
                        ).fetchone()['n'])
                    if len(new_incidents) < 50:
                        last_incident = max(last_incident, c.execute(
                            'SELECT COALESCE(MAX(id),0) n FROM incidents'
                        ).fetchone()['n'])
                    if new_events or new_incidents:
                        idle = 0
                        last_event = max(
                            [last_event] + [r['id'] for r in new_events])
                        last_incident = max(
                            [last_incident]
                            + [r['id'] for r in new_incidents])
                        payload = {
                            'events': [dict(r) for r in new_events],
                            'incidents': [dict(r) for r in new_incidents],
                            'snapshot': snapshot(c)}
                        yield f'event: update\ndata: {json.dumps(payload)}\n\n'
                    else:
                        idle += 1
                        if idle * poll >= 15:  # ~15s heartbeat
                            idle = 0
                            yield ': heartbeat\n\n'
            finally:
                c.close()
                _release_stream()

        response = Response(gen(), mimetype='text/event-stream',
                            headers={'Cache-Control': 'no-cache',
                                     'X-Accel-Buffering': 'no'})
        response.call_on_close(_release_stream)
        return response

    # ------------------------------------------- training + rule modes
    # Production (not lab): Admin-only, CSRF on every state change,
    # every action audited inside training.py / detection.py.
    @app.route('/training')
    @role_required('Admin')
    def training_page():
        c = conn()
        ai_info, ai_error = training.ai_status(
            app.config['AI_MODEL_PATH'])
        stat_info, stat_error = training.statistical_status(
            app.config['MODEL_PATH'])
        lab_ai_info, lab_ai_error = training.ai_status(
            _lab_model_path('ai'))
        lab_stat_info, lab_stat_error = \
            training.statistical_status(_lab_model_path(
                'statistical'))
        gates = training.effective_gates(
            app.config['TRAIN_MIN_EVENTS'],
            app.config['TRAIN_MIN_SPAN_DAYS'])
        return render_template(
            'training.html', ai_model=ai_info, ai_error=ai_error,
            stat_model=stat_info, stat_error=stat_error,
            lab_ai_model=lab_ai_info, lab_ai_error=lab_ai_error,
            lab_stat_model=lab_stat_info,
            lab_stat_error=lab_stat_error,
            ai_health=training.model_health(c, ai_info),
            stat_health=training.model_health(c, stat_info),
            ai_rule_state=detection.rule_state_label(
                detection.rule_mode(c, 'ai_anomaly')),
            stat_rule_state=detection.rule_state_label(
                detection.rule_mode(c, 'statistical_baseline')),
            gates=gates,
            contamination=ai_anomaly.contamination_from_env(),
            sklearn_available=ai_anomaly.sklearn_available(),
            targets=c.execute(
                'SELECT id,name FROM targets WHERE '
                + scopemod.clause('id', _scope(c))[0]
                + ' AND COALESCE(is_selftest,0)=0 ORDER BY name',
                scopemod.clause('id', _scope(c))[1]).fetchall(),
            runs=training.recent_runs(c),
            default_window=training.DEFAULT_WINDOW_DAYS,
            min_events=gates['min_events'],
            min_span_days=gates['min_span_days'])

    def _training_form():
        try:
            window_days = int(request.form.get(
                'window_days', training.DEFAULT_WINDOW_DAYS))
        except ValueError:
            window_days = -1  # training guardrail refuses with message
        raw_target = request.form.get('target_id', '').strip()
        try:
            target_id = int(raw_target) if raw_target else None
        except ValueError:
            target_id = -1
        return {
            'window_days': window_days, 'target_id': target_id,
            'confirmed': request.form.get(
                'confirm_poison_warning') == 'yes',
            'min_count': app.config['TRAIN_MIN_EVENTS'],
            'min_span': app.config['TRAIN_MIN_SPAN_DAYS'],
        }

    @app.route('/training/ai', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def training_ai():
        try:
            result = training.train_ai(
                conn(), actor=g.user['username'],
                model_path=app.config['AI_MODEL_PATH'],
                **_training_form())
            mode = detection.rule_mode(conn(), 'ai_anomaly')
            flash(f"AI model (Isolation Forest) trained on "
                  f"{result['events_used']} live events "
                  f"({result['events_excluded']} excluded as tied to "
                  f"open/contained incidents), version "
                  f"{result['model_version']}. The ai_anomaly rule "
                  f"is {detection.rule_state_label(mode)}"
                  + ('; flags are shadow hits until an Admin '
                     'promotes the rule on the Rules page after '
                     'the monitor period.'
                     if mode == 'monitor' else
                     '; it scores new events in production.')
                  + ' Nothing is blocked.')
        except training.TrainingRefused as exc:
            flash(f'Training refused: {exc}')
        return redirect(url_for('training_page'))

    @app.route('/training/statistical', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def training_statistical():
        try:
            result = training.train_statistical(
                conn(), actor=g.user['username'],
                model_path=app.config['MODEL_PATH'],
                **_training_form())
            flash(f"Statistical baseline trained on "
                  f"{result['events_used']} live events "
                  f"({result['events_excluded']} excluded as tied to "
                  f"open/contained incidents). Its rule starts in "
                  f"monitor mode; promote it on the Rules page when "
                  f"its shadow hits look right.")
        except training.TrainingRefused as exc:
            flash(f'Training refused: {exc}')
        return redirect(url_for('training_page'))

    def _promote_lab(kind):
        production = (app.config['AI_MODEL_PATH'] if kind == 'ai'
                      else app.config['MODEL_PATH'])
        try:
            result = training.promote_lab_model(
                conn(), actor=g.user['username'], kind=kind,
                lab_path=_lab_model_path(kind),
                production_path=production,
                confirmed=request.form.get(
                    'confirm_promotion') == 'yes',
                min_count=app.config['TRAIN_MIN_EVENTS'],
                min_span=app.config['TRAIN_MIN_SPAN_DAYS'])
            flash(f"Lab {kind} model promoted to production "
                  f"(version {result['model_version']}). The "
                  'rule state is unchanged; promote the rule '
                  'separately on the Rules page if it is still '
                  'in Monitor. Recorded in the audit log.')
        except training.TrainingRefused as exc:
            flash(f'Promotion refused: {exc}')
        return redirect(url_for('training_page'))

    @app.route('/training/promote-lab-ai', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def training_promote_lab_ai():
        return _promote_lab('ai')

    @app.route('/training/promote-lab-statistical',
               methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def training_promote_lab_statistical():
        return _promote_lab('statistical')

    @app.route('/analytics')
    @role_required('Admin', 'Analyst')
    def analytics_page():
        c = conn()
        scope = _scope(c)
        ai_info, ai_error = training.ai_status(
            app.config['AI_MODEL_PATH'])
        stat_info, stat_error = training.statistical_status(
            app.config['MODEL_PATH'])
        return render_template(
            'analytics.html',
            detection=analytics.detection_quality(c, scope),
            data=analytics.data_quality(c, scope),
            weights=risk.load_weights(),
            risk_cfg=risk.resolve_config(),
            ai_model=ai_info, ai_error=ai_error,
            ai_health=training.model_health(
                c, ai_info, scope=scope),
            stat_model=stat_info, stat_error=stat_error,
            stat_health=training.model_health(
                c, stat_info, scope=scope),
            scope_admin=scope is None)

    @app.route('/rules')
    @role_required('Admin')
    def rules_page():
        c = conn()
        quality = (phase10.rule_quality(c, scope=_scope(c))
                   if phase10.config()['rule_stats_enabled']
                   else [])
        return render_template(
            'rules.html', rules=detection.list_rules(c, scope=_scope(c)),
            hits=detection.recent_rule_hits(c, scope=_scope(c)),
            quality=quality,
            monitor_days=app.config['RULE_MONITOR_DAYS'])

    @app.route('/rules/<rule_id>/promote', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def rule_promote(rule_id):
        c = conn()
        try:
            detection.promote_rule(
                c, rule_id, g.user['username'],
                days=app.config['RULE_MONITOR_DAYS'])
            c.commit()
            flash(f'Rule {rule_id} promoted to enforce: it now '
                  'creates incidents. Recorded in the audit log.')
        except ValueError as exc:
            c.rollback()
            dbmod.audit(c, g.user['username'],
                        'rule_promotion_refused', str(exc))
            c.commit()
            flash(f'Promotion refused: {exc}')
        return redirect(url_for('rules_page'))

    @app.route('/rules/<rule_id>/demote', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def rule_demote(rule_id):
        c = conn()
        try:
            detection.demote_rule(c, rule_id, g.user['username'])
            c.commit()
            flash(f'Rule {rule_id} moved to monitor mode: it records '
                  'shadow hits only, no incidents. Recorded in the '
                  'audit log.')
        except ValueError as exc:
            c.rollback()
            flash(f'Demotion refused: {exc}')
        return redirect(url_for('rules_page'))

    @app.route('/rules/<rule_id>/state', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def rule_state(rule_id):
        c = conn()
        try:
            result = detection.set_rule_state(
                c, rule_id, request.form.get('state', ''),
                g.user['username'],
                days=app.config['RULE_MONITOR_DAYS'])
            c.commit()
            flash(f"Rule {rule_id} is now "
                  f"{result['state_label']}. Recorded in the "
                  'audit log.')
        except ValueError as exc:
            c.rollback()
            dbmod.audit(c, g.user['username'],
                        'rule_state_refused', str(exc))
            c.commit()
            flash(f'State change refused: {exc}')
        return redirect(url_for('rules_page'))

    # ------------------------------------------------- notifications
    # Phase 3: channel management + delivery log. Scoped like every
    # other data page: global channels are Admin-only, target
    # channels need the target assigned; managing (test/toggle/
    # delete) additionally requires creator-or-Admin. Secrets are
    # encrypted at rest and only ever shown masked.
    def _notify_cfg():
        return notify.resolve_config(
            {key: app.config.get(key) for key in notify.CONFIG_KEYS})

    def _manageable_channel(c, channel_id):
        channel = notify.get_channel(c, channel_id)
        if channel is None or not notify.channel_visible(
                channel, _scope(c)):
            abort(404)
        if not scopemod.is_admin(g.user):
            # Owner identity by user id when present (pre-push
            # audit): usernames can be renamed/reused, ids
            # cannot. Legacy rows without owner_user_id fall
            # back to the creator username.
            owner_id = (channel['owner_user_id']
                        if 'owner_user_id' in channel.keys()
                        else None)
            if owner_id is not None:
                if owner_id != g.user['id']:
                    abort(403)
            elif channel['created_by'] != g.user['username']:
                abort(403)
        return channel

    @app.route('/notifications')
    @login_required
    def notifications_page():
        c = conn()
        scope = _scope(c)
        clause, params = scopemod.clause('id', scope)
        return render_template(
            'notifications.html',
            channels=notify.list_channels(c, scope, cfg=_notify_cfg()),
            log=notify.recent_log(c, scope),
            targets=c.execute(
                f'SELECT id,name FROM targets WHERE {clause} '
                'AND COALESCE(is_selftest,0)=0 ORDER BY name',
                params).fetchall(),
            encryption_ready=notify.encryption_configured(
                _notify_cfg()),
            is_admin=scopemod.is_admin(g.user))

    @app.route('/notifications/channels', methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    @stepup_required
    def notification_channel_create():
        c = conn()
        raw_target = request.form.get('target_id', '').strip()
        if raw_target:
            try:
                target_id = int(raw_target)
            except ValueError:
                abort(400, 'bad target')
            if not scopemod.can_see(_scope(c), target_id):
                abort(404)
        else:
            if not scopemod.is_admin(g.user):
                abort(403, 'only an Admin manages global channels')
            target_id = None
        kind = request.form.get('kind', '')
        config = {'name': request.form.get('name', '')}
        if kind == 'telegram':
            config.update(
                bot_token=request.form.get('bot_token', ''),
                chat_id=request.form.get('chat_id', ''))
        elif kind == 'webhook':
            config.update(
                url=request.form.get('webhook_url', ''),
                signing_secret=request.form.get('signing_secret', ''))
        elif kind == 'email':
            config.update(
                smtp_host=request.form.get('smtp_host', ''),
                smtp_port=request.form.get('smtp_port', '587'),
                smtp_username=request.form.get('smtp_username', ''),
                smtp_password=request.form.get('smtp_password', ''),
                from_addr=request.form.get('from_addr', ''),
                to_addrs=request.form.get('to_addrs', ''),
                use_tls=request.form.get('use_tls') == 'yes',
                use_ssl=request.form.get('use_ssl') == 'yes')
        try:
            notify.create_channel(
                c, target_id=target_id, kind=kind, config=config,
                min_severity=request.form.get('min_severity', 'high'),
                quiet_hours=request.form.get('quiet_hours', ''),
                secondary=request.form.get('secondary') == 'yes',
                created_by=g.user['username'], cfg=_notify_cfg())
            c.commit()
            flash('Notification channel saved. Its secret is stored '
                  'encrypted and shown masked only.')
        except notify.NotifyError as exc:
            c.rollback()
            flash(f'Channel not saved: {exc}')
        return redirect(url_for('notifications_page'))

    @app.route('/notifications/channels/<int:channel_id>/test',
               methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    @stepup_required
    def notification_channel_test(channel_id):
        c = conn()
        _manageable_channel(c, channel_id)
        try:
            outbox_id = notify.enqueue_test(
                c, channel_id, g.user['username'], cfg=_notify_cfg())
            c.commit()
        except notify.NotifyError as exc:
            c.rollback()
            flash(f'Test not queued: {exc}')
            return redirect(url_for('notifications_page'))
        # Deliver now if the lease is free; if the worker holds it,
        # the row is queued and the worker sends it within seconds.
        notify.process_outbox_once(app.config['DB_PATH'],
                                   cfg=_notify_cfg())
        row = conn().execute(
            'SELECT status,last_error FROM notification_outbox '
            'WHERE id=?', (outbox_id,)).fetchone()
        if row and row['status'] == 'sent':
            flash('Test notification delivered.')
        elif row and row['status'] == 'pending' and row['last_error']:
            flash(f"Test delivery failed (will retry): "
                  f"{row['last_error']}")
        else:
            flash('Test notification queued; the delivery worker '
                  'will send it shortly. See the delivery log below.')
        return redirect(url_for('notifications_page'))

    @app.route('/notifications/channels/<int:channel_id>/toggle',
               methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    def notification_channel_toggle(channel_id):
        c = conn()
        channel = _manageable_channel(c, channel_id)
        notify.set_channel_enabled(c, channel_id,
                                   not channel['enabled'],
                                   g.user['username'])
        c.commit()
        flash('Channel ' + ('disabled.' if channel['enabled']
                            else 'enabled.'))
        return redirect(url_for('notifications_page'))

    @app.route('/notifications/channels/<int:channel_id>/delete',
               methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    @stepup_required
    def notification_channel_delete(channel_id):
        c = conn()
        _manageable_channel(c, channel_id)
        notify.delete_channel(c, channel_id, g.user['username'])
        c.commit()
        flash('Channel deleted. Its delivery history stays in the '
              'log below.')
        return redirect(url_for('notifications_page'))


    # --------------------------- Phase 10 differentiators
    @app.route('/notifications/channels/<int:channel_id>/selftest',
               methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    def notification_channel_selftest(channel_id):
        c = conn()
        channel = notify.get_channel(c, channel_id)
        if channel is None or channel['is_selftest']:
            abort(404)
        notify.set_channel_selftest_enabled(
            c, channel_id, not channel['selftest_enabled'],
            g.user['username'])
        c.commit()
        flash('Channel ' + (
            'will no longer receive a real self-test message.'
            if channel['selftest_enabled'] else
            'marked: it will receive one real test message on '
            'each pipeline self-test run.'))
        return redirect(url_for('notifications_page'))

    @app.route('/honeytokens')
    @role_required('Admin')
    def honeytokens_page():
        c = conn()
        targets = c.execute(
            'SELECT id,name FROM targets '
            'WHERE COALESCE(is_selftest,0)=0 ORDER BY name'
        ).fetchall()
        return render_template(
            'honeytokens.html',
            honeytokens=phase10.list_honeytokens(c),
            targets=targets,
            enabled=phase10.config()['honeytokens_enabled'])

    @app.route('/honeytokens', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def honeytoken_create():
        c = conn()
        target_raw = request.form.get('target_id', '')
        if not target_raw.isdigit():
            abort(404)
        target = c.execute(
            'SELECT id,is_selftest FROM targets WHERE id=?',
            (int(target_raw),)).fetchone()
        if target is None or target['is_selftest']:
            abort(404)
        try:
            phase10.create_honeytoken(
                c, target_id=int(target_raw),
                kind=request.form.get('kind', ''),
                label=request.form.get('label', ''),
                path=request.form.get('path', ''),
                key=request.form.get('key', ''),
                actor=g.user['username'])
            c.commit()
            flash('Honeytoken saved. A match raises an immediate critical (P1) incident; nothing is blocked automatically.')
        except phase10.Phase10Error as exc:
            c.rollback()
            flash(str(exc))
        return redirect(url_for('honeytokens_page'))

    @app.route('/honeytokens/<int:honeytoken_id>/toggle',
               methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    def honeytoken_toggle(honeytoken_id):
        c = conn()
        row = c.execute(
            'SELECT enabled FROM honeytokens WHERE id=?',
            (honeytoken_id,)).fetchone()
        if row is None:
            abort(404)
        phase10.set_honeytoken_enabled(
            c, honeytoken_id, not row['enabled'],
            g.user['username'])
        c.commit()
        flash('Honeytoken ' + ('disabled.' if row['enabled']
                               else 'enabled.'))
        return redirect(url_for('honeytokens_page'))

    @app.route('/honeytokens/<int:honeytoken_id>/delete',
               methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def honeytoken_delete(honeytoken_id):
        c = conn()
        if not phase10.delete_honeytoken(
                c, honeytoken_id, g.user['username']):
            abort(404)
        c.commit()
        flash('Honeytoken deleted.')
        return redirect(url_for('honeytokens_page'))

    @app.route('/selftest')
    @role_required('Admin')
    def selftest_page():
        c = conn()
        channels = notify.list_channels(c, None, cfg=_notify_cfg())
        return render_template(
            'selftest.html',
            history=phase10.selftest_history(c),
            channels=channels,
            cfg=phase10.config())

    @app.route('/selftest/run', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    @stepup_required
    def selftest_run():
        try:
            result = phase10.run_selftest(
                app, actor=g.user['username'])
        except phase10.Phase10Error as exc:
            flash(str(exc))
            return redirect(url_for('selftest_page'))
        if result['status'] == 'passed':
            flash('Pipeline self-test passed: signed synthetic event ingested, incident created, notification outbox row written.')
        else:
            flash('Pipeline self-test FAILED: '
                  f"{result['checks']} {result['error']} "
                  'An ops notification was enqueued.')
        return redirect(url_for('selftest_page'))

    @app.route('/digest')
    @login_required
    def digest_page():
        c = conn()
        digest = phase10.build_digest(c, g.user)
        return render_template(
            'digest.html', digest=digest,
            text=phase10.digest_text(
                digest, include_entity_keys=True),
            channels=len(phase10.user_channels(c, g.user)),
            cfg=phase10.config())

    @app.route('/digest.pdf')
    @login_required
    def digest_pdf():
        c = conn()
        digest = phase10.build_digest(c, g.user)
        dbmod.audit(c, g.user['username'], 'weekly_digest_pdf',
                    f"week={digest['week']}")
        c.commit()
        return Response(
            text_pdf(phase10.digest_pdf_lines(digest),
                     title='Weekly security digest '
                           f"{digest['week']}"),
            mimetype='application/pdf', headers={
                'Content-Disposition':
                'attachment; filename=weekly-digest.pdf'})

    @app.route('/digest/send', methods=['POST'])
    @login_required
    @csrf_protect
    def digest_send():
        c = conn()
        try:
            result = phase10.send_digest(
                c, g.user, actor=g.user['username'])
            c.commit()
        except phase10.Phase10Error as exc:
            c.rollback()
            flash(str(exc))
            return redirect(url_for('digest_page'))
        if result['already_sent']:
            flash('This week’s digest was already sent to '
                  'your channels; it is not sent twice.')
        elif result['channels']:
            flash(f"Digest queued to {result['channels']} of your channel(s).")
        else:
            flash('You have no enabled notification channel of '
                  'your own yet, so nothing was queued. The PDF '
                  'download above still works.')
        return redirect(url_for('digest_page'))

    # --------------------------------------- enrichment (v3 Phase 4)
    @app.route('/enrichment')
    @role_required('Admin')
    def enrichment_page():
        c = conn()
        # Viewing status also re-checks database age (deduped ops
        # notification when stale); fail-open.
        try:
            enrich.check_geoip_age(c)
            c.commit()
        except Exception:
            c.rollback()
        targets = c.execute(
            'SELECT id, name FROM targets '
            'WHERE COALESCE(is_selftest,0)=0 ORDER BY name'
        ).fetchall()
        return render_template(
            'enrichment.html', status=enrich.status(c),
            allowlist=enrich.list_allowlist(c), targets=targets,
            geo_rules=enrich.GEO_RULE_IDS)

    @app.route('/enrichment/allowlist', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    def enrichment_allowlist_create():
        c = conn()
        target_raw = request.form.get('target_id', '')
        try:
            target_id = int(target_raw) if target_raw else None
        except ValueError:
            abort(400, 'bad target')
        if target_id is not None and c.execute(
                'SELECT 1 FROM targets WHERE id=?',
                (target_id,)).fetchone() is None:
            abort(400, 'unknown target')
        expires = request.form.get('expires_at', '')
        if expires and 'T' not in expires:
            expires += 'T23:59:59+00:00'
        try:
            enrich.add_allowlist(
                c, kind=request.form.get('kind', ''),
                value=request.form.get('value', ''),
                rule_id=request.form.get('rule_id', ''),
                target_id=target_id,
                reason=request.form.get('reason', ''),
                expires_at=expires, actor=g.user['username'])
        except enrich.EnrichError as exc:
            c.rollback()
            flash(str(exc))
            return redirect(url_for('enrichment_page'))
        c.commit()
        flash('Allowlist entry added. It suppresses only the '
              'selected geo rule(s) until it expires.')
        return redirect(url_for('enrichment_page'))

    @app.route('/enrichment/allowlist/<int:entry_id>/delete',
               methods=['POST'])
    @role_required('Admin')
    @csrf_protect
    def enrichment_allowlist_delete(entry_id):
        c = conn()
        if enrich.delete_allowlist(c, entry_id, g.user['username']):
            c.commit()
            flash('Allowlist entry removed.')
        else:
            flash('Allowlist entry not found.')
        return redirect(url_for('enrichment_page'))

    @app.route('/incidents/<int:incident_id>/reputation',
               methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    def incident_reputation_refresh(incident_id):
        c = conn()
        row = c.execute('SELECT target_id, source_ip FROM incidents '
                        'WHERE id=?', (incident_id,)).fetchone()
        if row is None or not scopemod.can_see(_scope(c),
                                               row['target_id']):
            abort(404)
        results = enrich.check_incident_reputation(
            c, incident_id, force_external=True)
        dbmod.audit(c, g.user['username'], 'reputation_refresh',
                    f'incident={incident_id} '
                    f'sources={len(results)}')
        c.commit()
        if results:
            flash('Reputation updated from local lists'
                  + (' and the external provider.'
                     if any(r['source'] == 'external'
                            for r in results) else '.'))
        else:
            flash('Reputation unavailable: no local list hit and '
                  'the external provider is off, unconfigured, '
                  'out of daily budget, or did not answer. '
                  'Nothing was blocked.')
        return redirect(url_for('incident_detail',
                                incident_id=incident_id))

    # ------------------------------------------------------------- lab mode
    def lab_only(view):
        @wraps(view)
        @role_required('Admin')
        def wrapped(*a, **kw):
            if not app.config['LAB_MODE']:
                abort(404)
            return view(*a, **kw)
        wrapped._policy_roles = ('Admin',)
        if getattr(view, '_policy_csrf', None) is not None:
            wrapped._policy_csrf = view._policy_csrf
        return wrapped

    def _lab_context(c):
        # Lab artifacts only (isolated files); production status
        # is shown read-only so the separation is visible.
        model_info, model_error = training.statistical_status(
            _lab_model_path('statistical'))
        runs = c.execute('SELECT * FROM lab_runs ORDER BY id DESC '
                         'LIMIT 10').fetchall()
        last_eval = None
        for run in runs:
            if run['action'] == 'evaluate':
                try:
                    last_eval = json.loads(run['detail'])
                except ValueError:
                    last_eval = None
                break
        ai_info, ai_error = training.ai_status(
            _lab_model_path('ai'))
        prod_ai_info, prod_ai_error = training.ai_status(
            app.config['AI_MODEL_PATH'])
        prod_stat_info, prod_stat_error = \
            training.statistical_status(app.config['MODEL_PATH'])
        last_ai_eval = None
        for run in runs:
            if run['action'] == 'evaluate_ai':
                try:
                    last_ai_eval = json.loads(run['detail'])
                except ValueError:
                    last_ai_eval = None
                break
        return {'model': model_info, 'model_error': model_error,
                'ai_model': ai_info, 'ai_error': ai_error,
                'prod_ai_model': prod_ai_info,
                'prod_ai_error': prod_ai_error,
                'prod_stat_model': prod_stat_info,
                'prod_stat_error': prod_stat_error,
                'sklearn_available': ai_anomaly.sklearn_available(),
                'runs': runs, 'last_eval': last_eval,
                'last_ai_eval': last_ai_eval}

    @app.route('/lab')
    @lab_only
    def lab():
        return render_template('lab.html', **_lab_context(conn()))

    @app.route('/lab/<action>', methods=['POST'])
    @lab_only
    @csrf_protect
    def lab_page_action(action):
        result = _run_lab_action(action)
        if isinstance(result, tuple):
            return result
        if isinstance(result, dict) and 'flagged_total' in result:
            flash(f"Evaluated {result['evaluated_events']} events, "
                  f"{result['flagged_total']} flagged "
                  f"({result.get('method', 'statistical')}). "
                  f"Nothing was blocked.")
        elif isinstance(result, dict):
            flash(result.get('note') or result.get('status') or 'Done.')
        else:
            flash(result)
        return redirect(url_for('lab'))

    def _run_lab_action(action):
        if action not in ('batch', 'rules', 'retrain', 'evaluate',
                          'retrain_ai', 'evaluate_ai', 'tests'):
            abort(404)
        c = conn()
        actor = g.user['username']

        def lab_validation(rows):
            synthetic = sum(1 for r in rows if r.get('synthetic'))
            ids = [r['id'] for r in rows if r.get('id') is not None]
            tied = 0
            # Chunked: a large lab dataset must not exceed the
            # SQLite bound-variable limit.
            for start in range(0, len(ids), 500):
                chunk = ids[start:start + 500]
                marks = ','.join('?' for _ in chunk)
                tied += c.execute(
                    'SELECT COUNT(DISTINCT ie.event_id) n FROM '
                    'incident_events ie JOIN incidents i '
                    'ON i.id=ie.incident_id '
                    f'WHERE ie.event_id IN ({marks}) AND '
                    "(COALESCE(NULLIF(i.status,''),'NEW') IN "
                    "('NEW','ACKNOWLEDGED','INVESTIGATING') OR "
                    'i.resolution_classification='
                    "'confirmed_security_incident')",
                    chunk).fetchone()['n']
            return training.validate_dataset(
                rows, synthetic_events=synthetic,
                incident_tied_events=tied)

        if action == 'retrain':
            if request.form.get('confirm_poison_warning') != 'yes' and \
                    request.args.get('confirm') != 'yes':
                return ({'error': 'confirm the baseline-poisoning warning '
                                  'first'}, 400)
            rows = [dict(r) for r in c.execute(
                'SELECT id,username,source_ip,event_type,service,'
                'outcome,ts,received_at,synthetic FROM events '
                'ORDER BY received_at')]
            model = anomaly.train(
                rows, window_label='all stored events (lab)',
                origin='lab', validation=lab_validation(rows))
            anomaly.save_model(model, _lab_model_path('statistical'))
            detail = (f"version={model['version']} "
                      f"events={model['training_events']} "
                      f"window={model['window_start']}.."
                      f"{model['window_end']} sha256={model['sha256'][:12]}")
            dbmod.audit(c, actor, 'lab_retrain', detail)
            c.execute('INSERT INTO lab_runs(action,actor,detail,created_at) '
                      'VALUES(?,?,?,?)',
                      ('retrain', actor, detail, dbmod.now_iso()))
            c.commit()
            return (f"Lab baseline retrained on "
                    f"{model['training_events']} stored events "
                    f"({model['version']}) into the isolated lab "
                    'artifact; the production model was not '
                    'touched. Promotion is explicit and validated '
                    'on the AI Anomaly Detection page.')

        if action in ('retrain_ai', 'evaluate_ai'):
            if action == 'retrain_ai':
                if request.form.get('confirm_poison_warning') != 'yes' and \
                        request.args.get('confirm') != 'yes':
                    return ({'error': 'confirm the baseline-poisoning '
                                      'warning first'}, 400)
                rows = [dict(r) for r in c.execute(
                    'SELECT * FROM events ORDER BY received_at')]
                try:
                    artifact = ai_anomaly.train(
                        rows,
                        window_label='all stored events (lab)',
                        origin='lab',
                        validation=lab_validation(rows))
                except ai_anomaly.SklearnMissing as exc:
                    return ({'error': str(exc)}, 409)
                except ValueError as exc:
                    return ({'error': str(exc)}, 409)
                ai_anomaly.save_model(artifact,
                                      _lab_model_path('ai'))
                detail = (f"version={artifact['version']} "
                          f"events={artifact['training_events']} "
                          f"window={artifact['window_start']}.."
                          f"{artifact['window_end']} "
                          f"sha256={artifact['sha256'][:12]}")
                dbmod.audit(c, actor, 'lab_retrain_ai', detail)
                c.execute('INSERT INTO lab_runs(action,actor,detail,'
                          'created_at) VALUES(?,?,?,?)',
                          ('retrain_ai', actor, detail, dbmod.now_iso()))
                c.commit()
                return (f"Lab AI model (Isolation Forest) trained "
                        f"on {artifact['training_events']} stored "
                        'events into the isolated lab artifact; '
                        'the production model was not touched. '
                        'Promotion is explicit and validated on '
                        'the AI Anomaly Detection page.')
            # evaluate_ai
            try:
                model = ai_anomaly.load_model(_lab_model_path('ai'))
            except FileNotFoundError:
                return ({'error': 'Lab AI model not trained yet; '
                                  'retrain the lab AI model first. '
                                  'Lab evaluation never uses the '
                                  'production artifact.'}, 409)
            except ai_anomaly.ModelIntegrityError as exc:
                dbmod.audit(c, actor, 'lab_evaluate_ai_refused', str(exc))
                c.commit()
                return ({'error': str(exc)}, 409)
            rows = [dict(r) for r in c.execute(
                'SELECT * FROM events ORDER BY received_at DESC '
                'LIMIT 5000')]
            flagged = ai_anomaly.evaluate(model, rows)
            incident_ids = detection.create_ai_incidents(c, flagged)
            payload = {'method': 'ai_anomaly',
                       'algorithm': 'Isolation Forest',
                       'model_version': model['artifact']['version'],
                       'evaluated_events': len(rows),
                       'flagged': flagged[:50],
                       'flagged_total': len(flagged),
                       'flagged_pct': round(
                           100 * len(flagged) / len(rows), 1) if rows else 0,
                       'incidents_created_or_updated': len(incident_ids),
                       'rule_state': detection.rule_state_label(
                           detection.rule_mode(c, 'ai_anomaly')),
                       'note': 'Lab AI flags for analyst review; '
                               'unusual is not proof of attack '
                               'and nothing was blocked. While '
                               'the ai_anomaly rule is in Monitor, '
                               'flags are shadow hits, not '
                               'incidents.'}
            dbmod.audit(c, actor, 'lab_evaluate_ai',
                        f"evaluated={len(rows)} flagged={len(flagged)} "
                        f"incidents={len(incident_ids)}")
            c.execute('INSERT INTO lab_runs(action,actor,detail,'
                      'created_at) VALUES(?,?,?,?)',
                      ('evaluate_ai', actor, json.dumps(payload),
                       dbmod.now_iso()))
            c.commit()
            return payload
        if action == 'evaluate':
            try:
                model = anomaly.load_model(_lab_model_path('statistical'))
            except FileNotFoundError:
                return ({'error': 'no lab model yet; retrain the '
                                  'lab baseline first (lab '
                                  'evaluation never uses the '
                                  'production artifact)'}, 409)
            except anomaly.ModelIntegrityError as exc:
                dbmod.audit(c, actor, 'lab_evaluate_refused', str(exc))
                c.commit()
                return ({'error': str(exc)}, 409)
            rows = [dict(r) for r in c.execute(
                'SELECT event_id,username,source_ip,event_type,ts,'
                'received_at,synthetic FROM events ORDER BY received_at')]
            flagged = anomaly.evaluate(model, rows)
            payload = {'method': 'statistical',
                       'model_version': model['version'],
                       'evaluated_events': len(rows),
                       'flagged': flagged[:50],
                       'flagged_total': len(flagged),
                       'note': 'Statistical flags for analyst review; '
                               'nothing was blocked.'}
            dbmod.audit(c, actor, 'lab_evaluate',
                        f"evaluated={len(rows)} flagged={len(flagged)}")
            c.execute('INSERT INTO lab_runs(action,actor,detail,created_at) '
                      'VALUES(?,?,?,?)',
                      ('evaluate', actor, json.dumps(payload),
                       dbmod.now_iso()))
            c.commit()
            return payload
        # batch / rules / tests: honest status, not fake execution
        dbmod.audit(c, actor, f'lab_{action}', 'synthetic-sample action')
        c.execute('INSERT INTO lab_runs(action,actor,detail,created_at) '
                  'VALUES(?,?,?,?)',
                  (action, actor, 'status check', dbmod.now_iso()))
        c.commit()
        return {'status': 'ok', 'action': action,
                'note': 'Historical metrics are synthetic-sample results, '
                        'never live performance.'}

    @app.route('/api/lab/<action>', methods=['POST'])
    @lab_only
    @csrf_protect
    def lab_action(action):
        result = _run_lab_action(action)
        if isinstance(result, tuple):
            return result
        if isinstance(result, str):
            return {'status': 'ok', 'action': action, 'message': result}
        return result

    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(500)
    def error_page(error):
        code = getattr(error, 'code', 500) or 500
        if request.path.startswith('/api/'):
            return {'error': {403: 'forbidden', 404: 'not found',
                              500: 'internal error'}.get(
                                  code, 'error')}, code
        messages = {
            403: ('Forbidden',
                  'Your role cannot open this page. Nothing was '
                  'changed.'),
            404: ('Not found',
                  'This page does not exist, or it is outside '
                  'your assigned target scope.'),
            500: ('Something went wrong',
                  'The dashboard hit an internal error. The '
                  'incident data is untouched; try again, and '
                  'check System Health if it persists.'),
        }
        title, detail = messages.get(code, messages[500])
        return render_template('error.html', code=code, title=title,
                               detail=detail), code

    @app.errorhandler(413)
    def too_large(_e):
        # Same per-IP coalescing as unauthenticated ingest
        # failures: an oversized-body flood must not force a
        # counter write per request (pre-push audit).
        bucket = app.extensions.get('ingest_failure_bucket')
        if bucket is None or bucket.should_record(client_ip()):
            c = dbmod.connect(app.config['DB_PATH'])
            try:
                dbmod.bump(c, 'dropped_events')
                try:
                    analytics.record(c, 0, 'dropped_too_large')
                except Exception:
                    pass
                c.commit()
            finally:
                c.close()
        return {'error': 'request body too large'}, 413

    # Retry detections queued by a previous crash (bounded).
    try:
        _drain_conn = dbmod.connect(app.config['DB_PATH'])
        try:
            _drain_detection_queue(_drain_conn, limit=20)
        finally:
            _drain_conn.close()
    except Exception:
        pass

    # Periodic detection-queue drain (pre-push audit): without
    # it, a queued detection only retried on the next ingest or
    # restart, so a quiet target could sit undetected. Lease-
    # guarded with the scheduler lease pattern (exactly one
    # worker drains); never started in tests. There is
    # deliberately no ingest backpressure/429 when the queue
    # grows: accepting and durably queueing the event is safer
    # than refusing telemetry; depth is visible on /status and
    # /api/v2/status (detection_queue pending/failed).
    app.extensions['detection_drain_thread'] = None
    if not app.config.get('TESTING') and \
            _ops_cfg['scheduler_enabled']:
        _drain_owner = f"{os.getpid()}:detection-drain"
        _drain_stop = threading.Event()
        app.extensions['detection_drain_stop'] = _drain_stop

        def _detection_drain_loop():
            while not _drain_stop.wait(
                    app.config['DETECTION_DRAIN_SECONDS']):
                conn_d = dbmod.connect(app.config['DB_PATH'])
                try:
                    if not scheduler.acquire_named_lease(
                            conn_d, 'detection_drain',
                            _drain_owner, seconds=120):
                        continue
                    try:
                        for _ in range(5):
                            results = _drain_detection_queue(
                                conn_d, limit=50)
                            if len(results) < 50:
                                break
                    finally:
                        scheduler.release_named_lease(
                            conn_d, 'detection_drain',
                            _drain_owner)
                except Exception:
                    app.logger.exception(
                        'detection queue drain failed; will retry')
                finally:
                    conn_d.close()

        _thread = threading.Thread(
            target=_detection_drain_loop,
            name='detection-drain', daemon=True)
        _thread.start()
        app.extensions['detection_drain_thread'] = _thread

    return app


def _bootstrap_admin(app):
    username = os.environ.get('SIEM_ADMIN_USERNAME')
    password = os.environ.get('SIEM_ADMIN_PASSWORD')
    if not username or not password:
        return
    username, error = validate_username(username)
    if error or validate_password(password, username or ''):
        app.logger.error('SIEM_ADMIN_* bootstrap rejected: invalid '
                         'username or weak password.')
        return
    c = dbmod.connect(app.config['DB_PATH'])
    try:
        if c.execute('SELECT COUNT(*) n FROM users').fetchone()['n'] == 0:
            c.execute(
                'INSERT INTO users(username,password_hash,role,created_at) '
                'VALUES(?,?,?,?)',
                (username, hash_password(password), 'Admin',
                 dbmod.now_iso()))
            dbmod.audit(c, username, 'bootstrap_admin_created')
            c.commit()
    finally:
        c.close()


def create_user(db_path, username, password, role):
    if role not in ROLES:
        raise ValueError(f'role must be one of {ROLES}')
    username, error = validate_username(username)
    if error:
        raise ValueError(error)
    error = validate_password(password, username)
    if error:
        raise ValueError(error)
    dbmod.init_db(db_path)
    c = dbmod.connect(db_path)
    try:
        if c.execute('SELECT 1 FROM users WHERE lower(username)=lower(?)',
                     (username,)).fetchone():
            raise ValueError('username already exists')
        c.execute('INSERT INTO users(username,password_hash,role,created_at) '
                  'VALUES(?,?,?,?)',
                  (username, hash_password(password), role,
                   dbmod.now_iso()))
        dbmod.audit(c, username, 'user_created', role)
        c.commit()
    finally:
        c.close()


def main():
    app = create_app()
    host = os.environ.get('SIEM_HOST', '127.0.0.1')
    port = int(os.environ.get('SIEM_PORT', '5000'))
    if host != '127.0.0.1':
        app.logger.warning('Binding to %s exposes the dashboard beyond '
                           'localhost; put it behind HTTPS and a firewall.',
                           host)
    try:
        from waitress import serve
    except ImportError as exc:
        raise SystemExit(
            'Production server missing. Install requirements and run via '
            'gunicorn/waitress; the Flask development server is disabled.'
        ) from exc
    serve(app, host=host, port=port, threads=4)


if __name__ == '__main__':
    main()
