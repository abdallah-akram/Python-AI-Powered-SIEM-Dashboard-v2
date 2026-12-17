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
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, Response, abort, flash, g, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import (ai_anomaly, anomaly, cases, db as dbmod, detection,
               enrich, entities, llm_guardrails, mfa, notify, ops,
               phase10, risk, scheduler, scope as scopemod,
               services, training, webdetect)
from .detection import evaluate_event
from .redactor import redact_mapping, redact_text
from .report import case_pdf, incidents_pdf, text_pdf

ROLES = ('Admin', 'Analyst', 'Viewer')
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
                'usage_unit_kind': 32, 'honeytoken_key': 256}
EVENT_TYPES = {
    'http_request', 'page_view', 'login_success', 'login_failed',
    'privilege_change', 'data_export', 'connector_heartbeat',
    'db_login_failed', 'db_grant',
    'db_revoke', 'db_drop', 'db_alter', 'db_bulk_export', 'db_query',
    'db_injection_pattern', 'honeytoken_access',
} | services.ALL_SERVICE_EVENT_TYPES
# MITRE ATT&CK tactics in kill-chain order; technique -> primary tactic for
# the techniques our rules actually emit. The heatmap shows techniques
# OBSERVED in incidents, never claimed detection coverage.
TACTICS = ('Reconnaissance', 'Resource Development', 'Initial Access',
           'Execution', 'Persistence', 'Privilege Escalation',
           'Defense Evasion', 'Credential Access', 'Discovery',
           'Lateral Movement', 'Collection', 'Command and Control',
           'Exfiltration', 'Impact')
TECHNIQUE_TACTIC = {
    'T1110': 'Credential Access', 'T1078': 'Initial Access',
    'T1068': 'Privilege Escalation', 'T1048': 'Exfiltration',
    'T1485': 'Impact', 'T1565': 'Impact', 'T1190': 'Initial Access',
    'T1595': 'Reconnaissance', 'T1498': 'Impact',
    'T1059': 'Execution', 'T1059.007': 'Execution',
    'T1204': 'Execution',
}

# Internal category codes stay in the DB/API/filters for compatibility;
# everything a person sees uses the famous vulnerability name first, with
# a simple explanation of what happened underneath it.
CATEGORY_LABELS = {
    'A01': ('Broken Access Control',
            'someone reached data or pages that are not theirs'),
    'A02': ('Cryptographic Failures',
            'secrets or data not protected properly (not visible in logs)'),
    'A03': ('Injection',
            'attacker input was treated as a command or query '
            '(SQLi, XSS, command injection)'),
    'A04': ('Insecure Design',
            'the feature itself was designed without safety checks '
            '(only probing visible)'),
    'A05': ('Security Misconfiguration',
            'settings left open or default '
            '(scanner probing sensitive paths)'),
    'A06': ('Vulnerable and Outdated Components',
            'old libraries with known flaws (not visible in logs)'),
    'A07': ('Identification and Authentication Failures',
            'weak login checks (brute force, stuffing, spraying)'),
    'A08': ('Software and Data Integrity Failures',
            'updates or data changed without verification '
            '(not visible in logs)'),
    'A09': ('Security Logging and Monitoring Failures',
            'attacks happen with nobody watching (this SIEM covers it)'),
    'A10': ('Server-Side Request Forgery (SSRF)',
            'server was tricked into calling internal addresses'),
    'DDoS': ('Denial of Service (DDoS)',
             'flooding the site so real users cannot reach it'),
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
        COOKIE_SECURE=_env_bool('SIEM_COOKIE_SECURE', False),
        TRUSTED_PROXIES={p.strip() for p in
                         os.environ.get('SIEM_TRUSTED_PROXIES', '').split(',')
                         if p.strip()},
        INGEST_RATE_PER_MIN=int(os.environ.get('SIEM_INGEST_RATE_PER_MIN', '1000')),
        LOGIN_MAX_ATTEMPTS=int(os.environ.get('SIEM_LOGIN_MAX_ATTEMPTS', '5')),
        SETUP_MAX_ATTEMPTS=int(os.environ.get('SIEM_SETUP_MAX_ATTEMPTS', '5')),
        MODEL_PATH=os.environ.get(
            'SIEM_MODEL_PATH',
            os.path.join(data_dir, 'models', 'stat_baseline.json')),
        AI_MODEL_PATH=os.environ.get(
            'SIEM_AI_MODEL_PATH',
            os.path.join(data_dir, 'models', 'ai_isolation_forest.json')),
        RETENTION_DAYS=int(os.environ.get('SIEM_RETENTION_DAYS', '0')),
        # Production training guardrails + monitor-mode period
        # (v3 Phase 1; see training.py / detection.py).
        TRAIN_MIN_EVENTS=training.min_events(),
        TRAIN_MIN_SPAN_DAYS=training.min_span_days(),
        RULE_MONITOR_DAYS=detection.monitor_days(),
        # Notifications (v3 Phase 3; see notify.py). The encryption
        # key is required only when channels are used; the worker
        # thread runs unless TESTING or SIEM_NOTIFY_WORKER=0.
        SIEM_ENCRYPTION_KEY=os.environ.get('SIEM_ENCRYPTION_KEY', ''),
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
        # SIEM_REQUIRE_MFA=off: login is unchanged until an
        # operator explicitly requires MFA for a role class.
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
    app.config['SESSION_COOKIE_SECURE'] = app.config['COOKIE_SECURE']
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
        _seed.commit()
    finally:
        _seed.close()
    app.logger.warning(
        'SIEM database: %s (data dir: %s). Attach a persistent '
        'volume to the data dir or redeploys will wipe it.',
        app.config['DB_PATH'], app.config['DATA_DIR'])
    _bootstrap_admin(app)
    _mfa_boot = mfa.resolve_config(
        {key: app.config.get(key) for key in mfa.CONFIG_KEYS})
    if not _mfa_boot['require_valid']:
        app.logger.warning(
            'SIEM_REQUIRE_MFA=%r is not one of off/admin/'
            'admin_analyst/all; treating it as off so nobody is '
            'locked out by a typo.', _mfa_boot['require_raw'])
    if _mfa_boot['require'] != 'off' and not \
            notify.encryption_configured(
                {'encryption_key':
                 app.config.get('SIEM_ENCRYPTION_KEY', '')}):
        app.logger.warning(
            'SIEM_REQUIRE_MFA=%s but SIEM_ENCRYPTION_KEY is not '
            'set/valid: required users cannot enrol until it is. '
            'Set it (cli notify-keygen) before requiring MFA.',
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

    login_attempts = defaultdict(deque)   # (ip, username) -> timestamps
    setup_attempts = defaultdict(deque)   # ip -> timestamps
    ingest_hits = defaultdict(deque)      # key_id -> timestamps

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
        return resp

    app.template_filter('category_label')(category_label)
    app.template_filter('web_category_label')(web_category_label)
    app.template_filter('pattern_label')(
        lambda value: (value or '').replace('_', ' '))

    @app.context_processor
    def _ctx():
        # Explicit empty state for non-Admins with no assigned
        # target: pages say so instead of looking broken/empty.
        no_targets = (g.user is not None
                      and not scopemod.is_admin(g.user)
                      and not scopemod.visible_target_ids(conn(), g.user))
        try:
            geo_attribution = enrich.attribution()
        except Exception:
            geo_attribution = ''
        return {'user': g.user, 'lab_mode': app.config['LAB_MODE'],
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
        return wrapped

    def role_required(*roles):
        def deco(view):
            @wraps(view)
            @login_required
            def wrapped(*a, **kw):
                if g.user['role'] not in roles:
                    abort(403)
                return view(*a, **kw)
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
        flash('This action needs a fresh MFA code. Confirm it, '
              'then repeat the action. / هذا الإجراء يحتاج رمز '
              'تحقق حديثًا؛ أكّده ثم كرر الإجراء.')
        return redirect(url_for('mfa_stepup', next=nxt))

    def stepup_required(view):
        @wraps(view)
        def wrapped(*a, **kw):
            gate = _stepup_gate()
            if gate is not None:
                return gate
            return view(*a, **kw)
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
        return mfa.resolve_config(
            {key: app.config.get(key) for key in mfa.CONFIG_KEYS})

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

    def _run_model_detectors(c, event):
        """Score one stored event with the trained models, if any.
        Returns incident ids touched (monitor-mode rules record
        shadow hits instead and contribute none)."""
        touched = []
        row = dict(event)
        ai_model, ai_error = _load_model_cached(
            'ai', app.config['AI_MODEL_PATH'], ai_anomaly.load_model)
        if ai_error:
            _audit_model_refusal(c, 'ai', ai_error)
        elif ai_model is not None:
            try:
                flagged = ai_anomaly.evaluate(ai_model, [row])
                touched += detection.create_ai_incidents(c, flagged)
            except Exception:
                app.logger.exception('AI detector failed on ingest')
        stat_model, stat_error = _load_model_cached(
            'statistical', app.config['MODEL_PATH'], anomaly.load_model)
        if stat_error:
            _audit_model_refusal(c, 'statistical', stat_error)
        elif stat_model is not None:
            try:
                flagged = anomaly.evaluate(stat_model, [row])
                touched += detection.create_statistical_incidents(
                    c, flagged)
            except Exception:
                app.logger.exception(
                    'statistical detector failed on ingest')
        return touched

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
        key = client_ip()
        now = time.time()
        attempts = setup_attempts[key]
        while attempts and attempts[0] < now - 900:
            attempts.popleft()
        if len(attempts) >= app.config['SETUP_MAX_ATTEMPTS']:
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
            attempts.append(now)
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
                (username, generate_password_hash(password), 'Admin',
                 dbmod.now_iso()))
            user = c.execute('SELECT * FROM users WHERE id=?',
                             (cur.lastrowid,)).fetchone()
            dbmod.audit(c, username, 'first_admin_created',
                        'one-time setup completed')
            c.commit()
        except Exception:
            c.rollback()
            raise
        setup_attempts.pop(key, None)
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
            key = (client_ip(), username)
            now = time.time()
            attempts = login_attempts[key]
            while attempts and attempts[0] < now - 300:
                attempts.popleft()
            if len(attempts) >= app.config['LOGIN_MAX_ATTEMPTS']:
                return render_template('login.html',
                                       error='Too many attempts; wait and retry.'), 429
            user = conn().execute(
                'SELECT * FROM users WHERE lower(username)=lower(?)',
                (username,)).fetchone()
            if user and not user['disabled'] and check_password_hash(
                    user['password_hash'], password):
                login_attempts.pop(key, None)
                nxt = _safe_next(request.args.get('next', ''),
                                 url_for('index'))
                return _post_password(user, nxt)
            attempts.append(now)
            return render_template('login.html',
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
                _start_session(
                    user,
                    mfa_verified=bool(session.get('mfa_verified')))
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
                    (generate_password_hash(new), g.user['id']))
                dbmod.audit(c, g.user['username'], 'password_change')
                c.commit()
                user = c.execute('SELECT * FROM users WHERE id=?',
                                 (g.user['id'],)).fetchone()
                _start_session(
                    user,
                    mfa_verified=bool(session.get('mfa_verified')))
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
        try:
            secret, uri = mfa.begin_enrollment(
                c, user, app.config.get('SIEM_ENCRYPTION_KEY', ''),
                _mfa_cfg()['issuer'])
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
                app.config.get('SIEM_ENCRYPTION_KEY', ''))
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
            client_ip(), _mfa_cfg())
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
            client_ip(), _mfa_cfg())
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
            client_ip(), _mfa_cfg())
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
                    (username, generate_password_hash(password), role,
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
                    (generate_password_hash(password), user_id))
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
        if '.' not in api_key:
            return {'error': 'missing or malformed API key'}, 401
        key_id, secret = api_key.split('.', 1)
        target = c.execute(
            'SELECT * FROM targets WHERE key_id=? AND revoked=0',
            (key_id,)).fetchone()
        if target is None:
            return {'error': 'unknown or revoked API key'}, 401
        digest = hashlib.sha256(
            (target['key_salt'] + secret).encode()).hexdigest()
        if not hmac.compare_digest(digest, target['key_hash']):
            return {'error': 'invalid API key'}, 401
        # anti-replay: timestamp within 5 minutes
        try:
            ts = int(timestamp)
        except ValueError:
            return {'error': 'bad X-Timestamp'}, 400
        if abs(time.time() - ts) > 300:
            return {'error': 'timestamp outside anti-replay window'}, 400
        body = request.get_data(cache=True) or b''
        expected = hmac.new(api_key.encode(),
                            timestamp.encode() + b'.' + body,
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            return {'error': 'bad signature'}, 401
        # per-key rate limit
        now = time.time()
        hits = ingest_hits[key_id]
        while hits and hits[0] < now - 60:
            hits.popleft()
        if len(hits) >= app.config['INGEST_RATE_PER_MIN']:
            dbmod.bump(c, 'dropped_events')
            c.commit()
            return {'error': 'rate limit exceeded'}, 429
        hits.append(now)
        try:
            payload = json.loads(body.decode('utf-8'))
            if not isinstance(payload, dict):
                raise ValueError('payload must be an object')
        except (ValueError, UnicodeDecodeError):
            dbmod.bump(c, 'parse_errors')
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
        payload = redact_mapping(payload)
        # payload target_id is NEVER trusted. payload source_ip is
        # accepted only from this HMAC-authenticated connector and
        # only after validation (see actor_ip); the ingest connection
        # address is kept separately in ingest_ip.
        event_id = str(payload.get('event_id', ''))
        event_type = str(payload.get('event_type', ''))
        if not event_id or event_type not in EVENT_TYPES:
            dbmod.bump(c, 'parse_errors')
            c.commit()
            return {'error': 'event_id and a known event_type are required'}, 400
        for field, limit in FIELD_LIMITS.items():
            if len(str(payload.get(field, ''))) > limit:
                return {'error': f'field {field} too long'}, 400
        if isinstance(payload.get('query_params'), dict) and (
                len(payload['query_params']) > webdetect.MAX_PARAMS
                or any(len(str(k)) > webdetect.MAX_PARAM_NAME
                       or len(str(v)) > webdetect.MAX_VALUE_SCAN
                       for k, v in payload['query_params'].items())):
            return {'error': 'query_params too large'}, 400
        ts_iso = str(payload.get('timestamp') or dbmod.now_iso())[:40]
        try:
            datetime.fromisoformat(ts_iso.replace('Z', '+00:00'))
        except ValueError:
            return {'error': 'bad event timestamp'}, 400
        rows_returned = payload.get('rows_returned')
        if rows_returned is not None and not isinstance(rows_returned, int):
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
               honeytoken_key_hash)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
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
             honeytoken_key_hash))
        if cur.rowcount == 0:  # duplicate event_id: idempotent
            c.commit()
            return {'status': 'duplicate', 'event_id': event_id}, 200
        event = c.execute('SELECT * FROM events WHERE event_id=?',
                          (event_id,)).fetchone()
        # Phase 4 enrichment (local MMDB, cache-first, fail-open):
        # absent databases/private IPs leave the event untouched.
        enrich.enrich_event(c, event)
        event = c.execute('SELECT * FROM events WHERE event_id=?',
                          (event_id,)).fetchone()
        # Phase 7: auto-discover this service as an (unconfirmed)
        # asset and auto-resolve any open silence incident for it
        # now that activity resumed, in the ingest transaction.
        cases.note_activity(c, target['id'], svc['service'])
        incident_ids = evaluate_event(c, event)
        incident_ids += _run_model_detectors(c, event)
        c.execute('UPDATE targets SET last_used_at=? WHERE id=?',
                  (dbmod.now_iso(), target['id']))
        dbmod.bump(c, 'ingested_events')
        c.commit()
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

    def _soc_stats(c, window, scope):
        """Every Live-page statistic, from real DB rows in the window.

        Events are windowed by received_at, incidents by first_seen.
        Percentages always carry their definition in the template.
        ``scope`` is required (Phase 2): every event, incident,
        target, KPI, facet and aggregate below is computed only from
        rows in scope. Global ingest counters (dropped/parse/
        ingested) cannot be split per target, so they are shown to
        Admins only and are None for scoped users (DECISIONS #13).
        """
        now = datetime.now(timezone.utc)
        window_s = WINDOWS[window]
        cutoff = now - timedelta(seconds=window_s) if window_s else None
        counters = dbmod.counters(c) if scope is None else None
        health = _target_health(c, scope)
        target_names = {h['id']: h['name'] for h in health}

        ev_clause, ev_params = scopemod.clause('target_id', scope)
        # Phase 10: pipeline self-test data never enters KPIs.
        ev_clause += (' AND COALESCE(target_id,-1) NOT IN '
                      '(SELECT id FROM targets WHERE is_selftest=1)')
        events = [dict(r) for r in c.execute(
            'SELECT id,target_id,ts,received_at,username,source_ip,'
            'event_type,http_status,synthetic,web_category,path_template,service '
            f'FROM events WHERE {ev_clause} '
            'ORDER BY received_at, id', ev_params)]
        incidents = [dict(r) for r in c.execute(
            f'SELECT * FROM incidents WHERE {ev_clause} '
            'ORDER BY first_seen, id', ev_params)]
        for e in events:
            e['_at'] = _parse_ts(e['received_at'])
        for i in incidents:
            i['_at'] = _parse_ts(i['first_seen'])
            i['target_name'] = target_names.get(i['target_id'], '—')
        ev = [e for e in events if e['_at'] and
              (cutoff is None or e['_at'] >= cutoff)]
        inc = [i for i in incidents if i['_at'] and
               (cutoff is None or i['_at'] >= cutoff)]
        total_ev, total_inc = len(ev), len(inc)
        open_inc = [i for i in incidents if i['disposition'] == 'OPEN']
        active_inc = [i for i in incidents
                      if i['disposition'] in ('OPEN', 'INVESTIGATING')]

        # ---- time buckets (30) for velocity + severity trend -------------
        if window_s:
            span_s, start = window_s, cutoff
        else:
            stamps = [e['_at'] for e in ev] + [i['_at'] for i in inc]
            start = min(stamps) if stamps else now - timedelta(hours=1)
            span_s = max(60, (now - start).total_seconds())
        n_buckets = 30
        bucket_s = span_s / n_buckets

        def bucket_idx(ts):
            idx = int((ts - start).total_seconds() // bucket_s)
            return idx if 0 <= idx < n_buckets else None

        total_b = [0] * n_buckets
        failed_b = [0] * n_buckets
        inc_b = [0] * n_buckets
        sev_b = {s: [0] * n_buckets for s in SEVERITIES}
        for e in ev:
            idx = bucket_idx(e['_at'])
            if idx is None:
                continue
            total_b[idx] += 1
            if e['event_type'] == 'login_failed':
                failed_b[idx] += 1
        for i in inc:
            idx = bucket_idx(i['_at'])
            if idx is None:
                continue
            inc_b[idx] += 1
            if i['severity'] in sev_b:
                sev_b[i['severity']][idx] += 1
        bucket_label = (f'{bucket_s:.0f}s buckets' if bucket_s < 120
                        else f'{bucket_s / 60:.0f}m buckets')
        window_label = {'15m': 'last 15 minutes', '1h': 'last 1 hour',
                        '24h': 'last 24 hours',
                        'all': 'all recorded data'}[window]
        paths = _series_paths([total_b, failed_b, inc_b])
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
            ],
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
        sev_counts = {s: sum(1 for i in inc if i['severity'] == s)
                      for s in SEVERITIES}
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
        failed_total = sum(1 for e in ev
                           if e['event_type'] == 'login_failed')
        synthetic_n = sum(1 for e in ev if e['synthetic'])
        parse_errors = (counters.get('parse_errors', 0)
                        if counters is not None else None)
        crit_high_open = sum(1 for i in open_inc
                             if i['severity'] in ('critical', 'high'))
        stats = {
            'crit_high_pct': _pct(crit_high_open, len(open_inc)),
            'connected_pct': _pct(connected, targets_n),
            'parse_rate_pct': (_pct(parse_errors,
                                    len(events) + parse_errors)
                               if parse_errors is not None else None),
            'failed_share_pct': _pct(failed_total, total_ev),
            'synthetic_share_pct': _pct(synthetic_n, total_ev),
            'failed_total': failed_total,
            'spark_events': _spark(total_b),
            'spark_incidents': _spark(inc_b),
            'spark_failed': _spark(failed_b),
            'wave_failed': _spark(failed_b, width=320, height=84),
            'spark_flat': _spark([0] * n_buckets),
        }
        kpis = {'events': total_ev, 'events_all': len(events),
                'open_incidents': len(open_inc), 'targets': targets_n,
                'counters': counters}

        # ---- overall risk gauge -------------------------------------------
        # Documented formula: 0.6*highest open risk + 0.4*mean open risk.
        if open_inc:
            risks = [i['risk_score'] for i in open_inc]
            risk_score = round(0.6 * max(risks)
                               + 0.4 * (sum(risks) / len(risks)))
        else:
            risk_score = 0
        gauge_arc = 251.3  # pi*80 semicircle
        risk = {'score': risk_score,
                'level': ('critical' if risk_score >= 80 else
                          'high' if risk_score >= 60 else
                          'medium' if risk_score >= 35 else
                          'low' if risk_score > 0 else 'none'),
                'dash': round(gauge_arc * risk_score / 100, 1),
                'gap': round(gauge_arc * (1 - risk_score / 100), 1),
                'open_n': len(open_inc),
                'max_risk': max([i['risk_score'] for i in open_inc],
                                default=0),
                'mean_risk': round(sum(i['risk_score'] for i in open_inc)
                                   / len(open_inc), 1) if open_inc else 0}

        # ---- MITRE tactic heatmap (observed in incidents) -----------------
        tactic_counts = {t: 0 for t in TACTICS}
        technique_counts = {}
        for i in inc:
            seen_tactics = set()
            for tech in [t.strip() for t in (i['mitre'] or '').split(',')
                         if t.strip()]:
                technique_counts[tech] = technique_counts.get(tech, 0) + 1
                tactic = TECHNIQUE_TACTIC.get(tech)
                if tactic and tactic not in seen_tactics:
                    tactic_counts[tactic] += 1
                    seen_tactics.add(tactic)
        tactic_peak = max(tactic_counts.values()) if tactic_counts else 0
        mitre = [{'tactic': t, 'n': tactic_counts[t],
                  'pct': _pct(tactic_counts[t], total_inc),
                  'level': (0 if not tactic_counts[t] else
                            min(4, 1 + int(3 * tactic_counts[t]
                                           / tactic_peak)))}
                 for t in TACTICS]
        top_techniques = sorted(technique_counts.items(),
                                key=lambda kv: -kv[1])[:6]

        # ---- top entities + entity risk -----------------------------------
        def top_list(key_fn, limit=6):
            counts = {}
            for e in ev:
                key = key_fn(e)
                if key:
                    counts[key] = counts.get(key, 0) + 1
            peak = max(counts.values()) if counts else 0
            return [{'name': k, 'n': n, 'pct': _pct(n, total_ev),
                     'width': round(100 * n / peak) if peak else 0}
                    for k, n in sorted(counts.items(),
                                       key=lambda kv: -kv[1])[:limit]]

        top_ips = top_list(lambda e: e['source_ip'])
        top_users = top_list(lambda e: e['username'])
        top_targets = top_list(
            lambda e: target_names.get(e['target_id'], ''))
        entity = {}
        for i in inc:
            for kind, name in (('user', i['username']),
                               ('ip', i['source_ip'])):
                if not name:
                    continue
                row = entity.setdefault((kind, name),
                                        {'kind': kind, 'name': name, 'n': 0,
                                         'risk_sum': 0, 'max_risk': 0})
                row['n'] += 1
                row['risk_sum'] += i['risk_score']
                row['max_risk'] = max(row['max_risk'], i['risk_score'])
        entity_risk = sorted(entity.values(),
                             key=lambda r: -r['risk_sum'])[:6]
        for row in entity_risk:
            row['mean_risk'] = round(row['risk_sum'] / row['n'], 1)

        # ---- authentication ------------------------------------------------
        auth_success = sum(1 for e in ev
                           if e['event_type'] == 'login_success')
        failures_before = {}
        success_after_failures = 0
        for e in ev:  # ev is chronological
            key = (e['target_id'], e['username'])
            if e['event_type'] == 'login_failed' and e['username']:
                failures_before[key] = failures_before.get(key, 0) + 1
            elif e['event_type'] == 'login_success' and e['username']:
                if failures_before.get(key, 0) >= 3:
                    success_after_failures += 1
        auth = {'success': auth_success, 'failed': failed_total,
                'total': auth_success + failed_total,
                'success_pct': _pct(auth_success,
                                    auth_success + failed_total),
                'failed_pct': _pct(failed_total,
                                   auth_success + failed_total),
                'success_after_failures': success_after_failures,
                'distinct_failed_users': len(
                    {e['username'] for e in ev
                     if e['event_type'] == 'login_failed' and e['username']}),
                'distinct_failed_ips': len(
                    {e['source_ip'] for e in ev
                     if e['event_type'] == 'login_failed'
                     and e['source_ip']})}

        # ---- incident operations -------------------------------------------
        dispositions = ('OPEN', 'INVESTIGATING', 'CONTAINED',
                        'FALSE_POSITIVE')
        funnel = [{'disposition': d,
                   'n': sum(1 for i in inc if i['disposition'] == d),
                   'pct': _pct(sum(1 for i in inc
                                   if i['disposition'] == d), total_inc)}
                  for d in dispositions]
        aging_defs = (('< 15m', 900), ('15m–1h', 3600),
                      ('1h–24h', 86400), ('> 24h', None))
        aging = []
        for label, limit in aging_defs:
            n = 0
            for i in active_inc:
                if not i['_at']:
                    continue
                age = (now - i['_at']).total_seconds()
                lower = {'< 15m': 0, '15m–1h': 900,
                         '1h–24h': 3600, '> 24h': 86400}[label]
                if age >= lower and (limit is None or age < limit):
                    n += 1
            aging.append({'label': label, 'n': n,
                          'pct': _pct(n, len(active_inc))})
        oldest_open = min([i['_at'] for i in open_inc if i['_at']],
                          default=None)
        ops = {'funnel': funnel, 'aging': aging,
               'active_n': len(active_inc),
               'mean_risk_window': round(
                   sum(i['risk_score'] for i in inc) / total_inc, 1)
               if total_inc else 0,
               'oldest_open_age': _age_label(
                   (now - oldest_open).total_seconds())
               if oldest_open else 'none open',
               'synthetic_inc_pct': _pct(
                   sum(1 for i in inc if i['synthetic']), total_inc)}

        # ---- detector hits + database activity ------------------------------
        rule_counts = {}
        for i in inc:
            key = (i['title'], i['method'])
            rule_counts[key] = rule_counts.get(key, 0) + 1
        rule_peak = max(rule_counts.values()) if rule_counts else 0
        detectors = [{'title': t, 'method': m, 'n': n,
                      'pct': _pct(n, total_inc),
                      'width': round(100 * n / rule_peak) if rule_peak else 0}
                     for (t, m), n in sorted(rule_counts.items(),
                                             key=lambda kv: -kv[1])[:7]]
        db_types = ('db_login_failed', 'db_grant', 'db_revoke', 'db_drop',
                    'db_alter', 'db_bulk_export', 'db_query',
                    'db_injection_pattern', 'honeytoken_access')
        db_counts = {t: sum(1 for e in ev if e['event_type'] == t)
                     for t in db_types}
        db_total = sum(db_counts.values())
        db_peak = max(db_counts.values()) if db_counts else 0
        db_panel = {'total': db_total,
                    'share_pct': _pct(db_total, total_ev),
                    'rows': [{'type': t, 'label': t.replace('_', ' '),
                              'n': db_counts[t],
                              'pct': _pct(db_counts[t], db_total),
                              'width': round(100 * db_counts[t] / db_peak)
                              if db_peak else 0,
                              'hot': t in ('honeytoken_access',
                                           'db_bulk_export', 'db_grant',
                                           'db_drop',
                                           'db_injection_pattern')}
                             for t in db_types if db_counts[t]],
                    'hot_incidents': [i for i in reversed(inc)
                                      if i['title'] in (
                                          'Honeytoken table accessed',
                                          'Bulk database export',
                                          'Database privilege GRANT',
                                          'Database DROP statement',
                                          'SQL injection pattern in DB '
                                          'audit event')][:5]}

        # ---- weekday x hour heatmap -----------------------------------------
        heat = [[0] * 24 for _ in range(7)]
        for e in ev:
            if e['_at']:
                heat[e['_at'].weekday()][e['_at'].hour] += 1
        heat_peak = max([max(row) for row in heat] + [0])
        heatmap = [{'day': day,
                    'cells': [{'hour': h, 'n': heat[d][h],
                               'level': 0 if not heat[d][h] else
                               min(4, 1 + int(3 * heat[d][h] / heat_peak))}
                              for h in range(24)]}
                   for d, day in enumerate(
                       ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'))]
        distinct_days = len({e['_at'].date() for e in ev if e['_at']})

        # ---- ingest health + ticker + bars ----------------------------------
        last_event = max([e['_at'] for e in events if e['_at']],
                         default=None)
        ingest = {'events_per_min': sum(
                      1 for e in events if e['_at'] and
                      e['_at'] >= now - timedelta(minutes=1)),
                  'dropped': (counters.get('dropped_events', 0)
                              if counters is not None else None),
                  'parse_errors': parse_errors,
                  'ingested_total': (counters.get('ingested_events', 0)
                                     if counters is not None else None),
                  'last_event_age': _age_label(
                      (now - last_event).total_seconds())
                  if last_event else 'never',
                  'targets': health}
        ticker = [i for i in reversed(incidents)
                  if i['severity'] == 'critical'
                  and i['disposition'] in ('OPEN', 'INVESTIGATING')][:5]
        type_counts = {}
        for e in ev:
            type_counts[e['event_type']] = \
                type_counts.get(e['event_type'], 0) + 1
        type_peak = max(type_counts.values()) if type_counts else 0
        bars = [{'type': t, 'n': n, 'pct': _pct(n, total_ev),
                 'height': max(6, round(108 * n / type_peak))
                 if type_peak else 0,
                 'label': t.replace('_', ' ')}
                for t, n in sorted(type_counts.items(),
                                   key=lambda kv: -kv[1])[:8]]
        recent = list(reversed(ev[-12:]))

        # ---- OWASP coverage + flood status -------------------------------
        owasp_states = (
            ('A01', 'detected'), ('A02', 'not from logs'),
            ('A03', 'detected'), ('A04', 'partial'), ('A05', 'partial'),
            ('A06', 'not from logs'), ('A07', 'detected'),
            ('A08', 'not from logs'), ('A09', 'this SIEM'),
            ('A10', 'detected'), ('DDoS', 'detected'),
        )
        owasp_rows = []
        for code, state in owasp_states:
            label, description = CATEGORY_LABELS[code]
            n = sum(1 for i in inc if (i.get('category') or '') == code)
            owasp_rows.append({
                'code': code, 'label': label, 'description': description,
                'state': state, 'n': n, 'pct': _pct(n, total_inc),
                'width': min(100, n * 20) if n else 0})
        web_events = [e for e in ev if e.get('web_category')]
        web_counts = {}
        for e in web_events:
            web_counts[e['web_category']] = \
                web_counts.get(e['web_category'], 0) + 1
        owasp = {'rows': owasp_rows,
                 'web_events': len(web_events),
                 'web_by_category': sorted(web_counts.items(),
                                           key=lambda kv: -kv[1])}
        last_min_http = [e for e in events if e['_at']
                         and e['_at'] >= now - timedelta(minutes=1)
                         and e['event_type'] in ('http_request',
                                                 'page_view')]
        per_target_rate = {}
        per_ip_rate = {}
        for e in last_min_http:
            per_target_rate[e['target_id']] = \
                per_target_rate.get(e['target_id'], 0) + 1
            if e['source_ip']:
                per_ip_rate[e['source_ip']] = \
                    per_ip_rate.get(e['source_ip'], 0) + 1
        peak_target_rate = max(per_target_rate.values(), default=0)
        peak_ip_rate = max(per_ip_rate.values(), default=0)
        flood_state = ('flood' if peak_target_rate
                       >= detection.FLOOD_TARGET_PER_MIN
                       or peak_ip_rate >= detection.FLOOD_IP_PER_MIN
                       else 'elevated' if peak_target_rate
                       >= detection.FLOOD_TARGET_PER_MIN // 2
                       else 'normal')
        flood = {
            'state': flood_state,
            'rate_per_min': len(last_min_http),
            'peak_target_rate': peak_target_rate,
            'peak_ip_rate': peak_ip_rate,
            'target_threshold': detection.FLOOD_TARGET_PER_MIN,
            'ip_threshold': detection.FLOOD_IP_PER_MIN,
            'distinct_ips': len(per_ip_rate),
            'top_talkers': [{'name': k, 'n': v,
                             'pct': _pct(v, len(last_min_http)),
                             'width': round(100 * v / peak_ip_rate)
                             if peak_ip_rate else 0}
                            for k, v in sorted(
                                per_ip_rate.items(),
                                key=lambda kv: -kv[1])[:5]],
            'incidents_window': sum(
                1 for i in inc
                if (i.get('category') or '') == 'DDoS'),
        }

        # ---- Part B services panel -------------------------------------
        # Health is honest: NO_LOG_SOURCE until a connector actually
        # sends events for that service; Connected/LOST by last event.
        asset_rows = cases.list_assets(c, scope)
        unconfirmed_by_service = {}
        for asset in asset_rows:
            if not asset['confirmed']:
                unconfirmed_by_service[asset['service']] = \
                    unconfirmed_by_service.get(asset['service'], 0) + 1
        service_rows = []
        for key, (label, description) in services.SERVICES.items():
            svc_ev = [e for e in ev if (e.get('service') or '') == key]
            svc_inc = [i for i in inc if (i.get('service') or '') == key]
            all_svc = [e for e in events
                       if (e.get('service') or '') == key]
            last = max([e['_at'] for e in all_svc if e['_at']],
                       default=None)
            if last is None:
                state = 'NO_LOG_SOURCE'
            elif (now - last).total_seconds() <= 120:
                state = 'Connected'
            else:
                state = 'LOST'
            service_rows.append({
                'key': key, 'label': label,
                'description': description, 'state': state,
                'events': len(svc_ev),
                'events_pct': _pct(len(svc_ev), total_ev),
                'incidents': len(svc_inc),
                'incidents_pct': _pct(len(svc_inc), total_inc),
                'open_incidents': sum(
                    1 for i in svc_inc
                    if i['disposition'] in ('OPEN', 'INVESTIGATING')),
                'last_event_age': _age_label(
                    (now - last).total_seconds()) if last else 'never',
                'unconfirmed_assets': unconfirmed_by_service.get(
                    key, 0),
                'width': min(100, len(svc_ev)) if svc_ev else 0})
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
        ai_incidents = [i for i in inc if i['method'] == 'ai_anomaly']
        ai_panel = {
            'trained': ai_status is not None,
            'sklearn_available': ai_anomaly.sklearn_available(),
            'error': ai_error,
            'status': ai_status,
            'incidents_window': len(ai_incidents),
            'incidents_pct': _pct(len(ai_incidents), total_inc),
            'open': sum(1 for i in ai_incidents
                        if i['disposition'] in ('OPEN', 'INVESTIGATING')),
        }

        return {'window': window, 'window_label': window_label,
                'scope_admin': scope is None,
                'scope_targets': (None if scope is None
                                  else len(scope)),
                'generated_at': now.isoformat(timespec='seconds'),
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
                'flood': flood, 'services': services_panel}

    @app.route('/')
    @login_required
    def index():
        window = request.args.get('window', '24h')
        if window not in WINDOWS:
            window = '24h'
        soc = _soc_stats(conn(), window, _scope())
        # Phase 5 leaderboard: decayed entity risk, scoped, with
        # shadow (monitor-mode) points shown separately.
        soc['risk_entities'] = risk.top_risky_entities(
            conn(), _scope())
        return render_template('index.html', soc=soc, window=window,
                               windows=('15m', '1h', '24h', 'all'),
                               **{k: soc[k] for k in (
                                   'kpis', 'recent', 'health', 'chart',
                                   'stats', 'donut', 'donut_total',
                                   'bars')})

    @app.route('/api/stats')
    @login_required
    def api_stats():
        window = request.args.get('window', '24h')
        if window not in WINDOWS:
            window = '24h'
        soc = _soc_stats(conn(), window, _scope())
        return {'window': window, 'window_label': soc['window_label'],
                'risk_entities': risk.top_risky_entities(
                    conn(), _scope()),
                'generated_at': soc['generated_at'],
                'events': soc['kpis']['events'],
                'events_all': soc['kpis']['events_all'],
                'open_incidents': soc['kpis']['open_incidents'],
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
                             'target_id', 'q', 'category', 'service')}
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
        where = 'WHERE ' + ' AND '.join(clauses)
        if query_error:
            total, rows = 0, []
        else:
            total = c.execute(
                f'SELECT COUNT(*) n FROM incidents i '
                f'LEFT JOIN targets t ON t.id=i.target_id {where}',
                params).fetchone()['n']
            rows = [dict(r) for r in c.execute(
                f"""SELECT i.*, t.name AS target_name,
                    u.username AS assignee_name FROM incidents i
                    LEFT JOIN targets t ON t.id=i.target_id
                    LEFT JOIN users u ON u.id=i.assignee_id {where}
                    ORDER BY i.id DESC LIMIT ? OFFSET ?""",
                params + [per_page, (page - 1) * per_page])]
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
        if query_error:
            total, rows = 0, []
        else:
            total = c.execute(
                f'SELECT COUNT(*) n FROM events e '
                f'LEFT JOIN targets t ON t.id=e.target_id {where}',
                params).fetchone()['n']
            rows = c.execute(
                f"""SELECT e.*, t.name AS target_name FROM events e
                    LEFT JOIN targets t ON t.id=e.target_id {where}
                    ORDER BY e.received_at DESC, e.id DESC
                    LIMIT ? OFFSET ?""",
                params + [per_page, (page - 1) * per_page]).fetchall()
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
        history = c.execute(
            'SELECT * FROM triage_history WHERE incident_id=? ORDER BY id DESC',
            (incident_id,)).fetchall()
        lang = 'ar' if request.args.get('lang') == 'ar' else 'en'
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
            # Phase 5: "why this score" contributors on risk
            # incidents (None for other incidents), scoped.
            risk_detail=risk.incident_risk_detail(
                c, _scope(c), incident),
            enrichment=enrich.incident_enrichment(c, incident,
                                                  timeline),
            explanation=llm_guardrails.explain(
                incident, [e['evidence'] for e in timeline], lang),
            lang=lang)

    @app.route('/incidents/<int:incident_id>/triage', methods=['POST'])
    @role_required('Admin', 'Analyst')
    @csrf_protect
    def triage(incident_id):
        disposition = request.form.get('disposition', '')
        notes = request.form.get('notes', '')[:2000]
        if disposition not in ('OPEN', 'INVESTIGATING', 'CONTAINED',
                               'FALSE_POSITIVE'):
            abort(400, 'bad disposition')
        c = conn()
        row = c.execute('SELECT * FROM incidents WHERE id=?',
                        (incident_id,)).fetchone()
        if row is None or not scopemod.can_see(_scope(c),
                                               row['target_id']):
            abort(404)
        # Phase 7: stamps acked/contained/resolved, counts
        # reopens, writes triage history + audit (same as before).
        cases.apply_disposition(c, row, disposition,
                                g.user['username'], notes=notes)
        c.commit()
        flash('Triage decision saved. CONTAINED documents a human action; '
              'the system blocked nothing.')
        return redirect(url_for('incident_detail', incident_id=incident_id))

    @app.route('/export/incidents.csv')
    @role_required('Admin', 'Analyst')
    def export_csv():
        c = conn()
        clause, params = scopemod.clause('target_id', _scope(c))
        clause += (' AND COALESCE(target_id,-1) NOT IN '
                   '(SELECT id FROM targets WHERE is_selftest=1)')
        rows = c.execute(
            f'SELECT * FROM incidents WHERE {clause} ORDER BY id',
            params).fetchall()
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(['id', 'title', 'severity', 'risk_score', 'username',
                         'source_ip', 'disposition', 'first_seen', 'last_seen',
                         'synthetic'])

        def safe(value):
            text = redact_text(str(value))
            return "'" + text if text[:1] in ('=', '+', '-', '@') else text

        for r in rows:
            writer.writerow([safe(r[k]) for k in (
                'id', 'title', 'severity', 'risk_score', 'username',
                'source_ip', 'disposition', 'first_seen', 'last_seen',
                'synthetic')])
        c2 = conn()
        dbmod.audit(c2, g.user['username'], 'export_incidents_csv')
        c2.commit()
        return Response(out.getvalue(), mimetype='text/csv', headers={
            'Content-Disposition': 'attachment; filename=incidents.csv'})

    @app.route('/export/incidents.pdf')
    @role_required('Admin', 'Analyst')
    def export_pdf():
        c = conn()
        clause, params = scopemod.clause('target_id', _scope(c))
        clause += (' AND COALESCE(target_id,-1) NOT IN '
                   '(SELECT id FROM targets WHERE is_selftest=1)')
        rows = c.execute(
            f'SELECT * FROM incidents WHERE {clause} ORDER BY id',
            params).fetchall()
        dbmod.audit(c, g.user['username'], 'export_incidents_pdf')
        c.commit()
        return Response(incidents_pdf(rows), mimetype='application/pdf',
                        headers={'Content-Disposition':
                                 'attachment; filename=incidents.pdf'})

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
            flash('Note added. Notes are append-only; correct a '
                  'mistake with a new note. / أُضيفت الملاحظة؛ '
                  'الملاحظات لا تُعدَّل، صحّح بملاحظة جديدة.')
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
            flash('Assignee updated. / حُدّث المسؤول عن الحالة.')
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
            flash('Priority updated. / حُدّثت الأولوية.')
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
            flash('Incidents linked. / رُبطت الحادثتان.')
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
        flash('Link removed. / أُزيل الربط.')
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
            flash('Asset saved. Only confirmed assets affect '
                  'risk points, severity floors and silence '
                  'detection. / حُفظ الأصل؛ الأصول المؤكدة فقط '
                  'تؤثر في النقاط وكشف الصمت.')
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
            flash('Maintenance window saved; silence detection '
                  'is suppressed inside it. / حُفظت نافذة '
                  'الصيانة؛ كشف الصمت متوقف داخلها.')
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
        flash('Maintenance window deleted. / حُذفت نافذة الصيانة.')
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
        land, with heartbeats. ?once=1 returns one snapshot (tests)."""
        once = bool(request.args.get('once'))
        stream_user = {'id': g.user['id'], 'role': g.user['role']}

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
                    f"WHERE disposition='OPEN' AND {clause}",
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
            c = dbmod.connect(app.config['DB_PATH'])
            try:
                snap = snapshot(c)
                yield f'event: snapshot\ndata: {json.dumps(snap)}\n\n'
                if once:
                    return
                last_event, last_incident = (snap['last_event_id'],
                                             snap['last_incident_id'])
                idle = 0
                while True:
                    time.sleep(2)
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
                        if idle >= 7:  # ~15s heartbeat
                            idle = 0
                            yield ': heartbeat\n\n'
            finally:
                c.close()

        return Response(gen(), mimetype='text/event-stream', headers={
            'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})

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
        return render_template(
            'training.html', ai_model=ai_info, ai_error=ai_error,
            stat_model=stat_info, stat_error=stat_error,
            sklearn_available=ai_anomaly.sklearn_available(),
            targets=c.execute(
                'SELECT id,name FROM targets WHERE '
                + scopemod.clause('id', _scope(c))[0]
                + ' AND COALESCE(is_selftest,0)=0 ORDER BY name',
                scopemod.clause('id', _scope(c))[1]).fetchall(),
            runs=training.recent_runs(c),
            default_window=training.DEFAULT_WINDOW_DAYS,
            min_events=app.config['TRAIN_MIN_EVENTS'],
            min_span_days=app.config['TRAIN_MIN_SPAN_DAYS'])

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
    def training_ai():
        try:
            result = training.train_ai(
                conn(), actor=g.user['username'],
                model_path=app.config['AI_MODEL_PATH'],
                **_training_form())
            flash(f"AI model (Isolation Forest) trained on "
                  f"{result['events_used']} live events "
                  f"({result['events_excluded']} excluded as tied to "
                  f"open/contained incidents). It now scores new "
                  f"events in production; nothing is blocked.")
        except training.TrainingRefused as exc:
            flash(f'Training refused: {exc}')
        return redirect(url_for('training_page'))

    @app.route('/training/statistical', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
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
        if not scopemod.is_admin(g.user) \
                and channel['created_by'] != g.user['username']:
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
            flash('Honeytoken saved. A match raises an immediate '
                  'critical (P1) incident; nothing is blocked '
                  'automatically. / حُفظ الطُعم؛ لمسه يرفع حادثة '
                  'حرجة فورية P1.')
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
            flash('Pipeline self-test passed: signed synthetic '
                  'event ingested, incident created, notification '
                  'outbox row written. / نجح اختبار خط الأنابيب.')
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
            flash(f"Digest queued to {result['channels']} of "
                  'your channel(s). / أُرسل الملخص إلى قنواتك.')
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
        return wrapped

    def _lab_context(c):
        model_info, model_error = None, None
        if os.path.exists(app.config['MODEL_PATH']):
            try:
                m = anomaly.load_model(app.config['MODEL_PATH'])
                model_info = {k: m[k] for k in (
                    'version', 'method', 'features', 'trained_at',
                    'training_window', 'training_events', 'window_start',
                    'window_end', 'threshold')}
            except Exception as exc:  # tampered/corrupt: fail closed, say so
                model_error = str(exc)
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
        ai_info, ai_error = None, None
        try:
            ai_info = ai_anomaly.model_status(app.config['AI_MODEL_PATH'])
        except Exception as exc:
            ai_error = str(exc)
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
        if action == 'retrain':
            if request.form.get('confirm_poison_warning') != 'yes' and \
                    request.args.get('confirm') != 'yes':
                return ({'error': 'confirm the baseline-poisoning warning '
                                  'first'}, 400)
            rows = [dict(r) for r in c.execute(
                'SELECT username,source_ip,event_type,ts,received_at '
                'FROM events ORDER BY received_at')]
            model = anomaly.train(rows, window_label='all stored events')
            anomaly.save_model(model, app.config['MODEL_PATH'])
            detail = (f"version={model['version']} "
                      f"events={model['training_events']} "
                      f"window={model['window_start']}.."
                      f"{model['window_end']} sha256={model['sha256'][:12]}")
            dbmod.audit(c, actor, 'lab_retrain', detail)
            c.execute('INSERT INTO lab_runs(action,actor,detail,created_at) '
                      'VALUES(?,?,?,?)',
                      ('retrain', actor, detail, dbmod.now_iso()))
            c.commit()
            return (f"Baseline retrained on {model['training_events']} "
                    f"stored events ({model['version']}). Recorded in the "
                    f"audit log with who/when/window.")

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
                        rows, window_label='all stored events')
                except ai_anomaly.SklearnMissing as exc:
                    return ({'error': str(exc)}, 409)
                except ValueError as exc:
                    return ({'error': str(exc)}, 409)
                ai_anomaly.save_model(artifact,
                                      app.config['AI_MODEL_PATH'])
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
                return (f"AI model (Isolation Forest) trained on "
                        f"{artifact['training_events']} stored events. "
                        f"Recorded in the audit log with who/when/window.")
            # evaluate_ai
            try:
                model = ai_anomaly.load_model(app.config['AI_MODEL_PATH'])
            except FileNotFoundError:
                return ({'error': 'AI model not trained yet; retrain '
                                  'the AI model first. The statistical '
                                  'detector remains available.'}, 409)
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
                       'note': 'AI flags for analyst review; unusual is '
                               'not proof of attack and nothing was '
                               'blocked.'}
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
                model = anomaly.load_model(app.config['MODEL_PATH'])
            except FileNotFoundError:
                return ({'error': 'no model yet; retrain first'}, 409)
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

    @app.errorhandler(413)
    def too_large(_e):
        c = dbmod.connect(app.config['DB_PATH'])
        try:
            dbmod.bump(c, 'dropped_events')
            c.commit()
        finally:
            c.close()
        return {'error': 'request body too large'}, 413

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
                (username, generate_password_hash(password), 'Admin',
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
                  (username, generate_password_hash(password), role,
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
