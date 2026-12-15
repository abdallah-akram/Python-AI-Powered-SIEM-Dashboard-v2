"""Python AI-Powered SIEM — Dashboard v2 (fresh implementation).

Part A only: dashboard + SIEM-side ingest contract. No real-website
connector, no real database audit connection, no deployment, no automatic
blocking (Part B is deferred until the website owner confirms the site type).
"""
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, Response, abort, flash, g, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import db as dbmod
from .detection import evaluate_event, explain_incident
from .redactor import redact_mapping, redact_text

ROLES = ('Admin', 'Analyst', 'Viewer')
MAX_BODY = 64 * 1024
FIELD_LIMITS = {'event_id': 128, 'event_type': 64, 'username': 128,
                'db_user': 128, 'table_name': 128, 'outcome': 32,
                'query_fingerprint': 128, 'evidence': 2000}
EVENT_TYPES = {
    'http_request', 'page_view', 'login_success', 'login_failed',
    'privilege_change', 'data_export', 'db_login_failed', 'db_grant',
    'db_revoke', 'db_drop', 'db_alter', 'db_bulk_export', 'db_query',
    'db_injection_pattern', 'honeytoken_access',
}


def _env_bool(name, default=False):
    return os.environ.get(name, str(default)).lower() in ('1', 'true', 'yes')


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get('SIEM_SECRET_KEY') or secrets.token_hex(32),
        DB_PATH=os.environ.get('SIEM_DB_PATH', 'siem_dashboard.db'),
        LAB_MODE=_env_bool('LAB_MODE', False),
        COOKIE_SECURE=_env_bool('SIEM_COOKIE_SECURE', False),
        TRUSTED_PROXIES={p.strip() for p in
                         os.environ.get('SIEM_TRUSTED_PROXIES', '').split(',')
                         if p.strip()},
        INGEST_RATE_PER_MIN=int(os.environ.get('SIEM_INGEST_RATE_PER_MIN', '1000')),
        LOGIN_MAX_ATTEMPTS=int(os.environ.get('SIEM_LOGIN_MAX_ATTEMPTS', '5')),
        MAX_CONTENT_LENGTH=MAX_BODY,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
    )
    if config:
        app.config.update(config)
    app.config['SESSION_COOKIE_SECURE'] = app.config['COOKIE_SECURE']
    if not os.environ.get('SIEM_SECRET_KEY') and not (config or {}).get('SECRET_KEY'):
        app.logger.warning('SIEM_SECRET_KEY not set: using an ephemeral key; '
                           'sessions will not survive restart.')
    dbmod.init_db(app.config['DB_PATH'])
    _bootstrap_admin(app)

    login_attempts = defaultdict(deque)   # (ip, username) -> timestamps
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
        if 'csrf' not in session:
            session['csrf'] = secrets.token_hex(16)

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

    @app.context_processor
    def _ctx():
        return {'user': g.user, 'lab_mode': app.config['LAB_MODE'],
                'csrf_token': session.get('csrf', '')}

    def login_required(view):
        @wraps(view)
        def wrapped(*a, **kw):
            if g.user is None:
                if request.path.startswith('/api/'):
                    return {'error': 'authentication required'}, 401
                return redirect(url_for('login', next=request.path))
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

    def client_ip():
        remote = request.remote_addr or ''
        if remote in app.config['TRUSTED_PROXIES']:
            forwarded = request.headers.get('X-Forwarded-For', '')
            if forwarded:
                return forwarded.split(',')[0].strip()
        return remote

    # ------------------------------------------------------------- public
    @app.route('/health')
    def health():
        return {'status': 'ok'}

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
            user = conn().execute('SELECT * FROM users WHERE username=?',
                                  (username,)).fetchone()
            if user and check_password_hash(user['password_hash'], password):
                login_attempts.pop(key, None)
                session.clear()
                session['user_id'] = user['id']
                session['csrf'] = secrets.token_hex(16)
                session.permanent = True
                c = conn()
                dbmod.audit(c, username, 'login')
                c.commit()
                nxt = request.args.get('next', '')
                return redirect(nxt if nxt.startswith('/') else url_for('index'))
            attempts.append(now)
            return render_template('login.html',
                                   error='Invalid username or password.'), 401
        return render_template('login.html', error=None)

    @app.route('/logout', methods=['POST'])
    @login_required
    @csrf_protect
    def logout():
        c = conn()
        dbmod.audit(c, g.user['username'], 'logout')
        c.commit()
        session.clear()
        return redirect(url_for('login'))

    @app.route('/change-password', methods=['GET', 'POST'])
    @login_required
    def change_password():
        if request.method == 'POST':
            token = request.form.get('csrf_token', '')
            if not hmac.compare_digest(token, session.get('csrf', '')):
                abort(400, 'bad CSRF token')
            current = request.form.get('current', '')
            new = request.form.get('new', '')
            if not check_password_hash(g.user['password_hash'], current):
                flash('Current password is wrong.')
            elif len(new) < 10:
                flash('New password must be at least 10 characters.')
            else:
                c = conn()
                c.execute('UPDATE users SET password_hash=? WHERE id=?',
                          (generate_password_hash(new), g.user['id']))
                dbmod.audit(c, g.user['username'], 'password_change')
                c.commit()
                flash('Password changed.')
                return redirect(url_for('index'))
        return render_template('change_password.html')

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
        payload = redact_mapping(payload)
        # payload target_id / source_ip are NEVER trusted
        event_id = str(payload.get('event_id', ''))
        event_type = str(payload.get('event_type', ''))
        if not event_id or event_type not in EVENT_TYPES:
            dbmod.bump(c, 'parse_errors')
            c.commit()
            return {'error': 'event_id and a known event_type are required'}, 400
        for field, limit in FIELD_LIMITS.items():
            if len(str(payload.get(field, ''))) > limit:
                return {'error': f'field {field} too long'}, 400
        ts_iso = str(payload.get('timestamp') or dbmod.now_iso())[:40]
        try:
            datetime.fromisoformat(ts_iso.replace('Z', '+00:00'))
        except ValueError:
            return {'error': 'bad event timestamp'}, 400
        rows_returned = payload.get('rows_returned')
        if rows_returned is not None and not isinstance(rows_returned, int):
            return {'error': 'rows_returned must be an integer'}, 400
        cur = c.execute(
            """INSERT OR IGNORE INTO events(event_id,target_id,ts,received_at,
               username,source_ip,event_type,outcome,http_status,db_user,
               table_name,rows_returned,query_fingerprint,duration_ms,
               synthetic,evidence)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (event_id, target['id'], ts_iso, dbmod.now_iso(),
             str(payload.get('username', '')), client_ip(), event_type,
             str(payload.get('outcome', '')),
             payload.get('http_status') if isinstance(
                 payload.get('http_status'), int) else None,
             str(payload.get('db_user', '')),
             str(payload.get('table_name', '')), rows_returned,
             str(payload.get('query_fingerprint', '')),
             payload.get('duration_ms') if isinstance(
                 payload.get('duration_ms'), int) else None,
             1 if payload.get('synthetic') else 0,
             redact_text(str(payload.get('evidence', '')))[:2000]))
        if cur.rowcount == 0:  # duplicate event_id: idempotent
            c.commit()
            return {'status': 'duplicate', 'event_id': event_id}, 200
        event = c.execute('SELECT * FROM events WHERE event_id=?',
                          (event_id,)).fetchone()
        incident_ids = evaluate_event(c, event)
        c.execute('UPDATE targets SET last_used_at=? WHERE id=?',
                  (dbmod.now_iso(), target['id']))
        dbmod.bump(c, 'ingested_events')
        c.commit()
        return {'status': 'accepted', 'event_id': event_id,
                'incidents': incident_ids}, 202

    # ------------------------------------------------------------- pages
    def _target_health(c):
        rows = c.execute(
            """SELECT t.id,t.name,t.url,t.revoked,t.last_used_at,
               (SELECT MAX(received_at) FROM events e WHERE e.target_id=t.id)
                 AS last_event,
               (SELECT COUNT(*) FROM events e WHERE e.target_id=t.id
                 AND e.received_at >= datetime('now','-1 minute'))
                 AS events_last_min
               FROM targets t ORDER BY t.name""").fetchall()
        health = []
        for r in rows:
            state = 'NO_LOG_SOURCE'
            if r['last_event']:
                last = datetime.fromisoformat(r['last_event'])
                age = (datetime.now(timezone.utc) - last).total_seconds()
                state = 'Connected' if age <= 120 else 'LOST'
            health.append({**dict(r), 'state': state})
        return health

    @app.route('/')
    @login_required
    def index():
        c = conn()
        kpis = {
            'events': c.execute('SELECT COUNT(*) n FROM events').fetchone()['n'],
            'open_incidents': c.execute(
                "SELECT COUNT(*) n FROM incidents WHERE disposition='OPEN'"
            ).fetchone()['n'],
            'targets': c.execute(
                'SELECT COUNT(*) n FROM targets WHERE revoked=0').fetchone()['n'],
            'counters': dbmod.counters(c),
        }
        recent = c.execute(
            'SELECT * FROM events ORDER BY id DESC LIMIT 25').fetchall()
        # Honest chart: events per 10s bucket over the last 5 minutes,
        # computed from real received_at timestamps (30 buckets).
        now = datetime.now(timezone.utc)
        buckets = [0] * 30
        for row in c.execute(
                "SELECT received_at FROM events WHERE received_at >= "
                "datetime('now','-5 minutes')"):
            try:
                ts = datetime.fromisoformat(row['received_at'])
            except (TypeError, ValueError):
                continue
            age = (now - ts).total_seconds()
            idx = 29 - int(age // 10)
            if 0 <= idx < 30:
                buckets[idx] += 1
        peak = max(buckets) if buckets else 0
        pts = []
        for i, v in enumerate(buckets):
            x = round(i * 720 / 29, 1)
            y = round(168 - (v / peak * 148 if peak else 0), 1)
            pts.append(f'{x},{y}')
        chart = {'points': ' '.join(pts), 'peak': peak,
                 'total_5m': sum(buckets)}
        return render_template('index.html', kpis=kpis, recent=recent,
                               health=_target_health(c), chart=chart)

    @app.route('/incidents')
    @login_required
    def incidents():
        c = conn()
        filters = {k: request.args.get(k, '').strip()
                   for k in ('username', 'source_ip', 'severity', 'target_id')}
        page = max(1, request.args.get('page', 1, type=int))
        per_page = 20
        clauses, params = [], []
        if filters['username']:
            clauses.append('i.username LIKE ?')
            params.append(f"%{filters['username']}%")
        if filters['source_ip']:
            clauses.append('i.source_ip=?')
            params.append(filters['source_ip'])
        if filters['severity']:
            clauses.append('i.severity=?')
            params.append(filters['severity'])
        if filters['target_id'].isdigit():
            clauses.append('i.target_id=?')
            params.append(int(filters['target_id']))
        where = ('WHERE ' + ' AND '.join(clauses)) if clauses else ''
        total = c.execute(f'SELECT COUNT(*) n FROM incidents i {where}',
                          params).fetchone()['n']
        rows = c.execute(
            f"""SELECT i.*, t.name AS target_name FROM incidents i
                LEFT JOIN targets t ON t.id=i.target_id {where}
                ORDER BY i.id DESC LIMIT ? OFFSET ?""",
            params + [per_page, (page - 1) * per_page]).fetchall()
        targets = c.execute('SELECT id,name FROM targets ORDER BY name').fetchall()
        return render_template('incidents.html', rows=rows, filters=filters,
                               page=page, total=total, per_page=per_page,
                               targets=targets)

    @app.route('/incidents/<int:incident_id>')
    @login_required
    def incident_detail(incident_id):
        c = conn()
        incident = c.execute(
            """SELECT i.*, t.name AS target_name FROM incidents i
               LEFT JOIN targets t ON t.id=i.target_id WHERE i.id=?""",
            (incident_id,)).fetchone()
        if incident is None:
            abort(404)
        timeline = c.execute(
            """SELECT e.* FROM events e JOIN incident_events ie
               ON ie.event_id=e.id WHERE ie.incident_id=? ORDER BY e.ts""",
            (incident_id,)).fetchall()
        history = c.execute(
            'SELECT * FROM triage_history WHERE incident_id=? ORDER BY id DESC',
            (incident_id,)).fetchall()
        lang = 'ar' if request.args.get('lang') == 'ar' else 'en'
        return render_template(
            'incident_detail.html', incident=incident, timeline=timeline,
            history=history, explanation=explain_incident(incident, lang),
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
        if c.execute('SELECT id FROM incidents WHERE id=?',
                     (incident_id,)).fetchone() is None:
            abort(404)
        c.execute('UPDATE incidents SET disposition=? WHERE id=?',
                  (disposition, incident_id))
        c.execute(
            'INSERT INTO triage_history(incident_id,analyst,disposition,notes,'
            'created_at) VALUES(?,?,?,?,?)',
            (incident_id, g.user['username'], disposition,
             redact_text(notes), dbmod.now_iso()))
        dbmod.audit(c, g.user['username'], 'triage',
                    f'incident {incident_id} -> {disposition}')
        c.commit()
        flash('Triage decision saved. CONTAINED documents a human action; '
              'the system blocked nothing.')
        return redirect(url_for('incident_detail', incident_id=incident_id))

    @app.route('/export/incidents.csv')
    @role_required('Admin', 'Analyst')
    def export_csv():
        c = conn()
        rows = c.execute('SELECT * FROM incidents ORDER BY id').fetchall()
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
    @role_required('Admin')
    def targets():
        rows = conn().execute('SELECT * FROM targets ORDER BY name').fetchall()
        return render_template('targets.html', rows=rows, new_key=None)

    @app.route('/targets', methods=['POST'])
    @role_required('Admin')
    @csrf_protect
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
        rows = conn().execute(
            'SELECT * FROM audit_log ORDER BY id DESC LIMIT 200').fetchall()
        return render_template('audit_log.html', rows=rows)

    # ------------------------------------------------------------- api / sse
    @app.route('/api/health/detail')
    @login_required
    def health_detail():
        c = conn()
        return {'counters': dbmod.counters(c),
                'targets': [dict(h) for h in _target_health(c)],
                'lab_mode': app.config['LAB_MODE']}

    @app.route('/api/stream')
    @login_required
    def stream():
        def gen():
            c = dbmod.connect(app.config['DB_PATH'])
            try:
                n = c.execute('SELECT COUNT(*) n FROM events').fetchone()['n']
                yield f'data: {json.dumps({"events": n})}\n\n'
            finally:
                c.close()
            if not request.args.get('once'):
                yield ': heartbeat\n\n'
        return Response(gen(), mimetype='text/event-stream')

    # ------------------------------------------------------------- lab mode
    def lab_only(view):
        @wraps(view)
        @role_required('Admin')
        def wrapped(*a, **kw):
            if not app.config['LAB_MODE']:
                abort(404)
            return view(*a, **kw)
        return wrapped

    @app.route('/lab')
    @lab_only
    def lab():
        return render_template('lab.html')

    @app.route('/api/lab/<action>', methods=['POST'])
    @lab_only
    @csrf_protect
    def lab_action(action):
        if action not in ('batch', 'rules', 'retrain', 'evaluate', 'tests'):
            abort(404)
        c = conn()
        dbmod.audit(c, g.user['username'], f'lab_{action}',
                    'synthetic-sample action')
        c.commit()
        return {'status': 'lab-only stub', 'action': action,
                'note': 'Historical metrics are synthetic-sample results, '
                        'never live performance. Retraining during an attack '
                        'would poison the baseline.'}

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
    if len(password) < 10:
        raise ValueError('password must be at least 10 characters')
    dbmod.init_db(db_path)
    c = dbmod.connect(db_path)
    try:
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
    app.run(host=host, port=port)


if __name__ == '__main__':
    main()
