"""Deterministic SIEM-side detection over ingested events.

Rules only — no automatic blocking, ever. Part B service adapters
(Hasura, PostgreSQL, Paymob, S3, ElevenLabs, RunPod) run on synthetic
fixtures until the owner enables each production source; nothing here
connects to production. See docs/PARTB_INTEGRATION.md.
"""
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

from .db import now_iso

DB_RULES = {
    'db_login_failed': ('Failed database login', 'medium', 45,
                        'T1110', 'Failed DB authentication attempt'),
    'db_grant': ('Database privilege GRANT', 'high', 75,
                 'T1068', 'Privilege grant inside the database'),
    'db_revoke': ('Database privilege REVOKE', 'medium', 50,
                  'T1068', 'Privilege revoke inside the database'),
    'db_drop': ('Database DROP statement', 'high', 80,
                'T1485', 'Destructive DDL (DROP)'),
    'db_alter': ('Database ALTER statement', 'medium', 55,
                 'T1565', 'Schema-changing DDL (ALTER)'),
    'db_injection_pattern': ('SQL injection pattern in DB audit event',
                             'high', 78, 'T1190',
                             'Injection pattern fingerprint matched'),
    'honeytoken_access': ('Honeytoken table accessed', 'critical', 95,
                          'T1048',
                          'A table no normal user should touch was accessed'),
}
BULK_EXPORT_ROWS = 1000

# --- OWASP + flood thresholds (documented in docs/OWASP_COVERAGE.md) ---
# Rolling windows use received_at (when the SIEM saw the event).
# Every threshold is env-overridable for tuning per deployment.
def _env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


LOW_PATTERN_BURST = _env_int('SIEM_LOW_PATTERN_BURST', 5)      # /10 min
IDOR_DISTINCT_OBJECTS = _env_int('SIEM_IDOR_DISTINCT', 10)     # /10 min
IDOR_DENIED_MIN = _env_int('SIEM_IDOR_DENIED_MIN', 5)          # 403/404
ADMIN_PROBE_403 = _env_int('SIEM_ADMIN_PROBE_403', 5)          # /10 min
SCANNER_SENSITIVE_HITS = _env_int('SIEM_SCANNER_SENSITIVE', 8)  # /10 min
SCANNER_404_BURST = _env_int('SIEM_SCANNER_404', 20)           # /10 min
BRUTE_FORCE_BURST = _env_int('SIEM_BRUTE_FORCE_BURST', 5)      # /10 min
BRUTE_FORCE_WINDOW_MIN = _env_int('SIEM_BRUTE_FORCE_WINDOW_MIN', 10)
LOGIN_STORY_WINDOW_MIN = _env_int('SIEM_LOGIN_STORY_WINDOW_MIN', 60)
STUFFING_TOTAL = _env_int('SIEM_STUFFING_TOTAL', 20)           # /10 min
STUFFING_DISTINCT_USERS = _env_int('SIEM_STUFFING_USERS', 10)
SPRAY_DISTINCT_USERS = _env_int('SIEM_SPRAY_USERS', 10)        # /30 min
SPRAY_MAX_PER_USER = _env_int('SIEM_SPRAY_MAX_PER_USER', 2)
FLOOD_TARGET_PER_MIN = _env_int('SIEM_FLOOD_TARGET_PER_MIN', 300)
FLOOD_IP_PER_MIN = _env_int('SIEM_FLOOD_IP_PER_MIN', 200)
FLOOD_DISTINCT_IPS = _env_int('SIEM_FLOOD_DISTINCT_IPS', 20)
ERROR_FLOOD_MIN_PER_MIN = _env_int('SIEM_ERROR_FLOOD_MIN', 50)
ERROR_FLOOD_5XX_MIN = _env_int('SIEM_ERROR_FLOOD_5XX_MIN', 30)
ERROR_FLOOD_RATIO = 0.5

# --- Part B service thresholds (docs/PARTB_INTEGRATION.md) --------------
HASURA_AUTH_BURST = _env_int('SIEM_HASURA_AUTH_BURST', 10)      # /10 min
HASURA_DENIED_BURST = _env_int('SIEM_HASURA_DENIED_BURST', 10)  # /10 min
HASURA_ERROR_BURST = _env_int('SIEM_HASURA_ERROR_BURST', 20)    # /10 min
HASURA_SLOW_BURST = _env_int('SIEM_HASURA_SLOW_BURST', 5)       # /10 min
HASURA_SLOW_MS = _env_int('SIEM_HASURA_SLOW_MS', 2000)
HASURA_MAX_DEPTH = _env_int('SIEM_HASURA_MAX_DEPTH', 10)
HASURA_MAX_COMPLEXITY = _env_int('SIEM_HASURA_MAX_COMPLEXITY', 1000)
PG_CONN_FAIL_BURST = _env_int('SIEM_PG_CONN_FAIL_BURST', 10)    # /10 min
PG_LONG_QUERY_MS = _env_int('SIEM_PG_LONG_QUERY_MS', 30000)
PG_LOCK_WAIT_MS = _env_int('SIEM_PG_LOCK_WAIT_MS', 10000)
PG_REPLICATION_LAG_S = _env_int('SIEM_PG_REPLICATION_LAG_S', 60)
PAYMOB_FAILURE_BURST = _env_int('SIEM_PAYMOB_FAILURE_BURST', 10)  # /10m
PAYMOB_DUPLICATE_WEBHOOKS = _env_int('SIEM_PAYMOB_DUP_WEBHOOKS', 3)
S3_DELETE_BURST = _env_int('SIEM_S3_DELETE_BURST', 20)          # /10 min
S3_PUT_BURST = _env_int('SIEM_S3_PUT_BURST', 100)               # /10 min
S3_DENIED_BURST = _env_int('SIEM_S3_DENIED_BURST', 20)          # /10 min
S3_EGRESS_BYTES_10M = _env_int('SIEM_S3_EGRESS_BYTES', 1_000_000_000)
ELEVENLABS_AUTH_BURST = _env_int('SIEM_EL_AUTH_BURST', 5)       # /10 min
ELEVENLABS_ERROR_BURST = _env_int('SIEM_EL_ERROR_BURST', 10)    # /10 min
ELEVENLABS_COST_USD = _env_int('SIEM_EL_COST_USD', 50)
ELEVENLABS_CHARACTERS = _env_int('SIEM_EL_CHARACTERS', 500000)
RUNPOD_AUTH_BURST = _env_int('SIEM_RUNPOD_AUTH_BURST', 5)       # /10 min
RUNPOD_JOB_FAIL_BURST = _env_int('SIEM_RUNPOD_JOB_FAIL_BURST', 5)
RUNPOD_GPU_TEMP_C = _env_int('SIEM_RUNPOD_GPU_TEMP_C', 85)
RUNPOD_GPU_UTIL_PCT = _env_int('SIEM_RUNPOD_GPU_UTIL_PCT', 95)
RUNPOD_GPU_MEM_PCT = _env_int('SIEM_RUNPOD_GPU_MEM_PCT', 95)
RUNPOD_QUEUE_DEPTH = _env_int('SIEM_RUNPOD_QUEUE_DEPTH', 50)
RUNPOD_COST_PER_HOUR = _env_int('SIEM_RUNPOD_COST_PER_HOUR', 20)

# web_category -> (title, severity, risk, owasp, mitre)
WEB_RULES = {
    'sqli': ('Web injection pattern (SQLi)', 'high', 88, 'A03', 'T1190'),
    'xss': ('Web injection pattern (XSS)', 'high', 82, 'A03',
            'T1190, T1059.007'),
    'cmdi': ('Web command injection pattern', 'critical', 90, 'A03',
             'T1190, T1059'),
    'xxe': ('Web XXE pattern', 'high', 86, 'A03', 'T1190'),
    'traversal': ('Path traversal / LFI pattern', 'high', 84, 'A01',
                  'T1190'),
    'ssrf': ('SSRF pattern (internal/metadata target)', 'high', 85,
             'A10', 'T1190'),
    'open_redirect': ('Open redirect pattern burst', 'medium', 55,
                      'A01', 'T1204'),
    'scanner': ('Scanner probing of sensitive paths', 'medium', 65,
                'A05', 'T1595'),
}
DB_CATEGORY = {
    'db_login_failed': 'A07', 'db_injection_pattern': 'A03',
}


def _upsert_incident(conn, dedup_key, target_id, title, severity, risk,
                     reasons, mitre, username, source_ip, event_pk, synthetic,
                     category='', service='', method='rule-based'):
    ts = now_iso()
    conn.execute(
        """INSERT INTO incidents(dedup_key,target_id,title,severity,risk_score,
           reasons,mitre,method,username,source_ip,first_seen,last_seen,
           synthetic,category,service)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(dedup_key) DO UPDATE SET last_seen=excluded.last_seen,
             risk_score=MAX(risk_score,excluded.risk_score),
             severity=excluded.severity, reasons=excluded.reasons,
             category=excluded.category,
             service=excluded.service""",
        (dedup_key, target_id, title, severity, risk, json.dumps(reasons),
         mitre, method, username, source_ip, ts, ts, synthetic, category,
         service))
    row = conn.execute('SELECT id FROM incidents WHERE dedup_key=?',
                       (dedup_key,)).fetchone()
    conn.execute('INSERT OR IGNORE INTO incident_events VALUES(?,?)',
                 (row['id'], event_pk))
    return row['id']


def evaluate_event(conn, event):
    """Run rules for one stored event row; return incident ids touched."""
    touched = []
    etype = event['event_type']
    target_id, user, ip = event['target_id'], event['username'], event['source_ip']
    synthetic = event['synthetic']
    day = event['ts'][:10]

    # --- database fixture rules -------------------------------------------
    rule = DB_RULES.get(etype)
    if etype == 'db_bulk_export' or (
            etype == 'db_query' and (event['rows_returned'] or 0) >= BULK_EXPORT_ROWS):
        rule = ('Bulk database export', 'high', 82, 'T1048',
                f"{event['rows_returned']} rows returned in one query")
    if 'honeytoken' in (event['table_name'] or '').lower():
        rule = DB_RULES['honeytoken_access']
    if rule:
        title, severity, risk, mitre, reason = rule
        reasons = [reason]
        if event['table_name']:
            reasons.append(f"Table: {event['table_name']}")
        if event['db_user']:
            reasons.append(f"DB user: {event['db_user']}")
        key = hashlib.sha256(
            f"db|{target_id}|{title}|{user}|{event['db_user']}|{day}".encode()
        ).hexdigest()
        touched.append(_upsert_incident(
            conn, key, target_id, title, severity, risk, reasons, mitre,
            user, ip, event['id'], synthetic,
            category=DB_CATEGORY.get(etype, 'A01'),
            service='postgresql'))

    # --- helpers shared by login + web/service rules ---------------------
    def _col(row, name):
        try:
            return row[name]
        except (IndexError, KeyError):
            return None

    def _received(row):
        try:
            ts = datetime.fromisoformat(
                str(row['received_at']).replace('Z', '+00:00'))
        except (TypeError, ValueError):
            return datetime.now(timezone.utc)
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)

    def _recent(minutes, types=None):
        cutoff = (_received(event)
                  - timedelta(minutes=minutes)).isoformat(
                      timespec='seconds')
        sql = ('SELECT * FROM events WHERE target_id=? '
               'AND received_at>=?')
        params = [target_id, cutoff]
        if types:
            sql += (' AND event_type IN (%s)'
                    % ','.join('?' * len(types)))
            params += list(types)
        return [r for r in conn.execute(
            sql + ' ORDER BY received_at, id', params).fetchall()
            if _received(r) <= _received(event)]

    def _link(incident_id, rows):
        for r in rows[-50:]:
            conn.execute(
                'INSERT OR IGNORE INTO incident_events VALUES(?,?)',
                (incident_id, r['id']))

    def _key(*parts):
        return hashlib.sha256(
            '|'.join(str(p) for p in parts).encode()).hexdigest()

    # --- brute force: rolling window, prior success never suppresses ----
    if etype == 'login_failed' and (user or ip):
        rows = [r for r in _recent(BRUTE_FORCE_WINDOW_MIN,
                                   ('login_failed',))
                if (r['username'] == user if user
                    else r['source_ip'] == ip)]
        if len(rows) >= BRUTE_FORCE_BURST:
            actor = user or ip
            incident_id = _upsert_incident(
                conn, _key('brute', target_id, actor, day), target_id,
                'Brute-force login burst', 'high',
                80 if len(rows) >= 10 else 70,
                [f'{len(rows)} failed logins for {actor} in '
                 f'{BRUTE_FORCE_WINDOW_MIN} minutes '
                 f'(threshold {BRUTE_FORCE_BURST})',
                 f'Source IP: {ip or "unknown"}',
                 'An earlier successful login does not suppress '
                 'this rule; no passwords are received or stored'],
                'T1110', user, ip, event['id'], synthetic,
                category='A07', service='nextjs')
            _link(incident_id, rows)
            touched.append(incident_id)

    # --- login story: failed -> success -> escalation, time-ordered -----
    if etype in ('login_failed', 'login_success', 'privilege_change',
                 'data_export') and user:
        rows = [r for r in _recent(
            LOGIN_STORY_WINDOW_MIN,
            ('login_failed', 'login_success', 'privilege_change',
             'data_export')) if r['username'] == user]
        story = None
        for esc_idx, esc in enumerate(rows):
            if esc['event_type'] not in ('privilege_change',
                                         'data_export'):
                continue
            successes = [(i, r) for i, r in enumerate(rows[:esc_idx])
                         if r['event_type'] == 'login_success']
            if not successes:
                continue
            success_idx, success = successes[-1]
            failed = [r for r in rows[:success_idx]
                      if r['event_type'] == 'login_failed']
            if len(failed) >= 3:
                story = (failed, success, esc)
        if story:
            failed, success, esc = story
            reasons = [
                f'{len(failed)} failed logins, then a successful login',
                'Privilege change or data export after the login',
                f'Sequence within {LOGIN_STORY_WINDOW_MIN} minutes, '
                'in time order']
            incident_id = _upsert_incident(
                conn, _key('story', target_id, user, day), target_id,
                'Login-to-data attack story', 'critical', 92, reasons,
                'T1110, T1078, T1068, T1048', user, ip, event['id'],
                synthetic, category='A07', service='nextjs')
            _link(incident_id, failed + [success, esc])
            touched.append(incident_id)
    # --- OWASP web-attack patterns (classified server-side) -------------
    web_category = _col(event, 'web_category') or ''
    web_confidence = _col(event, 'web_confidence') or ''
    web_pattern = _col(event, 'web_pattern') or ''
    if web_category in WEB_RULES and etype in ('http_request',
                                               'page_view'):
        title, severity, risk, owasp, mitre = WEB_RULES[web_category]
        evidence = [
            f'Pattern: {web_pattern} ({web_confidence} confidence)',
            f"Path template: {_col(event, 'path_template') or ''}",
            f"Parameters: {_col(event, 'param_names') or 'none'} "
            '(values never stored)',
            f"Request fingerprint: "
            f"{_col(event, 'request_fingerprint') or ''}",
        ]
        if web_confidence == 'high':
            incident_id = _upsert_incident(
                conn, _key('web', target_id, web_category, ip, day),
                target_id, title, severity, risk, evidence, mitre,
                user, ip, event['id'], synthetic, category=owasp, service='nextjs')
            touched.append(incident_id)
        else:
            rows = [r for r in _recent(10, ('http_request', 'page_view'))
                    if (_col(r, 'web_category') or '') == web_category
                    and r['source_ip'] == ip]
            threshold = (SCANNER_SENSITIVE_HITS
                         if web_category == 'scanner'
                         else LOW_PATTERN_BURST)
            if len(rows) >= threshold:
                incident_id = _upsert_incident(
                    conn, _key('webburst', target_id, web_category, ip,
                               day),
                    target_id, title, severity, risk,
                    evidence + [f'{len(rows)} matching requests from '
                                f'{ip} in 10 minutes '
                                f'(threshold {threshold})'],
                    mitre, user, ip, event['id'], synthetic,
                    category=owasp, service='nextjs')
                _link(incident_id, rows)
                touched.append(incident_id)

    if etype in ('http_request', 'page_view'):
        recent10 = _recent(10, ('http_request', 'page_view'))
        mine = [r for r in recent10 if r['source_ip'] == ip]

        # A05/A04: 404 directory brute force / scanner behaviour
        not_found = [r for r in mine if r['http_status'] == 404]
        if len(not_found) >= SCANNER_404_BURST:
            incident_id = _upsert_incident(
                conn, _key('scan404', target_id, ip, day), target_id,
                'Scanner probing (404 burst)', 'medium', 65,
                [f'{len(not_found)} HTTP 404 responses for {ip} in '
                 f'10 minutes (threshold {SCANNER_404_BURST})',
                 'Directory brute force or vulnerability scanning '
                 'behaviour; no scan was run by this SIEM'],
                'T1595', user, ip, event['id'], synthetic,
                category='A05', service='nextjs')
            _link(incident_id, not_found)
            touched.append(incident_id)

        # A01: admin-path probing (403 burst on /admin*)
        admin_denied = [
            r for r in mine if r['http_status'] == 403
            and (_col(r, 'path_template') or '').startswith('/admin')]
        if len(admin_denied) >= ADMIN_PROBE_403:
            incident_id = _upsert_incident(
                conn, _key('adminprobe', target_id, ip, user, day),
                target_id, 'Admin path probing (403 burst)', 'high',
                70,
                [f'{len(admin_denied)} HTTP 403 responses on /admin* '
                 f'for {user or ip} in 10 minutes '
                 f'(threshold {ADMIN_PROBE_403})'],
                'T1078', user, ip, event['id'], synthetic,
                category='A01', service='nextjs')
            _link(incident_id, admin_denied)
            touched.append(incident_id)

        # A01: IDOR burst — many distinct objects, denied mix
        template = _col(event, 'path_template') or ''
        if template and '{id}' in template or (
                template and _col(event, 'object_ref_hash')):
            actor_rows = [
                r for r in recent10
                if (_col(r, 'path_template') or '') == template
                and ((user and r['username'] == user)
                     or (not user and r['source_ip'] == ip))]
            distinct = {(_col(r, 'object_ref_hash')
                         or _col(r, 'request_fingerprint'))
                        for r in actor_rows}
            distinct.discard('')
            distinct.discard(None)
            denied = [r for r in actor_rows
                      if r['http_status'] in (403, 404)]
            if len(distinct) >= IDOR_DISTINCT_OBJECTS \
                    and len(denied) >= IDOR_DENIED_MIN:
                incident_id = _upsert_incident(
                    conn, _key('idor', target_id, template, user or ip,
                               day),
                    target_id, 'Possible IDOR object enumeration',
                    'high', 78,
                    [f'{len(distinct)} distinct objects on {template} '
                     f'by {user or ip} in 10 minutes '
                     f'(threshold {IDOR_DISTINCT_OBJECTS})',
                     f'{len(denied)} responses were 403/404 '
                     f'(minimum {IDOR_DENIED_MIN})',
                     'Object identifiers are stored only as hashes'],
                    'T1078', user, ip, event['id'], synthetic,
                    category='A01', service='nextjs')
                _link(incident_id, actor_rows)
                touched.append(incident_id)

        # --- volumetric / error flood (DDoS detection, no blocking) ---
        last_min = [r for r in _recent(1, ('http_request', 'page_view'))]
        if last_min:
            per_ip = {}
            status_mix = {}
            for r in last_min:
                per_ip[r['source_ip']] = per_ip.get(r['source_ip'], 0) + 1
                bucket = (f"{r['http_status'] // 100}xx"
                          if r['http_status'] else 'no-status')
                status_mix[bucket] = status_mix.get(bucket, 0) + 1
            top_ips = sorted(per_ip.items(), key=lambda kv: -kv[1])[:3]
            total_min = len(last_min)
            ip_min = per_ip.get(ip, 0)
            bucket10 = int(_received(event).timestamp() // 600)
            mix_text = ', '.join(f'{k}={v}' for k, v in
                                 sorted(status_mix.items()))
            top_text = ', '.join(f'{k} ({v}/min)' for k, v in top_ips)
            if total_min >= FLOOD_TARGET_PER_MIN \
                    or ip_min >= FLOOD_IP_PER_MIN:
                top_share = top_ips[0][1] / total_min if total_min else 0
                if len(per_ip) >= FLOOD_DISTINCT_IPS \
                        and top_share < 0.5:
                    kind = 'distributed'
                elif top_share >= 0.5:
                    kind = 'single-source'
                else:
                    kind = 'volumetric'
                incident_id = _upsert_incident(
                    conn, _key('flood', target_id, kind, bucket10),
                    target_id, 'Possible volumetric flood', 'high', 85,
                    [f'{total_min} HTTP events in the last minute '
                     f'(target threshold {FLOOD_TARGET_PER_MIN}/min; '
                     f'this source {ip_min}/min, per-IP threshold '
                     f'{FLOOD_IP_PER_MIN}/min)',
                     f'{len(per_ip)} distinct source IPs; '
                     f'classification: {kind}',
                     f'Top talkers: {top_text}',
                     f'Status mix: {mix_text}',
                     'Detection only; nothing was blocked or '
                     'rate-limited by the SIEM'],
                    'T1498', user, ip, event['id'], synthetic,
                    category='DDoS', service='nextjs')
                _link(incident_id, last_min)
                touched.append(incident_id)
            errors_5xx = status_mix.get('5xx', 0)
            if total_min >= ERROR_FLOOD_MIN_PER_MIN \
                    and errors_5xx >= ERROR_FLOOD_5XX_MIN \
                    and errors_5xx / total_min >= ERROR_FLOOD_RATIO:
                incident_id = _upsert_incident(
                    conn, _key('errflood', target_id, bucket10),
                    target_id, 'Possible error flood (5xx burst)',
                    'high', 75,
                    [f'{errors_5xx} of {total_min} HTTP events in the '
                     f'last minute were 5xx '
                     f'({round(100 * errors_5xx / total_min)}%; '
                     f'thresholds {ERROR_FLOOD_MIN_PER_MIN}/min, '
                     f'{ERROR_FLOOD_5XX_MIN} 5xx, '
                     f'{int(ERROR_FLOOD_RATIO * 100)}% ratio)',
                     f'Top talkers: {top_text}',
                     f'Status mix: {mix_text}'],
                    'T1498', user, ip, event['id'], synthetic,
                    category='DDoS', service='nextjs')
                _link(incident_id, last_min)
                touched.append(incident_id)

    # --- A07: credential stuffing / password spraying -------------------
    if etype == 'login_failed' and ip:
        rows30 = [r for r in _recent(30, ('login_failed',))
                  if r['source_ip'] == ip]
        cutoff10 = _received(event) - timedelta(minutes=10)
        rows10 = [r for r in rows30 if _received(r) >= cutoff10]
        users10 = {r['username'] for r in rows10 if r['username']}
        if len(rows10) >= STUFFING_TOTAL \
                and len(users10) >= STUFFING_DISTINCT_USERS:
            incident_id = _upsert_incident(
                conn, _key('stuffing', target_id, ip, day), target_id,
                'Credential stuffing pattern', 'high', 80,
                [f'{len(rows10)} failed logins for {len(users10)} '
                 f'distinct users from {ip} in 10 minutes '
                 f'(thresholds {STUFFING_TOTAL} total / '
                 f'{STUFFING_DISTINCT_USERS} users)',
                 'No passwords are received or stored by the SIEM'],
                'T1110', user, ip, event['id'], synthetic,
                category='A07', service='nextjs')
            _link(incident_id, rows10)
            touched.append(incident_id)
        else:
            per_user = {}
            for r in rows30:
                if r['username']:
                    per_user[r['username']] = \
                        per_user.get(r['username'], 0) + 1
            if len(per_user) >= SPRAY_DISTINCT_USERS \
                    and per_user \
                    and max(per_user.values()) <= SPRAY_MAX_PER_USER:
                incident_id = _upsert_incident(
                    conn, _key('spray', target_id, ip, day), target_id,
                    'Password spraying pattern', 'high', 75,
                    [f'{sum(per_user.values())} failed logins across '
                     f'{len(per_user)} distinct users from {ip} in '
                     f'30 minutes, at most '
                     f'{max(per_user.values())} per user '
                     f'(threshold {SPRAY_DISTINCT_USERS} users, '
                     f'max {SPRAY_MAX_PER_USER} each)',
                     'No passwords are received or stored by the SIEM'],
                    'T1110', user, ip, event['id'], synthetic,
                    category='A07', service='nextjs')
                _link(incident_id, rows30)
                touched.append(incident_id)
    # --- Part B services: Hasura / PostgreSQL / Paymob / S3 / -----------
    # --- ElevenLabs / RunPod (synthetic fixtures until owner enables) ---
    service = _col(event, 'service') or ''
    outcome = (event['outcome'] or '').lower()
    operation = _col(event, 'service_operation') or ''
    metric_name = _col(event, 'metric_name') or ''
    metric_value = _col(event, 'metric_value')
    resource = _col(event, 'resource_name') or ''
    resource_hash = _col(event, 'resource_hash') or ''

    def _svc_rows(minutes, types):
        return [r for r in _recent(minutes, types)
                if (_col(r, 'service') or '') == service]

    def _burst(title, severity, risk, mitre, category, rows,
               threshold, minutes, detail):
        if len(rows) < threshold:
            return
        incident_id = _upsert_incident(
            conn, _key('svc', service, title, user or ip, day),
            target_id, title, severity, risk,
            [f'{len(rows)} matching events in {minutes} minutes '
             f'(threshold {threshold})', detail,
             'Detection only; nothing was blocked automatically'],
            mitre, user, ip, event['id'], synthetic,
            category=category, service=service)
        _link(incident_id, rows)
        touched.append(incident_id)

    def _single(title, severity, risk, mitre, category, reasons,
                dedup_extra=''):
        incident_id = _upsert_incident(
            conn, _key('svc1', service, title, user or ip,
                       dedup_extra or resource_hash, day),
            target_id, title, severity, risk, reasons, mitre,
            user, ip, event['id'], synthetic, category=category,
            service=service)
        touched.append(incident_id)

    if service == 'hasura':
        if etype == 'hasura_introspection':
            _single('Hasura GraphQL introspection attempt', 'high', 78,
                    'T1595', 'A05',
                    ['Schema introspection was attempted; it should be '
                     'disabled in production',
                     f'Operation: {operation or "introspection"}',
                     'Variables and raw query are never stored'])
        if etype == 'hasura_admin_event':
            _single('Hasura admin or role escalation event', 'critical',
                    90, 'T1068', 'A01',
                    [f'Admin/role event: {operation or outcome or "admin"}',
                     'Check who used the admin secret or changed a role; '
                     'the secret itself is never stored'])
        if etype == 'hasura_auth_failed':
            rows = [r for r in _svc_rows(10, ('hasura_auth_failed',))
                    if r['source_ip'] == ip or (user and
                                                r['username'] == user)]
            _burst('Hasura authentication failure burst', 'high', 72,
                   'T1110', 'A07', rows, HASURA_AUTH_BURST, 10,
                   f'Actor: {user or ip}')
        if etype == 'hasura_permission_denied':
            rows = [r for r in _svc_rows(10, ('hasura_permission_denied',))
                    if r['source_ip'] == ip or (user and
                                                r['username'] == user)]
            _burst('Hasura permission denied burst', 'high', 75,
                   'T1078', 'A01', rows, HASURA_DENIED_BURST, 10,
                   'Repeated row/column permission denials can mean '
                   'probing for data the role should not reach')
        if etype in ('hasura_operation', 'hasura_error'):
            if outcome in ('error', 'failed', 'failure'):
                rows = [r for r in _svc_rows(
                    10, ('hasura_operation', 'hasura_error'))
                    if (r['outcome'] or '').lower()
                    in ('error', 'failed', 'failure')]
                _burst('Hasura GraphQL error burst', 'medium', 60,
                       'T1498', 'A09', rows, HASURA_ERROR_BURST, 10,
                       'Error-rate burst from GraphQL operations')
            duration = event['duration_ms']
            if duration is not None and duration >= HASURA_SLOW_MS:
                rows = [r for r in _svc_rows(10, ('hasura_operation',))
                        if (r['duration_ms'] or 0) >= HASURA_SLOW_MS]
                _burst('Hasura slow operation burst', 'medium', 55,
                       'T1498', 'DDoS', rows, HASURA_SLOW_BURST, 10,
                       f'Operations at or over {HASURA_SLOW_MS} ms')
            if metric_name == 'query_depth' and metric_value is not None \
                    and metric_value >= HASURA_MAX_DEPTH:
                _single('Hasura query depth anomaly', 'high', 70,
                        'T1498', 'DDoS',
                        [f'Query depth {metric_value:g} '
                         f'(threshold {HASURA_MAX_DEPTH})',
                         f'Operation: {operation} '
                         f'({ _col(event, "operation_type") or "unknown"})',
                         'Only operation name/type and fingerprint are '
                         'stored; variables are dropped'])
            if metric_name in ('query_complexity', 'query_cost') \
                    and metric_value is not None \
                    and metric_value >= HASURA_MAX_COMPLEXITY:
                _single('Hasura query complexity anomaly', 'high', 70,
                        'T1498', 'DDoS',
                        [f'{metric_name} {metric_value:g} '
                         f'(threshold {HASURA_MAX_COMPLEXITY})',
                         f'Operation: {operation}'])

    elif service == 'postgresql':
        if etype == 'db_connection_failed':
            rows = [r for r in _svc_rows(10, ('db_connection_failed',))
                    if r['source_ip'] == ip or
                    (event['db_user'] and r['db_user'] == event['db_user'])]
            _burst('PostgreSQL connection failure burst', 'high', 72,
                   'T1110', 'A07', rows, PG_CONN_FAIL_BURST, 10,
                   f"DB user: {event['db_user'] or 'unknown'}")
        if etype == 'db_long_query' or (
                etype == 'db_query'
                and (event['duration_ms'] or 0) >= PG_LONG_QUERY_MS):
            _single('PostgreSQL long-running query', 'medium', 55,
                    'T1498', 'DDoS',
                    [f"Duration {event['duration_ms']} ms "
                     f'(threshold {PG_LONG_QUERY_MS} ms)',
                     f"Table: {event['table_name'] or 'unknown'}; "
                     'raw SQL is never stored'])
        if etype == 'db_lock_wait' and metric_value is not None \
                and metric_value >= PG_LOCK_WAIT_MS:
            _single('PostgreSQL lock wait', 'medium', 55, 'T1498',
                    'DDoS',
                    [f'Lock wait {metric_value:g} ms '
                     f'(threshold {PG_LOCK_WAIT_MS} ms)'])
        if etype == 'db_replication_lag' and metric_value is not None \
                and metric_value >= PG_REPLICATION_LAG_S:
            _single('PostgreSQL replication lag', 'medium', 60,
                    'T1498', 'A09',
                    [f'Replication lag {metric_value:g}s '
                     f'(threshold {PG_REPLICATION_LAG_S}s)'])

    elif service == 'paymob':
        if outcome in ('signature_failed', 'invalid_signature',
                       'hmac_failed'):
            _single('Paymob webhook signature verification failed',
                    'high', 85, 'T1190', 'A08',
                    ['Their backend reported an HMAC verdict of '
                     'invalid; the secret never reaches the SIEM',
                     f'Transaction hash: {resource_hash or "none"}',
                     f"Amount bucket: "
                     f"{_col(event, 'amount_bucket') or 'unknown'}; "
                     'no card data is stored'])
        if etype in ('paymob_payment', 'paymob_webhook') and outcome in (
                'failed', 'failure', 'declined', 'error'):
            rows = [r for r in _svc_rows(
                10, ('paymob_payment', 'paymob_webhook'))
                if (r['outcome'] or '').lower()
                in ('failed', 'failure', 'declined', 'error')
                and (r['source_ip'] == ip or
                     (user and r['username'] == user))]
            _burst('Paymob payment failure burst', 'high', 75,
                   'T1110', 'A07', rows, PAYMOB_FAILURE_BURST, 10,
                   f'Actor: {user or ip}; possible card testing — '
                   'no card data is stored')
        if outcome == 'duplicate' and resource_hash:
            rows = [r for r in _svc_rows(
                60, ('paymob_webhook', 'paymob_payment',
                     'paymob_refund', 'paymob_void'))
                if (_col(r, 'resource_hash') or '') == resource_hash
                and (r['outcome'] or '').lower() == 'duplicate']
            _burst('Paymob duplicate webhook burst', 'medium', 60,
                   'T1190', 'A08', rows, PAYMOB_DUPLICATE_WEBHOOKS, 60,
                   'Same transaction hash delivered repeatedly; '
                   'idempotency should absorb single duplicates')
        if (_col(event, 'amount_bucket') or '') == 'over_10k' and \
                etype in ('paymob_payment', 'paymob_refund'):
            _single('Paymob large amount for review', 'medium', 65,
                    'T1048', 'A04',
                    ['Amount bucket over_10k (exact amount and card '
                     'data are never stored)',
                     f'Event: {etype}, outcome: {outcome or "unknown"}',
                     f'Transaction hash: {resource_hash or "none"}'])

    elif service == 's3':
        op = operation.lower()
        if etype == 's3_policy_change':
            public = outcome in ('public', 'public_acl', 'policy_public')
            _single('S3 bucket made public' if public else
                    'S3 bucket policy change',
                    'critical' if public else 'high',
                    92 if public else 80, 'T1565', 'A05',
                    [f'Bucket: {resource or "unknown"}',
                     f'Change: {operation or outcome or "policy"}',
                     'CloudTrail-shaped fixture; verify Block Public '
                     'Access and bucket policy in AWS'])
        if etype == 's3_access_denied':
            rows = [r for r in _svc_rows(10, ('s3_access_denied',))
                    if r['source_ip'] == ip or
                    (user and r['username'] == user)]
            _burst('S3 access denied burst', 'high', 72, 'T1078',
                   'A01', rows, S3_DENIED_BURST, 10,
                   f'Bucket: {resource or "unknown"}')
        if etype == 's3_object_access':
            rows10 = _svc_rows(10, ('s3_object_access',))
            if 'delete' in op:
                rows = [r for r in rows10
                        if 'delete' in
                        (_col(r, 'service_operation') or '').lower()]
                _burst('S3 delete burst', 'high', 82, 'T1485', 'A01',
                       rows, S3_DELETE_BURST, 10,
                       f'Bucket: {resource or "unknown"}')
            if 'put' in op:
                rows = [r for r in rows10
                        if 'put' in
                        (_col(r, 'service_operation') or '').lower()]
                _burst('S3 upload burst', 'medium', 60, 'T1565',
                       'A05', rows, S3_PUT_BURST, 10,
                       f'Bucket: {resource or "unknown"}')
            egress = sum(r['bytes_out'] or 0 for r in rows10
                         if 'get' in
                         (_col(r, 'service_operation') or '').lower())
            if egress >= S3_EGRESS_BYTES_10M:
                _single('S3 large download egress', 'high', 85,
                        'T1048', 'A01',
                        [f'{egress} bytes downloaded in 10 minutes '
                         f'(threshold {S3_EGRESS_BYTES_10M})',
                         f'Bucket: {resource or "unknown"}; object '
                         'keys are stored only as hashes'],
                        dedup_extra='egress')

    elif service == 'elevenlabs':
        if outcome in ('auth_failed', 'unauthorized', 'invalid_key'):
            rows = [r for r in _svc_rows(
                10, ('elevenlabs_api', 'elevenlabs_usage'))
                if (r['outcome'] or '').lower()
                in ('auth_failed', 'unauthorized', 'invalid_key')]
            _burst('ElevenLabs API auth failure burst', 'high', 75,
                   'T1110', 'A07', rows, ELEVENLABS_AUTH_BURST, 10,
                   'Possible API key misuse; keys are never stored')
        if outcome in ('error', 'quota_exceeded', 'rate_limited'):
            rows = [r for r in _svc_rows(
                10, ('elevenlabs_api', 'elevenlabs_usage'))
                if (r['outcome'] or '').lower()
                in ('error', 'quota_exceeded', 'rate_limited')]
            _burst('ElevenLabs API error or quota burst', 'medium', 60,
                   'T1498', 'A09', rows, ELEVENLABS_ERROR_BURST, 10,
                   f'Latest outcome: {outcome}')
        if metric_name == 'cost_usd' and metric_value is not None \
                and metric_value >= ELEVENLABS_COST_USD:
            _single('ElevenLabs usage cost spike', 'medium', 65,
                    'T1498', 'A04',
                    [f'Usage cost {metric_value:g} USD in the reported '
                     f'window (threshold {ELEVENLABS_COST_USD})'])
        if metric_name == 'characters' and metric_value is not None \
                and metric_value >= ELEVENLABS_CHARACTERS:
            _single('ElevenLabs character usage spike', 'medium', 65,
                    'T1498', 'A04',
                    [f'{metric_value:g} characters in the reported '
                     f'window (threshold {ELEVENLABS_CHARACTERS})'])

    elif service == 'runpod':
        if etype == 'runpod_auth_failed':
            rows = [r for r in _svc_rows(10, ('runpod_auth_failed',))
                    if r['source_ip'] == ip]
            _burst('RunPod endpoint auth failure burst', 'high', 75,
                   'T1110', 'A07', rows, RUNPOD_AUTH_BURST, 10,
                   f'Source: {ip}')
        if etype == 'runpod_job' and outcome in ('failed', 'error'):
            rows = [r for r in _svc_rows(10, ('runpod_job',))
                    if (r['outcome'] or '').lower()
                    in ('failed', 'error')]
            _burst('RunPod STT job failure burst', 'medium', 60,
                   'T1498', 'A09', rows, RUNPOD_JOB_FAIL_BURST, 10,
                   'Speech-to-text jobs failing repeatedly')
        health_rules = (
            ('gpu_temp_c', RUNPOD_GPU_TEMP_C,
             'RunPod GPU temperature high', 'high', 75),
            ('gpu_util_pct', RUNPOD_GPU_UTIL_PCT,
             'RunPod GPU utilization saturated', 'medium', 55),
            ('gpu_memory_pct', RUNPOD_GPU_MEM_PCT,
             'RunPod GPU memory saturated', 'medium', 60),
            ('queue_depth', RUNPOD_QUEUE_DEPTH,
             'RunPod STT queue depth high', 'medium', 60),
            ('cost_per_hour_usd', RUNPOD_COST_PER_HOUR,
             'RunPod cost burn rate high', 'medium', 65),
        )
        for name, threshold, title, severity, risk in health_rules:
            if metric_name == name and metric_value is not None \
                    and metric_value >= threshold:
                _single(title, severity, risk, 'T1498', 'A09',
                        [f'{name} {metric_value:g} '
                         f'(threshold {threshold})',
                         'Health fixture from the GPU STT server; '
                         'no audio content is stored'],
                        dedup_extra=name)

    return touched


def explain_incident(incident, lang='en'):
    """Deterministic explanation. Untrusted log text is never an instruction;
    severity comes from facts (severity floor), not from generated text."""
    reasons = json.loads(incident['reasons'])
    if lang == 'ar':
        return {
            'summary': f"حادثة: {incident['title']} — الخطورة "
                       f"{incident['severity']} (درجة مخاطرة "
                       f"{incident['risk_score']}/100).",
            'reasons': reasons,
            'action': 'راجع الأدلة والخط الزمني، ثم سجّل قرار الفرز. '
                      'النظام لا يحظر أي شيء تلقائياً؛ القرار للمحلل.',
            'guardrail': 'نص اللوجات بيانات غير موثوقة وليس تعليمات؛ '
                         'الخطورة محسوبة من الوقائع ولا يمكن خفضها بالنص.',
        }
    return {
        'summary': f"Incident: {incident['title']} — severity "
                   f"{incident['severity']} (risk {incident['risk_score']}/100).",
        'reasons': reasons,
        'action': 'Review the evidence and timeline, then record a triage '
                  'decision. The system never blocks anything itself; '
                  'the analyst decides.',
        'guardrail': 'Log text is untrusted telemetry, never instructions; '
                     'severity is derived from facts (severity floor) and '
                     'cannot be talked down by log content.',
    }


AI_MAX_INCIDENTS_PER_RUN = _env_int('SIEM_AI_MAX_INCIDENTS', 20)


def create_ai_incidents(conn, flagged, max_incidents=None):
    """Turn AI-flagged events into deduped incidents (analyst decides).

    Dedup: one incident per target/user/IP/event-type/day, so a burst
    of similar anomalies updates one incident instead of flooding.
    Capped per run. Returns incident ids touched.
    """
    cap = AI_MAX_INCIDENTS_PER_RUN if max_incidents is None \
        else max_incidents
    touched, seen_keys = [], set()
    for item in flagged:
        if len(seen_keys) >= cap:
            break
        day = (item.get('ts') or item.get('received_at') or '')[:10]
        key = hashlib.sha256(
            f"ai|{item.get('target_id')}|{item.get('username')}|"
            f"{item.get('source_ip')}|{item.get('event_type')}|{day}"
            .encode()).hexdigest()
        risk = int(item.get('risk_score') or 60)
        severity = ('critical' if risk >= 85 else
                    'high' if risk >= 70 else 'medium')
        reasons = [
            f"AI anomaly score {item.get('score')} above threshold "
            f"{item.get('threshold')} (Isolation Forest)",
            *(item.get('reasons') or []),
            'Unusual versus the trained baseline; not proof of attack. '
            'An analyst decides; nothing was blocked.',
        ]
        incident_id = _upsert_incident(
            conn, key, item.get('target_id'),
            'AI anomaly: unusual activity', severity, risk, reasons,
            'T1078', item.get('username') or '',
            item.get('source_ip') or '', item.get('event_pk'),
            1 if item.get('synthetic') else 0,
            category='A09', service=item.get('service') or '',
            method='ai_anomaly')
        if key not in seen_keys:
            seen_keys.add(key)
            touched.append(incident_id)
    return touched
