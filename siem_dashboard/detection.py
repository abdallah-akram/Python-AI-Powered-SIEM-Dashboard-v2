"""Deterministic SIEM-side detection over ingested events.

Rules only — no automatic blocking, ever. Database rules run on synthetic
fixtures in this phase; connecting a real DB audit log is Part B (deferred).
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
                     category=''):
    ts = now_iso()
    conn.execute(
        """INSERT INTO incidents(dedup_key,target_id,title,severity,risk_score,
           reasons,mitre,method,username,source_ip,first_seen,last_seen,
           synthetic,category)
           VALUES(?,?,?,?,?,?,?,'rule-based',?,?,?,?,?,?)
           ON CONFLICT(dedup_key) DO UPDATE SET last_seen=excluded.last_seen,
             risk_score=MAX(risk_score,excluded.risk_score),
             severity=excluded.severity, reasons=excluded.reasons,
             category=excluded.category""",
        (dedup_key, target_id, title, severity, risk, json.dumps(reasons),
         mitre, username, source_ip, ts, ts, synthetic, category))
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
            category=DB_CATEGORY.get(etype, 'A01')))

    # --- login story correlation ------------------------------------------
    if etype in ('login_failed', 'login_success', 'privilege_change',
                 'data_export') and user:
        rows = conn.execute(
            """SELECT * FROM events WHERE target_id=? AND username=?
               AND event_type IN ('login_failed','login_success',
                                  'privilege_change','data_export')
               ORDER BY ts DESC LIMIT 50""", (target_id, user)).fetchall()
        failed = [r for r in rows if r['event_type'] == 'login_failed']
        success = [r for r in rows if r['event_type'] == 'login_success']
        escalated = [r for r in rows if r['event_type'] in
                     ('privilege_change', 'data_export')]
        if len(failed) >= 5 and not success and not escalated:
            key = hashlib.sha256(
                f"brute|{target_id}|{user}|{day}".encode()).hexdigest()
            touched.append(_upsert_incident(
                conn, key, target_id,
                'Brute-force login burst', 'high', 70,
                [f'{len(failed)} failed logins for {user}'],
                'T1110', user, ip, event['id'], synthetic,
                category='A07'))
        if len(failed) >= 3 and success and escalated:
            key = hashlib.sha256(
                f"story|{target_id}|{user}|{day}".encode()).hexdigest()
            reasons = [f'{len(failed)} failed logins, then a successful login',
                       'Privilege change or data export after the login']
            incident_id = _upsert_incident(
                conn, key, target_id,
                'Login-to-data attack story', 'critical', 92, reasons,
                'T1110, T1078, T1068, T1048', user, ip, event['id'],
                synthetic, category='A07')
            for r in rows:  # link the whole story, not just the last event
                conn.execute('INSERT OR IGNORE INTO incident_events VALUES(?,?)',
                             (incident_id, r['id']))
            touched.append(incident_id)
    # --- OWASP web-attack patterns (classified server-side) -------------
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
        return conn.execute(sql + ' ORDER BY received_at, id',
                            params).fetchall()

    def _link(incident_id, rows):
        for r in rows[-50:]:
            conn.execute(
                'INSERT OR IGNORE INTO incident_events VALUES(?,?)',
                (incident_id, r['id']))

    def _key(*parts):
        return hashlib.sha256(
            '|'.join(str(p) for p in parts).encode()).hexdigest()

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
                user, ip, event['id'], synthetic, category=owasp)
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
                    category=owasp)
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
                category='A05')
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
                category='A01')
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
                    category='A01')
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
                    category='DDoS')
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
                    category='DDoS')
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
                category='A07')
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
                    category='A07')
                _link(incident_id, rows30)
                touched.append(incident_id)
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
