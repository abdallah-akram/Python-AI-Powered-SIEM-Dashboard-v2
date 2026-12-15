"""Deterministic SIEM-side detection over ingested events.

Rules only — no automatic blocking, ever. Database rules run on synthetic
fixtures in this phase; connecting a real DB audit log is Part B (deferred).
"""
import hashlib
import json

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


def _upsert_incident(conn, dedup_key, target_id, title, severity, risk,
                     reasons, mitre, username, source_ip, event_pk, synthetic):
    ts = now_iso()
    conn.execute(
        """INSERT INTO incidents(dedup_key,target_id,title,severity,risk_score,
           reasons,mitre,method,username,source_ip,first_seen,last_seen,synthetic)
           VALUES(?,?,?,?,?,?,?,'rule-based',?,?,?,?,?)
           ON CONFLICT(dedup_key) DO UPDATE SET last_seen=excluded.last_seen,
             risk_score=MAX(risk_score,excluded.risk_score)""",
        (dedup_key, target_id, title, severity, risk, json.dumps(reasons),
         mitre, username, source_ip, ts, ts, synthetic))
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
            user, ip, event['id'], synthetic))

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
                'T1110', user, ip, event['id'], synthetic))
        if len(failed) >= 3 and success and escalated:
            key = hashlib.sha256(
                f"story|{target_id}|{user}|{day}".encode()).hexdigest()
            reasons = [f'{len(failed)} failed logins, then a successful login',
                       'Privilege change or data export after the login']
            incident_id = _upsert_incident(
                conn, key, target_id,
                'Login-to-data attack story', 'critical', 92, reasons,
                'T1110, T1078, T1068, T1048', user, ip, event['id'], synthetic)
            for r in rows:  # link the whole story, not just the last event
                conn.execute('INSERT OR IGNORE INTO incident_events VALUES(?,?)',
                             (incident_id, r['id']))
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
