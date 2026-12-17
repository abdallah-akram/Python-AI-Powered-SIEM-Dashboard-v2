"""Deterministic SIEM-side detection over ingested events.

Rules only — no automatic blocking, ever. Part B service adapters
(GraphQL API, database, payment gateway, object storage,
text-to-speech, speech-to-text) run on synthetic fixtures until an
operator enables each production source; nothing here
connects to production. See docs/PARTB_INTEGRATION.md.
"""
import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone

from . import cases, enrich, notify, phase10, risk
from .db import audit, now_iso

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
GRAPHQL_AUTH_BURST = _env_int('SIEM_GRAPHQL_AUTH_BURST', 10)      # /10 min
GRAPHQL_DENIED_BURST = _env_int('SIEM_GRAPHQL_DENIED_BURST', 10)  # /10 min
GRAPHQL_ERROR_BURST = _env_int('SIEM_GRAPHQL_ERROR_BURST', 20)    # /10 min
GRAPHQL_SLOW_BURST = _env_int('SIEM_GRAPHQL_SLOW_BURST', 5)       # /10 min
GRAPHQL_SLOW_MS = _env_int('SIEM_GRAPHQL_SLOW_MS', 2000)
GRAPHQL_MAX_DEPTH = _env_int('SIEM_GRAPHQL_MAX_DEPTH', 10)
GRAPHQL_MAX_COMPLEXITY = _env_int('SIEM_GRAPHQL_MAX_COMPLEXITY', 1000)
PG_CONN_FAIL_BURST = _env_int('SIEM_PG_CONN_FAIL_BURST', 10)    # /10 min
PG_LONG_QUERY_MS = _env_int('SIEM_PG_LONG_QUERY_MS', 30000)
PG_LOCK_WAIT_MS = _env_int('SIEM_PG_LOCK_WAIT_MS', 10000)
PG_REPLICATION_LAG_S = _env_int('SIEM_PG_REPLICATION_LAG_S', 60)
PAYMENT_FAILURE_BURST = _env_int('SIEM_PAYMENT_FAILURE_BURST', 10)  # /10m
PAYMENT_DUPLICATE_WEBHOOKS = _env_int('SIEM_PAYMENT_DUP_WEBHOOKS', 3)
STORAGE_DELETE_BURST = _env_int('SIEM_STORAGE_DELETE_BURST', 20)          # /10 min
STORAGE_PUT_BURST = _env_int('SIEM_STORAGE_PUT_BURST', 100)               # /10 min
STORAGE_DENIED_BURST = _env_int('SIEM_STORAGE_DENIED_BURST', 20)          # /10 min
STORAGE_EGRESS_BYTES_10M = _env_int('SIEM_STORAGE_EGRESS_BYTES', 1_000_000_000)
TTS_AUTH_BURST = _env_int('SIEM_TTS_AUTH_BURST', 5)       # /10 min
TTS_ERROR_BURST = _env_int('SIEM_TTS_ERROR_BURST', 10)    # /10 min
TTS_COST_USD = _env_int('SIEM_TTS_COST_USD', 50)
TTS_CHARACTERS = _env_int('SIEM_TTS_CHARACTERS', 500000)
STT_AUTH_BURST = _env_int('SIEM_STT_AUTH_BURST', 5)       # /10 min
STT_JOB_FAIL_BURST = _env_int('SIEM_STT_JOB_FAIL_BURST', 5)
STT_GPU_TEMP_C = _env_int('SIEM_STT_GPU_TEMP_C', 85)
STT_GPU_UTIL_PCT = _env_int('SIEM_STT_GPU_UTIL_PCT', 95)
STT_GPU_MEM_PCT = _env_int('SIEM_STT_GPU_MEM_PCT', 95)
STT_QUEUE_DEPTH = _env_int('SIEM_STT_QUEUE_DEPTH', 50)
STT_COST_PER_HOUR = _env_int('SIEM_STT_COST_PER_HOUR', 20)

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

# --- rule identity + shadow/monitor mode (v3 Phase 1) --------------------
# Every incident this module creates passes through _upsert_incident,
# which is the single choke point for monitor mode: in monitor mode it
# records a rule_hits row (what would have been raised) and returns
# None instead of creating an incident. No incident means no
# notification either (notifications arrive in a later phase and must
# key off incidents, never rule_hits).
#
# Rule identity: an explicit rule_id when the caller passes one, else
# a slug of the incident title. Titles are stable literals, and the
# failure mode is safe: renaming a title makes it a NEW rule, which
# starts in monitor mode instead of silently enforcing. Rules that
# existed before Phase 1 are registered below with default 'enforce'
# so current coverage never changes. Later phases register each new
# rule with register_rule(...) (default 'monitor'); an unregistered
# rule_id also defaults to monitor. Promotion to enforce needs an
# explicit Admin action after SIEM_RULE_MONITOR_DAYS in monitor mode;
# nothing auto-promotes, ever.


def rule_id_for_title(title: str) -> str:
    """Stable rule_id slug derived from an incident title."""
    slug = re.sub(r'[^a-z0-9]+', '_', str(title).lower()).strip('_')
    return slug or 'unnamed_rule'


# rule_id -> {'title': str, 'default_mode': 'enforce'|'monitor'}
RULE_REGISTRY: dict = {}


def register_rule(rule_id: str, title: str,
                  default_mode: str = 'monitor') -> None:
    """Register a detection rule. New rules default to monitor mode
    (shadow) until an Admin promotes them; pass default_mode='enforce'
    only for rules that already alerted before Phase 1."""
    if default_mode not in ('enforce', 'monitor'):
        raise ValueError("default_mode must be 'enforce' or 'monitor'")
    RULE_REGISTRY[rule_id] = {'title': title,
                              'default_mode': default_mode}


# Titles of every rule that already created incidents before Phase 1
# (DB_RULES/WEB_RULES titles are added from those dicts below).
_EXISTING_RULE_TITLES = (
    'Bulk database export',
    'Brute-force login burst', 'Login-to-data attack story',
    'Scanner probing (404 burst)', 'Admin path probing (403 burst)',
    'Possible IDOR object enumeration', 'Possible volumetric flood',
    'Possible error flood (5xx burst)', 'Credential stuffing pattern',
    'Password spraying pattern',
    'GraphQL API introspection attempt',
    'GraphQL admin or role escalation event',
    'GraphQL authentication failure burst',
    'GraphQL permission denied burst', 'GraphQL API error burst',
    'GraphQL slow operation burst', 'GraphQL query depth anomaly',
    'GraphQL query complexity anomaly',
    'Database connection failure burst', 'Database long-running query',
    'Database lock wait', 'Database replication lag',
    'Payment gateway webhook signature verification failed',
    'Payment gateway payment failure burst',
    'Payment gateway duplicate webhook burst',
    'Payment gateway large amount for review',
    'Storage bucket made public', 'Storage bucket policy change',
    'Storage access denied burst', 'Storage delete burst',
    'Storage upload burst', 'Storage large download egress',
    'Text-to-speech API auth failure burst',
    'Text-to-speech API error or quota burst',
    'Text-to-speech usage cost spike',
    'Text-to-speech character usage spike',
    'Speech-to-text endpoint auth failure burst',
    'Speech-to-text job failure burst',
    'Speech-to-text GPU temperature high',
    'Speech-to-text GPU utilization saturated',
    'Speech-to-text GPU memory saturated',
    'Speech-to-text queue depth high',
    'Speech-to-text cost burn rate high',
)
for _title in (_EXISTING_RULE_TITLES
               + tuple(v[0] for v in DB_RULES.values())
               + tuple(v[0] for v in WEB_RULES.values())):
    register_rule(rule_id_for_title(_title), _title,
                  default_mode='enforce')
# The AI detector already created incidents (via the lab evaluate
# action) before Phase 1, so it stays enforce. The statistical
# detector never created incidents before Phase 1; wiring it into
# production ingest is a new alerting rule, so it starts in monitor.
register_rule('ai_anomaly', 'AI anomaly: unusual activity',
              default_mode='enforce')
register_rule('statistical_baseline',
              'Statistical anomaly: unusual activity',
              default_mode='monitor')
# Phase 4 geo/ASN rules: new alerting rules, so monitor mode first.
register_rule('impossible_travel',
              'Impossible travel — logins too far apart too fast',
              default_mode='monitor')
register_rule('new_country_for_user',
              'New country for this user — first login from a new place',
              default_mode='monitor')
register_rule('new_asn_for_user',
              'New network (ASN) for this user — first login from a '
              'new provider network',
              default_mode='monitor')
register_rule('login_from_hosting_asn',
              'Login from a hosting/cloud network — often used to '
              'hide the real location',
              default_mode='monitor')
# Phase 7 silence detection: a new alerting rule, so monitor mode
# first (silence false-alarms during deploys/outages; an Admin
# promotes it after observing shadow hits). See DECISIONS.
register_rule('source_silent',
              'Source silent — a monitored service stopped '
              'sending logs (Security Logging and Monitoring '
              'Failures)',
              default_mode='monitor')
# Phase 10 cost-abuse rules: new alerting rules, monitor mode first
# (usage baselines need shadow evidence before they alert).
for _cost_rule_id, _cost_title in phase10.COST_TITLES.items():
    register_rule(_cost_rule_id, _cost_title,
                  default_mode='monitor')
del _cost_rule_id, _cost_title
# Phase 10 web honeytoken: enforce by design. A decoy path/key has
# no legitimate use, so a match is zero-false-positive by
# construction and waiting out a monitor period would only delay a
# P1. An Admin can still demote it like any rule. See DECISIONS.
register_rule('web_honeytoken', phase10.HONEYTOKEN_TITLE,
              default_mode='enforce')
register_rule('many_countries_one_user',
              'Many countries for one user in an hour — possible '
              'shared or stolen account',
              default_mode='monitor')
del _title


def monitor_days() -> int:
    """Days a new rule stays in monitor mode before an Admin may
    promote it (SIEM_RULE_MONITOR_DAYS, default 7)."""
    try:
        return max(0, int(os.environ.get('SIEM_RULE_MONITOR_DAYS', '7')))
    except ValueError:
        return 7


def _rule_mode_row(conn, rule_id):
    try:
        return conn.execute(
            'SELECT * FROM rule_modes WHERE rule_id=?',
            (rule_id,)).fetchone()
    except sqlite3.OperationalError:
        return None  # pre-Phase-1 database not migrated yet


def rule_mode(conn, rule_id: str) -> str:
    """Effective mode: stored row wins, else the registered default,
    else monitor (an unknown rule is a new rule). If the rule_modes
    table does not exist yet, enforce: never suppress existing
    coverage because a migration has not run."""
    try:
        row = conn.execute(
            'SELECT mode FROM rule_modes WHERE rule_id=?',
            (rule_id,)).fetchone()
    except sqlite3.OperationalError:
        return 'enforce'
    if row is not None:
        return row['mode']
    registered = RULE_REGISTRY.get(rule_id)
    return registered['default_mode'] if registered else 'monitor'


def ensure_rule_modes(conn) -> None:
    """Seed monitor rows for registered monitor-default rules that
    have none yet, so their monitor clock starts at first startup
    after deployment, not at first hit. Caller commits."""
    try:
        for rule_id, info in RULE_REGISTRY.items():
            if info['default_mode'] == 'monitor':
                conn.execute(
                    'INSERT OR IGNORE INTO rule_modes'
                    '(rule_id,mode,since) VALUES(?,?,?)',
                    (rule_id, 'monitor', now_iso()))
    except sqlite3.OperationalError:
        pass  # table arrives with the Phase 1 migration in init_db


def _ensure_monitor_row(conn, rule_id):
    conn.execute(
        'INSERT OR IGNORE INTO rule_modes(rule_id,mode,since) '
        'VALUES(?,?,?)', (rule_id, 'monitor', now_iso()))


def _record_rule_hit(conn, rule_id, dedup_key, target_id, entity,
                     event_pk, title, reasons):
    """Shadow record of what a monitor-mode rule would have raised.
    Deduped like incidents: repeats bump hit_count/last_seen.
    Returns the story's hit_count after this hit."""
    ts = now_iso()
    explanation = (f'{title}: ' + '; '.join(str(r) for r in reasons))[:1000]
    conn.execute(
        """INSERT INTO rule_hits(rule_id,dedup_key,target_id,entity,
           event_id,explanation,hit_count,first_seen,last_seen)
           VALUES(?,?,?,?,?,?,1,?,?)
           ON CONFLICT(dedup_key) DO UPDATE SET
             hit_count=hit_count+1, last_seen=excluded.last_seen,
             event_id=excluded.event_id,
             explanation=excluded.explanation""",
        (rule_id, dedup_key, target_id, entity or '', event_pk,
         explanation, ts, ts))
    row = conn.execute(
        'SELECT hit_count FROM rule_hits WHERE dedup_key=?',
        (dedup_key,)).fetchone()
    return row['hit_count'] if row else 1


def _award_risk(conn, **kwargs):
    """Phase 5 entity risk points from the detection choke point.
    A risk-scoring failure must never fail detection or ingest, so
    errors are audited (class only) and swallowed, like the
    notification enqueue."""
    try:
        return risk.award(conn, **kwargs)
    except Exception as exc:
        try:
            audit(conn, 'system', 'risk_award_failed',
                  f'rule={kwargs.get("rule_id")} '
                  f'error={type(exc).__name__}')
        except Exception:
            pass
        return None


def list_rules(conn, scope=None) -> list:
    """All known rules (registry merged with stored rows) with mode,
    since, promotion state, eligibility and shadow-hit totals, for
    the Admin rules page. Monitor rules sort first. Shadow-hit
    totals are restricted to ``scope`` (Phase 2; None = all)."""
    from . import scope as scopemod
    clause, params = scopemod.clause('target_id', scope)
    rows = {}
    try:
        rows = {r['rule_id']: dict(r) for r in conn.execute(
            'SELECT * FROM rule_modes')}
        hits = {r['rule_id']: dict(r) for r in conn.execute(
            'SELECT rule_id, SUM(hit_count) AS total, '
            'MAX(last_seen) AS last_hit FROM rule_hits '
            f'WHERE {clause} GROUP BY rule_id', params)}
    except sqlite3.OperationalError:
        hits = {}
    days = monitor_days()
    out = []
    for rule_id in sorted(set(RULE_REGISTRY) | set(rows)):
        info = RULE_REGISTRY.get(rule_id, {})
        row = rows.get(rule_id)
        mode = row['mode'] if row else info.get('default_mode',
                                                'monitor')
        since = row['since'] if row else None
        eligible_at = None
        if mode == 'monitor' and since:
            try:
                start = datetime.fromisoformat(
                    since.replace('Z', '+00:00'))
                if start.tzinfo is None:
                    start = start.replace(tzinfo=timezone.utc)
                eligible_at = (start + timedelta(days=days)).isoformat(
                    timespec='seconds')
            except ValueError:
                eligible_at = None
        hit = hits.get(rule_id, {})
        out.append({
            'rule_id': rule_id,
            'title': info.get('title') or rule_id,
            'mode': mode, 'since': since,
            'promoted_by': row['promoted_by'] if row else None,
            'promoted_at': row['promoted_at'] if row else None,
            'eligible_at': eligible_at,
            'monitor_days': days,
            'hit_total': hit.get('total') or 0,
            'last_hit': hit.get('last_hit'),
        })
    out.sort(key=lambda r: (r['mode'] != 'monitor', r['title'].lower()))
    return out


def recent_rule_hits(conn, limit: int = 50, scope=None) -> list:
    """Recent shadow hits, restricted to ``scope`` (Phase 2):
    None = Admin/all targets, else only assigned target ids
    (NULL-target hits are Admin-only). Callers must pass the
    signed-in user's scope; the default keeps internal/Admin use
    working."""
    from . import scope as scopemod
    clause, params = scopemod.clause('target_id', scope)
    try:
        return [dict(r) for r in conn.execute(
            f'SELECT * FROM rule_hits WHERE {clause} '
            'ORDER BY last_seen DESC, id DESC LIMIT ?',
            params + [limit])]
    except sqlite3.OperationalError:
        return []


def promote_rule(conn, rule_id: str, actor: str,
                 days: int = None) -> dict:
    """Admin promotion monitor -> enforce. Refuses before the monitor
    period has elapsed; never happens automatically. Audits and
    leaves the commit to the caller."""
    row = _rule_mode_row(conn, rule_id)
    if row is None or row['mode'] != 'monitor':
        raise ValueError(f'rule {rule_id!r} is not in monitor mode')
    required = monitor_days() if days is None else max(0, int(days))
    try:
        since = datetime.fromisoformat(
            str(row['since']).replace('Z', '+00:00'))
    except ValueError:
        since = datetime.now(timezone.utc)
    if since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    eligible = since + timedelta(days=required)
    now = datetime.now(timezone.utc)
    if now < eligible:
        raise ValueError(
            f'rule {rule_id!r} stays in monitor mode until '
            f'{eligible.isoformat(timespec="seconds")} '
            f'({required} day(s) from {row["since"]}); review its '
            'shadow hits first, then promote')
    ts = now_iso()
    conn.execute(
        'UPDATE rule_modes SET mode=?,since=?,promoted_by=?,'
        'promoted_at=? WHERE rule_id=?',
        ('enforce', ts, actor, ts, rule_id))
    audit(conn, actor, 'rule_promoted',
          f'rule={rule_id} monitor_since={row["since"]}')
    return {'rule_id': rule_id, 'mode': 'enforce',
            'promoted_by': actor, 'promoted_at': ts}


def demote_rule(conn, rule_id: str, actor: str) -> dict:
    """Admin demotion enforce -> monitor (shadow). The monitor clock
    restarts, so re-promotion again needs the monitor period plus an
    explicit Admin confirmation. Audits; caller commits."""
    if rule_mode(conn, rule_id) == 'monitor':
        raise ValueError(f'rule {rule_id!r} is already in monitor mode')
    ts = now_iso()
    conn.execute(
        'INSERT INTO rule_modes(rule_id,mode,since,promoted_by,'
        'promoted_at) VALUES(?,?,?,NULL,NULL) '
        'ON CONFLICT(rule_id) DO UPDATE SET mode=excluded.mode,'
        'since=excluded.since,promoted_by=NULL,promoted_at=NULL',
        (rule_id, 'monitor', ts))
    audit(conn, actor, 'rule_demoted', f'rule={rule_id}')
    return {'rule_id': rule_id, 'mode': 'monitor', 'since': ts}


def _upsert_incident(conn, dedup_key, target_id, title, severity, risk,
                     reasons, mitre, username, source_ip, event_pk, synthetic,
                     category='', service='', method='rule-based',
                     rule_id=None, asset_id=None):
    """Create/update an incident, or shadow-record it in monitor mode.

    Returns the incident id, or None when the rule is in monitor mode
    (a rule_hits row was recorded instead; no incident, and therefore
    no notification, is created). Callers must tolerate None."""
    rid = rule_id or rule_id_for_title(title)
    # Phase 7: documented severity floor for specified rules on
    # very critical confirmed assets (never downgrades; applies
    # to shadow hits too so promotion previews are honest).
    severity = cases.severity_floor(conn, rid, target_id, service,
                                    severity)
    if rule_mode(conn, rid) == 'monitor':
        _ensure_monitor_row(conn, rid)
        hit_count = _record_rule_hit(
            conn, rid, dedup_key, target_id,
            username or source_ip, event_pk, title, reasons)
        # Phase 5: monitor hits write SHADOW risk points (shown
        # separately, never alerting). First hit awards full
        # points; repeats award a capped fraction (see risk.award).
        _award_risk(
            conn, rule_id=rid, title=title, severity=severity,
            risk_score=risk, mitre=mitre, target_id=target_id,
            username=username, source_ip=source_ip, service=service,
            incident_id=None, shadow=True, dedup_key=dedup_key,
            event_pk=event_pk, synthetic=synthetic,
            mode=('monitor_creation' if hit_count == 1
                  else 'monitor_repeat'))
        return None
    # Phase 3: know whether this upsert creates the incident or
    # raises its severity, so notifications fire exactly on those
    # transitions (not on every repeat). Severity never downgrades
    # on a dedup update: a story that once reached critical stays
    # critical until an analyst dispositions it.
    existing = conn.execute(
        'SELECT id, severity, risk_score FROM incidents '
        'WHERE dedup_key=?', (dedup_key,)).fetchone()
    if existing is not None and notify.SEVERITY_RANK.get(
            existing['severity'], 0) > notify.SEVERITY_RANK.get(
            severity, 0):
        severity = existing['severity']
    ts = now_iso()
    # Phase 7 case fields, captured at creation only: the
    # ON CONFLICT update deliberately does not touch priority,
    # detected_at, SLA dues or the evidence snapshot, so repeats
    # and severity escalations never rewrite the original case.
    case_fields = cases.creation_fields(
        conn, severity=severity, title=title, service=service,
        username=username, source_ip=source_ip, event_pk=event_pk,
        asset_id=asset_id)
    conn.execute(
        """INSERT INTO incidents(dedup_key,target_id,title,severity,risk_score,
           reasons,mitre,method,username,source_ip,first_seen,last_seen,
           synthetic,category,service,priority,first_evidence_at,
           detected_at,sla_ack_due,sla_resolve_due,evidence_snapshot,
           asset_id,rule_id)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(dedup_key) DO UPDATE SET last_seen=excluded.last_seen,
             risk_score=MAX(risk_score,excluded.risk_score),
             severity=excluded.severity, reasons=excluded.reasons,
             category=excluded.category,
             service=excluded.service,
             rule_id=CASE WHEN incidents.rule_id IS NULL
                          OR incidents.rule_id=''
                          THEN excluded.rule_id
                          ELSE incidents.rule_id END""",
        (dedup_key, target_id, title, severity, risk, json.dumps(reasons),
         mitre, method, username, source_ip, ts, ts, synthetic, category,
         service, case_fields['priority'],
         case_fields['first_evidence_at'], case_fields['detected_at'],
         case_fields['sla_ack_due'], case_fields['sla_resolve_due'],
         case_fields['evidence_snapshot'], case_fields['asset_id'],
         rid))
    row = conn.execute('SELECT id FROM incidents WHERE dedup_key=?',
                       (dedup_key,)).fetchone()
    conn.execute('INSERT OR IGNORE INTO incident_events VALUES(?,?)',
                 (row['id'], event_pk))
    # Phase 3: enqueue notifications in THIS transaction, so the
    # outbox rows commit or roll back with the incident. A broken
    # channel/config must never fail detection or ingest, so any
    # notification error is audited (class only, no secrets) and
    # swallowed; delivery failures surface in the delivery log.
    event_kind = None
    if existing is None:
        event_kind = 'incident_created'
    elif notify.SEVERITY_RANK.get(severity, 0) > \
            notify.SEVERITY_RANK.get(existing['severity'], 0):
        event_kind = 'severity_escalated'
    if event_kind:
        try:
            notify.enqueue_incident(conn, row['id'], event_kind)
        except Exception as exc:
            try:
                audit(conn, 'system', 'notification_enqueue_failed',
                      f'incident={row["id"]} '
                      f'error={type(exc).__name__}')
            except Exception:
                pass
    # Phase 5: entity risk points, same transaction. Full points on
    # incident creation, only the delta on severity escalation, and
    # nothing on a plain dedup repeat (no double-counting one
    # story). Crossing a threshold opens/updates the entity's
    # risk_threshold incident inside risk.award; that incident
    # never awards points itself.
    if existing is None:
        _award_risk(
            conn, rule_id=rid, title=title, severity=severity,
            risk_score=risk, mitre=mitre, target_id=target_id,
            username=username, source_ip=source_ip, service=service,
            incident_id=row['id'], shadow=False, dedup_key=dedup_key,
            event_pk=event_pk, synthetic=synthetic, mode='creation')
    elif event_kind == 'severity_escalated':
        _award_risk(
            conn, rule_id=rid, title=title, severity=severity,
            risk_score=max(risk, existing['risk_score']), mitre=mitre,
            target_id=target_id, username=username,
            source_ip=source_ip, service=service,
            incident_id=row['id'], shadow=False, dedup_key=dedup_key,
            event_pk=event_pk, synthetic=synthetic,
            mode='escalation_delta',
            previous={'severity': existing['severity'],
                      'risk_score': existing['risk_score']})
    return row['id']


def evaluate_event(conn, event):
    """Run rules for one stored event row; return incident ids touched."""
    touched = []
    etype = event['event_type']
    target_id, user, ip = event['target_id'], event['username'], event['source_ip']
    synthetic = event['synthetic']
    day = event['ts'][:10]

    # --- Phase 10 web honeytoken (enforce, P1) ----------------------
    # Checked first: a decoy match is the precise story, so the
    # generic honeytoken-table rule below is suppressed for the
    # same event when a decoy matched.
    honeytoken_touched = phase10.evaluate_honeytoken(
        conn, event, _upsert_incident)
    touched.extend(honeytoken_touched)

    # --- database fixture rules -------------------------------------------
    rule = DB_RULES.get(etype)
    if etype == 'db_bulk_export' or (
            etype == 'db_query' and (event['rows_returned'] or 0) >= BULK_EXPORT_ROWS):
        rule = ('Bulk database export', 'high', 82, 'T1048',
                f"{event['rows_returned']} rows returned in one query")
    if 'honeytoken' in (event['table_name'] or '').lower() \
            and not honeytoken_touched:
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
            service='database'))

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
        if incident_id is None:  # monitor mode: shadow hit recorded
            return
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
                category='A07', service='frontend')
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
                synthetic, category='A07', service='frontend')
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
                user, ip, event['id'], synthetic, category=owasp, service='frontend')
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
                    category=owasp, service='frontend')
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
                category='A05', service='frontend')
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
                category='A01', service='frontend')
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
                    category='A01', service='frontend')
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
                    category='DDoS', service='frontend')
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
                    category='DDoS', service='frontend')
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
                category='A07', service='frontend')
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
                    category='A07', service='frontend')
                _link(incident_id, rows30)
                touched.append(incident_id)
    # --- Part B services: GraphQL / database / payment / storage / ---------
    # --- Text-to-speech / Speech-to-text (synthetic fixtures until owner enables) ---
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

    if service == 'graphql':
        if etype == 'graphql_introspection':
            _single('GraphQL API introspection attempt', 'high', 78,
                    'T1595', 'A05',
                    ['Schema introspection was attempted; it should be '
                     'disabled in production',
                     f'Operation: {operation or "introspection"}',
                     'Variables and raw query are never stored'])
        if etype == 'graphql_admin_event':
            _single('GraphQL admin or role escalation event', 'critical',
                    90, 'T1068', 'A01',
                    [f'Admin/role event: {operation or outcome or "admin"}',
                     'Check who used the admin secret or changed a role; '
                     'the secret itself is never stored'])
        if etype == 'graphql_auth_failed':
            rows = [r for r in _svc_rows(10, ('graphql_auth_failed',))
                    if r['source_ip'] == ip or (user and
                                                r['username'] == user)]
            _burst('GraphQL authentication failure burst', 'high', 72,
                   'T1110', 'A07', rows, GRAPHQL_AUTH_BURST, 10,
                   f'Actor: {user or ip}')
        if etype == 'graphql_permission_denied':
            rows = [r for r in _svc_rows(10, ('graphql_permission_denied',))
                    if r['source_ip'] == ip or (user and
                                                r['username'] == user)]
            _burst('GraphQL permission denied burst', 'high', 75,
                   'T1078', 'A01', rows, GRAPHQL_DENIED_BURST, 10,
                   'Repeated row/column permission denials can mean '
                   'probing for data the role should not reach')
        if etype in ('graphql_operation', 'graphql_error'):
            if outcome in ('error', 'failed', 'failure'):
                rows = [r for r in _svc_rows(
                    10, ('graphql_operation', 'graphql_error'))
                    if (r['outcome'] or '').lower()
                    in ('error', 'failed', 'failure')]
                _burst('GraphQL API error burst', 'medium', 60,
                       'T1498', 'A09', rows, GRAPHQL_ERROR_BURST, 10,
                       'Error-rate burst from GraphQL operations')
            duration = event['duration_ms']
            if duration is not None and duration >= GRAPHQL_SLOW_MS:
                rows = [r for r in _svc_rows(10, ('graphql_operation',))
                        if (r['duration_ms'] or 0) >= GRAPHQL_SLOW_MS]
                _burst('GraphQL slow operation burst', 'medium', 55,
                       'T1498', 'DDoS', rows, GRAPHQL_SLOW_BURST, 10,
                       f'Operations at or over {GRAPHQL_SLOW_MS} ms')
            if metric_name == 'query_depth' and metric_value is not None \
                    and metric_value >= GRAPHQL_MAX_DEPTH:
                _single('GraphQL query depth anomaly', 'high', 70,
                        'T1498', 'DDoS',
                        [f'Query depth {metric_value:g} '
                         f'(threshold {GRAPHQL_MAX_DEPTH})',
                         f'Operation: {operation} '
                         f'({ _col(event, "operation_type") or "unknown"})',
                         'Only operation name/type and fingerprint are '
                         'stored; variables are dropped'])
            if metric_name in ('query_complexity', 'query_cost') \
                    and metric_value is not None \
                    and metric_value >= GRAPHQL_MAX_COMPLEXITY:
                _single('GraphQL query complexity anomaly', 'high', 70,
                        'T1498', 'DDoS',
                        [f'{metric_name} {metric_value:g} '
                         f'(threshold {GRAPHQL_MAX_COMPLEXITY})',
                         f'Operation: {operation}'])

    elif service == 'database':
        if etype == 'db_connection_failed':
            rows = [r for r in _svc_rows(10, ('db_connection_failed',))
                    if r['source_ip'] == ip or
                    (event['db_user'] and r['db_user'] == event['db_user'])]
            _burst('Database connection failure burst', 'high', 72,
                   'T1110', 'A07', rows, PG_CONN_FAIL_BURST, 10,
                   f"DB user: {event['db_user'] or 'unknown'}")
        if etype == 'db_long_query' or (
                etype == 'db_query'
                and (event['duration_ms'] or 0) >= PG_LONG_QUERY_MS):
            _single('Database long-running query', 'medium', 55,
                    'T1498', 'DDoS',
                    [f"Duration {event['duration_ms']} ms "
                     f'(threshold {PG_LONG_QUERY_MS} ms)',
                     f"Table: {event['table_name'] or 'unknown'}; "
                     'raw SQL is never stored'])
        if etype == 'db_lock_wait' and metric_value is not None \
                and metric_value >= PG_LOCK_WAIT_MS:
            _single('Database lock wait', 'medium', 55, 'T1498',
                    'DDoS',
                    [f'Lock wait {metric_value:g} ms '
                     f'(threshold {PG_LOCK_WAIT_MS} ms)'])
        if etype == 'db_replication_lag' and metric_value is not None \
                and metric_value >= PG_REPLICATION_LAG_S:
            _single('Database replication lag', 'medium', 60,
                    'T1498', 'A09',
                    [f'Replication lag {metric_value:g}s '
                     f'(threshold {PG_REPLICATION_LAG_S}s)'])

    elif service == 'payment':
        if outcome in ('signature_failed', 'invalid_signature',
                       'hmac_failed'):
            _single('Payment gateway webhook signature verification failed',
                    'high', 85, 'T1190', 'A08',
                    ['Their backend reported an HMAC verdict of '
                     'invalid; the secret never reaches the SIEM',
                     f'Transaction hash: {resource_hash or "none"}',
                     f"Amount bucket: "
                     f"{_col(event, 'amount_bucket') or 'unknown'}; "
                     'no card data is stored'])
        if etype in ('payment_transaction', 'payment_webhook') and outcome in (
                'failed', 'failure', 'declined', 'error'):
            rows = [r for r in _svc_rows(
                10, ('payment_transaction', 'payment_webhook'))
                if (r['outcome'] or '').lower()
                in ('failed', 'failure', 'declined', 'error')
                and (r['source_ip'] == ip or
                     (user and r['username'] == user))]
            _burst('Payment gateway payment failure burst', 'high', 75,
                   'T1110', 'A07', rows, PAYMENT_FAILURE_BURST, 10,
                   f'Actor: {user or ip}; possible card testing — '
                   'no card data is stored')
        if outcome == 'duplicate' and resource_hash:
            rows = [r for r in _svc_rows(
                60, ('payment_webhook', 'payment_transaction',
                     'payment_refund', 'payment_void'))
                if (_col(r, 'resource_hash') or '') == resource_hash
                and (r['outcome'] or '').lower() == 'duplicate']
            _burst('Payment gateway duplicate webhook burst', 'medium', 60,
                   'T1190', 'A08', rows, PAYMENT_DUPLICATE_WEBHOOKS, 60,
                   'Same transaction hash delivered repeatedly; '
                   'idempotency should absorb single duplicates')
        if (_col(event, 'amount_bucket') or '') == 'over_10k' and \
                etype in ('payment_transaction', 'payment_refund'):
            _single('Payment gateway large amount for review', 'medium', 65,
                    'T1048', 'A04',
                    ['Amount bucket over_10k (exact amount and card '
                     'data are never stored)',
                     f'Event: {etype}, outcome: {outcome or "unknown"}',
                     f'Transaction hash: {resource_hash or "none"}'])

    elif service == 'storage':
        op = operation.lower()
        if etype == 'storage_policy_change':
            public = outcome in ('public', 'public_acl', 'policy_public')
            _single('Storage bucket made public' if public else
                    'Storage bucket policy change',
                    'critical' if public else 'high',
                    92 if public else 80, 'T1565', 'A05',
                    [f'Bucket: {resource or "unknown"}',
                     f'Change: {operation or outcome or "policy"}',
                     'Audit-log-shaped fixture; verify block-public-access '
                     'settings and bucket policy in object storage'])
        if etype == 'storage_access_denied':
            rows = [r for r in _svc_rows(10, ('storage_access_denied',))
                    if r['source_ip'] == ip or
                    (user and r['username'] == user)]
            _burst('Storage access denied burst', 'high', 72, 'T1078',
                   'A01', rows, STORAGE_DENIED_BURST, 10,
                   f'Bucket: {resource or "unknown"}')
        if etype == 'storage_object_access':
            rows10 = _svc_rows(10, ('storage_object_access',))
            if 'delete' in op:
                rows = [r for r in rows10
                        if 'delete' in
                        (_col(r, 'service_operation') or '').lower()]
                _burst('Storage delete burst', 'high', 82, 'T1485', 'A01',
                       rows, STORAGE_DELETE_BURST, 10,
                       f'Bucket: {resource or "unknown"}')
            if 'put' in op:
                rows = [r for r in rows10
                        if 'put' in
                        (_col(r, 'service_operation') or '').lower()]
                _burst('Storage upload burst', 'medium', 60, 'T1565',
                       'A05', rows, STORAGE_PUT_BURST, 10,
                       f'Bucket: {resource or "unknown"}')
            egress = sum(r['bytes_out'] or 0 for r in rows10
                         if 'get' in
                         (_col(r, 'service_operation') or '').lower())
            if egress >= STORAGE_EGRESS_BYTES_10M:
                _single('Storage large download egress', 'high', 85,
                        'T1048', 'A01',
                        [f'{egress} bytes downloaded in 10 minutes '
                         f'(threshold {STORAGE_EGRESS_BYTES_10M})',
                         f'Bucket: {resource or "unknown"}; object '
                         'keys are stored only as hashes'],
                        dedup_extra='egress')

    elif service == 'tts':
        if outcome in ('auth_failed', 'unauthorized', 'invalid_key'):
            rows = [r for r in _svc_rows(
                10, ('tts_api', 'tts_usage'))
                if (r['outcome'] or '').lower()
                in ('auth_failed', 'unauthorized', 'invalid_key')]
            _burst('Text-to-speech API auth failure burst', 'high', 75,
                   'T1110', 'A07', rows, TTS_AUTH_BURST, 10,
                   'Possible API key misuse; keys are never stored')
        if outcome in ('error', 'quota_exceeded', 'rate_limited'):
            rows = [r for r in _svc_rows(
                10, ('tts_api', 'tts_usage'))
                if (r['outcome'] or '').lower()
                in ('error', 'quota_exceeded', 'rate_limited')]
            _burst('Text-to-speech API error or quota burst', 'medium', 60,
                   'T1498', 'A09', rows, TTS_ERROR_BURST, 10,
                   f'Latest outcome: {outcome}')
        if metric_name == 'cost_usd' and metric_value is not None \
                and metric_value >= TTS_COST_USD:
            _single('Text-to-speech usage cost spike', 'medium', 65,
                    'T1498', 'A04',
                    [f'Usage cost {metric_value:g} USD in the reported '
                     f'window (threshold {TTS_COST_USD})'])
        if metric_name == 'characters' and metric_value is not None \
                and metric_value >= TTS_CHARACTERS:
            _single('Text-to-speech character usage spike', 'medium', 65,
                    'T1498', 'A04',
                    [f'{metric_value:g} characters in the reported '
                     f'window (threshold {TTS_CHARACTERS})'])

    elif service == 'stt':
        if etype == 'stt_auth_failed':
            rows = [r for r in _svc_rows(10, ('stt_auth_failed',))
                    if r['source_ip'] == ip]
            _burst('Speech-to-text endpoint auth failure burst', 'high', 75,
                   'T1110', 'A07', rows, STT_AUTH_BURST, 10,
                   f'Source: {ip}')
        if etype == 'stt_job' and outcome in ('failed', 'error'):
            rows = [r for r in _svc_rows(10, ('stt_job',))
                    if (r['outcome'] or '').lower()
                    in ('failed', 'error')]
            _burst('Speech-to-text job failure burst', 'medium', 60,
                   'T1498', 'A09', rows, STT_JOB_FAIL_BURST, 10,
                   'Speech-to-text jobs failing repeatedly')
        health_rules = (
            ('gpu_temp_c', STT_GPU_TEMP_C,
             'Speech-to-text GPU temperature high', 'high', 75),
            ('gpu_util_pct', STT_GPU_UTIL_PCT,
             'Speech-to-text GPU utilization saturated', 'medium', 55),
            ('gpu_memory_pct', STT_GPU_MEM_PCT,
             'Speech-to-text GPU memory saturated', 'medium', 60),
            ('queue_depth', STT_QUEUE_DEPTH,
             'Speech-to-text queue depth high', 'medium', 60),
            ('cost_per_hour_usd', STT_COST_PER_HOUR,
             'Speech-to-text cost burn rate high', 'medium', 65),
        )
        for name, threshold, title, severity, risk in health_rules:
            if metric_name == name and metric_value is not None \
                    and metric_value >= threshold:
                _single(title, severity, risk, 'T1498', 'A09',
                        [f'{name} {metric_value:g} '
                         f'(threshold {threshold})',
                         'Health fixture from the GPU speech-to-text server; '
                         'no audio content is stored'],
                        dedup_extra=name)

    # --- Phase 4: geo/ASN login rules (monitor mode first) --------------
    # Successful logins only, and only when enrichment produced a
    # country/ASN for this event (absent databases = no geo rules,
    # exactly as before Phase 4). An unexpired Admin allowlist entry
    # for the user or IP suppresses a rule. Nothing is blocked.
    if etype == 'login_success' and user:
        geo_country = _col(event, 'geo_country') or ''
        geo_asn = _col(event, 'geo_asn')
        geo_org = _col(event, 'geo_asn_org') or ''
        geo_hosting = _col(event, 'geo_is_hosting')
        geo_lat, geo_lon = _col(event, 'geo_lat'), _col(event, 'geo_lon')
        if geo_country or geo_asn:
            def _geo_env(name, default):
                try:
                    return max(1, int(os.environ.get(name, default)))
                except ValueError:
                    return default

            def _allowed(rule_id):
                return enrich.allowlist_suppresses(
                    conn, target_id=target_id, username=user,
                    source_ip=ip, rule_id=rule_id,
                    at=_received(event))

            def _geo_incident(rule_id, title, severity, risk, reasons,
                              dedup_extra=''):
                if _allowed(rule_id):
                    return
                incident_id = _upsert_incident(
                    conn, _key('geo', rule_id, target_id, user,
                               dedup_extra, day),
                    target_id, title, severity, risk, reasons,
                    'T1078', user, ip, event['id'], synthetic,
                    category='A07', service='frontend',
                    rule_id=rule_id)
                touched.append(incident_id)

            # Bounded aggregate queries, not the user's whole
            # login history: previous login, count/earliest for
            # the baseline, distinct countries/ASNs, last hour.
            prior_where = ('target_id=? AND username=? AND '
                           'event_type=? AND id<>? '
                           'AND received_at<=?')
            prior_params = (target_id, user, 'login_success',
                            event['id'], event['received_at'])
            prev_row = conn.execute(
                f'SELECT * FROM events WHERE {prior_where} '
                'ORDER BY received_at DESC, id DESC LIMIT 1',
                prior_params).fetchone()
            prior = [dict(prev_row)] if prev_row else []
            stats = conn.execute(
                f'SELECT COUNT(*) n, MIN(received_at) earliest '
                f'FROM events WHERE {prior_where}',
                prior_params).fetchone()
            prior_count = stats['n'] if stats else 0
            prior_countries = {r['geo_country'] for r in conn.execute(
                f'SELECT DISTINCT geo_country FROM events '
                f"WHERE {prior_where} AND geo_country<>''",
                prior_params)}
            prior_asns = {r['geo_asn'] for r in conn.execute(
                f'SELECT DISTINCT geo_asn FROM events '
                f'WHERE {prior_where} AND geo_asn IS NOT NULL',
                prior_params)}
            min_logins = _geo_env('SIEM_GEO_NEW_MIN_LOGINS', 10)
            min_days = _geo_env('SIEM_GEO_NEW_MIN_DAYS', 14)
            earliest = _received({'received_at': stats['earliest']}) \
                if stats and stats['earliest'] else None
            baseline_ready = (
                prior_count >= min_logins and earliest is not None
                and (_received(event) - earliest).days >= min_days)

            # Impossible travel vs the immediately previous success.
            if prior and not _allowed('impossible_travel'):
                prev = prior[-1]
                dt_hours = max(
                    0.0, (_received(event)
                          - _received(prev)).total_seconds() / 3600)
                prev_lat, prev_lon = prev.get('geo_lat'), \
                    prev.get('geo_lon')
                if None not in (geo_lat, geo_lon, prev_lat, prev_lon):
                    distance = enrich.haversine_km(
                        prev_lat, prev_lon, geo_lat, geo_lon)
                    speed = (distance / dt_hours if dt_hours > 0
                             else float('inf'))
                    if distance > 500 and speed > 900:
                        _geo_incident(
                            'impossible_travel',
                            'Impossible travel — logins too far apart '
                            'too fast', 'high', 85,
                            [f'EN: Two successful logins for {user} '
                             f'are {distance:.0f} km apart only '
                             f'{dt_hours * 60:.0f} minutes apart '
                             f'({speed:.0f} km/h; thresholds 500 km '
                             'and 900 km/h). This is a classic '
                             'account-takeover sign: one of the '
                             'logins is probably not the real user. '
                             'Nothing was blocked.',
                             f'AR: تسجيلا دخول ناجحان للمستخدم '
                             f'{user} بينهما {distance:.0f} كم '
                             f'وخلال {dt_hours * 60:.0f} دقيقة فقط '
                             f'({speed:.0f} كم/ساعة). هذه علامة '
                             'معروفة على سرقة الحساب؛ لم يتم حظر '
                             'أي شيء.',
                             f"Countries: {prev.get('geo_country') or '?'}"
                             f' -> {geo_country or "?"}; '
                             f'source IP: {ip}'],
                            dedup_extra=geo_country)
                elif geo_country and prev.get('geo_country') \
                        and geo_country != prev['geo_country']:
                    window_min = _geo_env(
                        'SIEM_GEO_COUNTRY_CHANGE_MINUTES', 120)
                    if dt_hours * 60 <= window_min:
                        _geo_incident(
                            'impossible_travel',
                            'Impossible travel — logins too far apart '
                            'too fast', 'high', 85,
                            [f'EN: {user} logged in from '
                             f"{prev['geo_country']} and then "
                             f'{geo_country} within '
                             f'{dt_hours * 60:.0f} minutes '
                             f'(window {window_min} minutes, country '
                             'precision). A person usually cannot '
                             'change country that fast; this can '
                             'mean a stolen account or a VPN exit '
                             'change. Nothing was blocked.',
                             f'AR: سجّل {user} الدخول من '
                             f"{prev['geo_country']} ثم من "
                             f'{geo_country} خلال '
                             f'{dt_hours * 60:.0f} دقيقة. تغيير '
                             'الدولة بهذه السرعة قد يعني حساباً '
                             'مسروقاً أو تغيير مخرج VPN؛ لم يتم '
                             'حظر أي شيء.',
                             f'Source IP: {ip}'],
                            dedup_extra=geo_country)

            if baseline_ready and geo_country \
                    and geo_country not in prior_countries:
                _geo_incident(
                    'new_country_for_user',
                    'New country for this user — first login from a '
                    'new place', 'medium', 65,
                    [f'EN: {user} logged in from {geo_country} for '
                     f'the first time after {prior_count} earlier '
                     f'logins over at least {min_days} days from '
                     f"{', '.join(sorted(prior_countries)) or 'known places'}. "
                     'Travel explains this often; a stolen password '
                     'also looks like this. Nothing was blocked.',
                     f'AR: سجّل {user} الدخول من {geo_country} '
                     'لأول مرة بعد تاريخ دخول طويل من أماكن '
                     'معروفة. قد يكون سفراً عادياً أو كلمة مرور '
                     'مسروقة؛ لم يتم حظر أي شيء.',
                     f'Source IP: {ip}'],
                    dedup_extra=geo_country)

            if baseline_ready and geo_asn \
                    and geo_asn not in prior_asns:
                _geo_incident(
                    'new_asn_for_user',
                    'New network (ASN) for this user — first login '
                    'from a new provider network', 'medium', 60,
                    [f'EN: {user} logged in from network AS{geo_asn}'
                     f' ({geo_org or "unknown organisation"}) for '
                     f'the first time after {prior_count} earlier '
                     f'logins over at least {min_days} days. A new '
                     'internet provider, mobile network or VPN can '
                     'cause this; so can a stolen account. '
                     'Nothing was blocked.',
                     f'AR: سجّل {user} الدخول من شبكة جديدة '
                     f'AS{geo_asn} لأول مرة بعد تاريخ دخول طويل. '
                     'قد يكون مزوّد إنترنت جديداً أو VPN أو '
                     'حساباً مسروقاً؛ لم يتم حظر أي شيء.',
                     f'Source IP: {ip}'],
                    dedup_extra=str(geo_asn))

            if geo_hosting:
                _geo_incident(
                    'login_from_hosting_asn',
                    'Login from a hosting/cloud network — often used '
                    'to hide the real location', 'medium', 55,
                    [f'EN: {user} logged in from AS{geo_asn} '
                     f'({geo_org or "unknown organisation"}), which '
                     'looks like a hosting/cloud network rather '
                     'than a home or mobile connection (approximate '
                     'classification). Attackers and VPNs often '
                     'hide behind such networks. Nothing was '
                     'blocked.',
                     f'AR: سجّل {user} الدخول من شبكة استضافة/'
                     'سحابة، وهي شبكات تُستخدم غالباً لإخفاء '
                     'الموقع الحقيقي (تصنيف تقريبي)؛ لم يتم حظر '
                     'أي شيء.',
                     f'Country: {geo_country or "unknown"}; '
                     f'source IP: {ip}'],
                    dedup_extra=str(geo_asn or ''))

            hour_ago = _received(event) - timedelta(hours=1)
            recent_countries = {r['geo_country'] for r in
                                conn.execute(
                                    f'SELECT DISTINCT geo_country '
                                    f'FROM events WHERE {prior_where} '
                                    "AND geo_country<>'' "
                                    'AND received_at>=?',
                                    prior_params + (
                                        hour_ago.isoformat(
                                            timespec='seconds'),))}
            if geo_country:
                recent_countries.add(geo_country)
            many_threshold = _geo_env('SIEM_GEO_MANY_COUNTRIES_1H', 3)
            if len(recent_countries) >= many_threshold:
                _geo_incident(
                    'many_countries_one_user',
                    'Many countries for one user in an hour — '
                    'possible shared or stolen account', 'high', 80,
                    [f'EN: {user} logged in from '
                     f'{len(recent_countries)} countries '
                     f"({', '.join(sorted(recent_countries))}) "
                     f'within one hour (threshold '
                     f'{many_threshold}). One person is rarely in '
                     'that many places at once; the account may be '
                     'shared or stolen. Nothing was blocked.',
                     f'AR: سجّل {user} الدخول من '
                     f'{len(recent_countries)} دول خلال ساعة '
                     'واحدة. هذا نادر لشخص واحد وقد يعني حساباً '
                     'مشتركاً أو مسروقاً؛ لم يتم حظر أي شيء.',
                     f'Source IP: {ip}'],
                    dedup_extra='hour')

    # --- Phase 10 cost-abuse (monitor-mode rules) -------------------
    touched.extend(phase10.evaluate_cost(conn, event,
                                         _upsert_incident))

    # Monitor-mode rules recorded shadow hits and returned None.
    return [t for t in touched if t is not None]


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
            method='ai_anomaly', rule_id='ai_anomaly')
        if key not in seen_keys:
            seen_keys.add(key)
            if incident_id is not None:  # None = monitor-mode shadow hit
                touched.append(incident_id)
    return touched


def create_statistical_incidents(conn, flagged, max_incidents=None):
    """Turn statistical-baseline flags into deduped incidents.

    Same dedup/cap shape as create_ai_incidents. This rule
    ('statistical_baseline') is new as an incident producer in
    Phase 1, so it starts in monitor mode: flags become rule_hits
    until an Admin promotes it. Returns incident ids touched."""
    cap = AI_MAX_INCIDENTS_PER_RUN if max_incidents is None \
        else max_incidents
    touched, seen_keys = [], set()
    for item in flagged:
        if len(seen_keys) >= cap:
            break
        day = (item.get('ts') or item.get('received_at') or '')[:10]
        key = hashlib.sha256(
            f"stat|{item.get('target_id')}|{item.get('username')}|"
            f"{item.get('source_ip')}|{item.get('event_type')}|{day}"
            .encode()).hexdigest()
        score = float(item.get('score') or 0)
        threshold = float(item.get('threshold') or 0)
        risk = int(min(90, 55 + max(0.0, score - threshold) * 10))
        severity = ('critical' if risk >= 85 else
                    'high' if risk >= 70 else 'medium')
        reasons = [
            f'Statistical rarity score {score} above threshold '
            f'{threshold} (baseline of user / source IP / event type '
            '/ hour)',
            *(item.get('reasons') or []),
            'Rare versus the trained baseline; not proof of attack. '
            'An analyst decides; nothing was blocked.',
        ]
        incident_id = _upsert_incident(
            conn, key, item.get('target_id'),
            'Statistical anomaly: unusual activity', severity, risk,
            reasons, 'T1078', item.get('username') or '',
            item.get('source_ip') or '', item.get('event_pk'),
            1 if item.get('synthetic') else 0,
            category='A09', service=item.get('service') or '',
            method='statistical', rule_id='statistical_baseline')
        if key not in seen_keys:
            seen_keys.add(key)
            if incident_id is not None:
                touched.append(incident_id)
    return touched
