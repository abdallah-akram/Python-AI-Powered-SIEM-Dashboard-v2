"""Differentiators (v3 Phase 10): cost-abuse, pipeline self-test,
rule-quality statistics, tamper-evident audit checkpoints, web
honeytokens and the scoped weekly digest.

Every item is independently toggleable by environment variable with
a safe default (detection in monitor mode on; digest schedule and
self-test schedule off). Nothing here blocks or contains anything
automatically, contacts an external service, or stores a secret:
decoy keys and the self-test key are hashed, channel secrets stay
in notify.py's encrypted store, and usage fields are numbers/kind
only (never user content).

Generic service types only (frontend/graphql/database/storage/
payment/tts/stt). Incident creation always goes through the
detection choke point passed in by detection.py, so monitor mode,
notifications, risk points, cases/SLA and audit behave exactly as
for every other rule.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional
from urllib.parse import urlsplit

from . import db as dbmod, notify, scope as scopemod, services
from .db import audit, now_iso
from .redactor import redact_text

# ------------------------------------------------------------------
# Configuration (read per call so env toggles apply without restart
# of the module; invalid values fall back to the safe default).

def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == '':
        return default
    return raw.lower() in ('1', 'true', 'yes', 'on')


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def config() -> dict:
    return {
        # 10a cost-abuse (monitor-mode rules; on by default).
        'cost_enabled': _env_bool('SIEM_COST_ABUSE_ENABLED', True),
        'cost_actor_daily_min': _env_float(
            'SIEM_COST_ACTOR_DAILY_MIN', 25.0),
        'cost_baseline_multiplier': _env_float(
            'SIEM_COST_BASELINE_MULTIPLIER', 3.0),
        'cost_spike_multiplier': _env_float(
            'SIEM_COST_SPIKE_MULTIPLIER', 5.0),
        'cost_spike_min_hourly': _env_float(
            'SIEM_COST_SPIKE_MIN_HOURLY', 10.0),
        'cost_actor_share': _env_float(
            'SIEM_COST_ACTOR_SHARE', 0.8),
        'cost_actor_share_min_total': _env_float(
            'SIEM_COST_ACTOR_SHARE_MIN_TOTAL', 25.0),
        'cost_hosting_min': _env_float(
            'SIEM_COST_HOSTING_MIN', 1.0),
        # 10b self-test (feature on; daily schedule off).
        'selftest_enabled': _env_bool('SIEM_SELFTEST_ENABLED', True),
        'selftest_schedule_enabled': _env_bool(
            'SIEM_SELFTEST_SCHEDULE_ENABLED', False),
        'selftest_hour': min(23, max(0, _env_int(
            'SIEM_SELFTEST_HOUR', 6))),
        'selftest_retention_days': max(1, _env_int(
            'SIEM_SELFTEST_RETENTION_DAYS', 30)),
        # 10c rule-quality statistics section.
        'rule_stats_enabled': _env_bool(
            'SIEM_RULE_STATS_ENABLED', True),
        # 10d audit chain + checkpoints.
        'audit_chain_enabled': _env_bool(
            'SIEM_AUDIT_CHAIN_ENABLED', True),
        'audit_checkpoint_notify': _env_bool(
            'SIEM_AUDIT_CHECKPOINT_NOTIFY', False),
        # 10e web honeytokens (enforce by design; see DECISIONS).
        'honeytokens_enabled': _env_bool(
            'SIEM_HONEYTOKENS_ENABLED', True),
        # 10f weekly digest (feature on; schedule off by default).
        'digest_enabled': _env_bool('SIEM_DIGEST_ENABLED', True),
        'digest_schedule_enabled': _env_bool(
            'SIEM_DIGEST_SCHEDULE_ENABLED', False),
        'digest_weekday': min(6, max(0, _env_int(
            'SIEM_DIGEST_WEEKDAY', 0))),  # 0 = Monday
        'digest_hour': min(23, max(0, _env_int(
            'SIEM_DIGEST_HOUR', 8))),
    }


class Phase10Error(ValueError):
    """Operator-facing validation error (no secrets)."""


def _parse_ts(value) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')


def _col(row, name, default=None):
    try:
        value = row[name]
    except (IndexError, KeyError, TypeError):
        return default
    return default if value is None else value


def _table_exists(conn, name: str) -> bool:
    try:
        return conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            'AND name=?', (name,)).fetchone() is not None
    except sqlite3.Error:
        return False


def backfill(conn) -> dict:
    """Idempotent Phase 10 backfill (called by init_db after the
    pre-migration backup): incident rule_id from the risk ledger
    (else title slug) and channel owner from the creator username.
    Fills only empty values; caller commits."""
    result = {'incident_rule_ids': 0, 'channel_owners': 0}
    if _table_exists(conn, 'incidents'):
        cols = {r['name'] for r in conn.execute(
            'PRAGMA table_info(incidents)')}
        if 'rule_id' in cols:
            if _table_exists(conn, 'risk_events'):
                cur = conn.execute(
                    "UPDATE incidents SET rule_id=("
                    ' SELECT r.rule_id FROM risk_events r'
                    ' WHERE r.incident_id=incidents.id'
                    ' ORDER BY r.id LIMIT 1)'
                    " WHERE (rule_id IS NULL OR rule_id='')"
                    ' AND EXISTS (SELECT 1 FROM risk_events r'
                    ' WHERE r.incident_id=incidents.id)')
                result['incident_rule_ids'] += cur.rowcount or 0
            rows = conn.execute(
                "SELECT id,title FROM incidents "
                "WHERE rule_id IS NULL OR rule_id=''").fetchall()
            for row in rows:
                slug = re.sub(r'[^a-z0-9]+', '_',
                              str(row['title']).lower()).strip('_')
                conn.execute(
                    'UPDATE incidents SET rule_id=? WHERE id=?',
                    (slug or 'unnamed_rule', row['id']))
                result['incident_rule_ids'] += 1
    if _table_exists(conn, 'notification_channels'):
        cols = {r['name'] for r in conn.execute(
            'PRAGMA table_info(notification_channels)')}
        if 'owner_user_id' in cols:
            cur = conn.execute(
                'UPDATE notification_channels SET owner_user_id=('
                ' SELECT u.id FROM users u'
                ' WHERE u.username=notification_channels.created_by)'
                ' WHERE owner_user_id IS NULL')
            result['channel_owners'] = cur.rowcount or 0
    return result


# ------------------------------------------------------------------
# 10a Cost-abuse detection (Denial of Wallet)
#
# Rules register in detection.py in monitor mode. This module only
# evaluates; incidents/shadow hits/notifications/risk all happen in
# the detection choke point (`upsert` callback).

COST_TITLES = {
    'cost_actor_baseline':
        'Cost abuse — one actor far above their own usage '
        'baseline (Denial of Wallet)',
    'cost_daily_budget':
        'Cost abuse — daily service budget exceeded '
        '(Denial of Wallet)',
    'cost_spike':
        'Cost abuse — sudden usage spike (Denial of Wallet)',
    'cost_actor_share':
        'Cost abuse — one actor is most of today\u2019s spend '
        '(Denial of Wallet)',
    'cost_hosting_asn':
        'Cost abuse — paid usage from a hosting network '
        '(Denial of Wallet)',
}


def _cost_sum(conn, where: str, params: list) -> tuple:
    row = conn.execute(
        'SELECT COALESCE(SUM(cost_estimate),0) cost, '
        'COALESCE(SUM(usage_units),0) units, COUNT(*) n '
        f'FROM events WHERE {where}', params).fetchone()
    return float(row['cost'] or 0), float(row['units'] or 0), \
        int(row['n'] or 0)


def evaluate_cost(conn, event, upsert: Callable) -> list:
    """Evaluate the five cost-abuse rules for one stored event.

    Only events carrying usage/cost numbers cost anything; every
    aggregate is a bounded indexed window sum on the event's own
    target+service. Returns incident ids / Nones from the choke
    point (None = monitor-mode shadow hit)."""
    cfg = config()
    if not cfg['cost_enabled']:
        return []
    cost = _col(event, 'cost_estimate')
    units = _col(event, 'usage_units')
    if cost is None and units is None:
        return []
    try:
        cost = float(cost or 0)
    except (TypeError, ValueError):
        cost = 0.0
    target_id = event['target_id']
    service = _col(event, 'service', '') or ''
    user = event['username'] or ''
    ip = event['source_ip'] or ''
    actor = user or ip
    received = _parse_ts(event['received_at']) or \
        datetime.now(timezone.utc)
    day_start = received.replace(hour=0, minute=0, second=0,
                                 microsecond=0)
    day = day_start.date().isoformat()
    synthetic = event['synthetic']
    touched = []

    def fire(rule_id, severity, risk, reasons, dedup_actor):
        key = hashlib.sha256(
            f'cost|{rule_id}|{target_id}|{service}|{dedup_actor}|{day}'
            .encode()).hexdigest()
        touched.append(upsert(
            conn, key, target_id, COST_TITLES[rule_id], severity,
            risk, reasons, 'T1496', user, ip, event['id'],
            synthetic, category='A04', service=service,
            rule_id=rule_id))

    base_where = ('target_id=? AND service=? '
                  'AND cost_estimate IS NOT NULL')
    base_params = [target_id, service]
    today_cost, today_units, today_n = _cost_sum(
        conn, base_where + ' AND received_at>=?',
        base_params + [_iso(day_start)])

    # Daily budget per asset (Admin-set; NULL = no budget).
    budget = None
    try:
        row = conn.execute(
            'SELECT daily_budget_cost FROM assets '
            'WHERE target_id=? AND service=?',
            (target_id, service)).fetchone()
        budget = row['daily_budget_cost'] if row else None
    except sqlite3.OperationalError:
        budget = None
    if budget is not None and float(budget) > 0 \
            and today_cost >= float(budget):
        fire('cost_daily_budget', 'high', 75, [
            f'Today\u2019s estimated cost for the {service or "service"} '
            f'service is {today_cost:.2f}, at or over the daily '
            f'budget of {float(budget):.2f} set for this asset '
            f'({today_n} usage events).',
            'EN: Denial of Wallet — someone or something is '
            'burning paid usage faster than the budget allows. '
            'Check the top actors before raising the budget; '
            'nothing was blocked automatically.',
            'AR: استنزاف المحفظة — الاستهلاك المدفوع اليوم تجاوز '
            'الميزانية اليومية لهذه الخدمة. راجع أكبر المستهلكين '
            'قبل رفع الميزانية؛ لم يتم حظر أي شيء تلقائياً.',
        ], 'asset')

    if actor:
        actor_col = 'username' if user else 'source_ip'
        actor_where = base_where + f' AND {actor_col}=?'
        actor_params = base_params + [actor]
        actor_today, actor_units, actor_n = _cost_sum(
            conn, actor_where + ' AND received_at>=?',
            actor_params + [_iso(day_start)])
        baseline_start = day_start - timedelta(days=14)
        baseline_cost, _bu, _bn = _cost_sum(
            conn, actor_where + ' AND received_at>=? '
            'AND received_at<?',
            actor_params + [_iso(baseline_start), _iso(day_start)])
        baseline_daily = baseline_cost / 14.0
        # Rate: usage events in the last hour for this actor.
        _hc, _hu, hour_n = _cost_sum(
            conn, actor_where + ' AND received_at>=?',
            actor_params + [_iso(received - timedelta(hours=1))])
        over_baseline = (
            baseline_daily > 0 and actor_today >=
            cfg['cost_baseline_multiplier'] * baseline_daily)
        over_floor = actor_today >= cfg['cost_actor_daily_min']
        if over_floor and (over_baseline or baseline_daily == 0):
            baseline_text = (
                f'{baseline_daily:.2f}/day average over the '
                'previous 14 days' if baseline_daily > 0 else
                'no usage in the previous 14 days')
            fire('cost_actor_baseline', 'high', 78, [
                f'Actor {actor} has an estimated cost of '
                f'{actor_today:.2f} today on the '
                f'{service or "service"} service '
                f'({actor_n} usage events, {hour_n} in the last '
                f'hour) against a baseline of {baseline_text}.',
                'EN: Denial of Wallet — one account or address is '
                'consuming far more paid usage than its own '
                'history. It may be a stolen key/account or a '
                'runaway job; nothing was blocked automatically.',
                'AR: استنزاف المحفظة — حساب أو عنوان واحد يستهلك '
                'أكثر بكثير من تاريخه المعتاد. قد يكون مفتاحاً '
                'مسروقاً أو مهمة خارجة عن السيطرة؛ لم يتم حظر '
                'أي شيء تلقائياً.',
            ], actor)
        # Single-actor share of today's spend.
        if today_cost >= cfg['cost_actor_share_min_total'] \
                and today_cost > 0:
            share = actor_today / today_cost
            if share >= cfg['cost_actor_share']:
                fire('cost_actor_share', 'medium', 65, [
                    f'Actor {actor} accounts for '
                    f'{share * 100:.0f}% of today\u2019s estimated '
                    f'{service or "service"} cost '
                    f'({actor_today:.2f} of {today_cost:.2f}).',
                    'EN: Denial of Wallet — one actor dominates '
                    'paid usage today. Confirm it is expected '
                    'work, not a leaked key.',
                    'AR: استنزاف المحفظة — فاعل واحد يهيمن على '
                    'الاستهلاك المدفوع اليوم. تأكد أنه عمل متوقع '
                    'وليس مفتاحاً مسرّباً.',
                ], actor)

    # Sudden multiplier spike: last hour vs 14-day hourly average.
    hour_start = received - timedelta(hours=1)
    hour_cost, _hu2, _hn2 = _cost_sum(
        conn, base_where + ' AND received_at>=?',
        base_params + [_iso(hour_start)])
    baseline_start = received - timedelta(days=14)
    baseline_cost, _b, _n = _cost_sum(
        conn, base_where + ' AND received_at>=? AND received_at<?',
        base_params + [_iso(baseline_start), _iso(hour_start)])
    baseline_hourly = baseline_cost / (14 * 24 - 1)
    if hour_cost >= cfg['cost_spike_min_hourly'] and (
            baseline_hourly == 0 or hour_cost >=
            cfg['cost_spike_multiplier'] * baseline_hourly):
        baseline_text = (
            f'{baseline_hourly:.2f}/hour average over 14 days'
            if baseline_hourly > 0 else
            'no usage in the previous 14 days')
        fire('cost_spike', 'high', 80, [
            f'Estimated {service or "service"} cost in the last '
            f'hour is {hour_cost:.2f} against {baseline_text}.',
            'EN: Denial of Wallet — paid usage suddenly spiked. '
            'A spike like this is how a leaked key or an abuse '
            'bot shows up on the bill.',
            'AR: استنزاف المحفظة — قفزة مفاجئة في الاستهلاك '
            'المدفوع خلال الساعة الأخيرة مقارنة بمتوسط 14 يوماً.',
        ], 'service')

    # Paid usage from a hosting/cloud network (Phase 4 geo flag).
    if _col(event, 'geo_is_hosting') == 1 \
            and cost >= cfg['cost_hosting_min']:
        fire('cost_hosting_asn', 'medium', 60, [
            f'Paid usage (estimated cost {cost:.2f}) arrived from '
            f'a hosting/cloud network (ASN '
            f'{_col(event, "geo_asn", "?")}) for actor '
            f'{actor or "unknown"}.',
            'EN: Denial of Wallet — real users rarely generate '
            'paid usage from hosting networks; scripts and '
            'abuse bots do.',
            'AR: استنزاف المحفظة — استخدام مدفوع من شبكة '
            'استضافة/سحابية، وهو نمط شائع للسكربتات وبوتات '
            'الإساءة.',
        ], actor or 'hosting')
    return touched


def usage_vs_budget(conn, scope, now: Optional[datetime] = None) \
        -> list:
    """Scoped "usage vs budget" rows for the Assets page: today's
    estimated cost/units per asset against its daily budget.
    Self-test target excluded; honest empty list when no usage."""
    now = now or datetime.now(timezone.utc)
    day_start = now.replace(hour=0, minute=0, second=0,
                            microsecond=0)
    clause, params = scopemod.clause('a.target_id', scope)
    try:
        rows = conn.execute(
            'SELECT a.id, a.target_id, a.service, '
            'a.daily_budget_cost, t.name AS target_name, '
            '(SELECT COALESCE(SUM(e.cost_estimate),0) FROM events e '
            ' WHERE e.target_id=a.target_id '
            ' AND e.service=a.service AND e.received_at>=?) '
            ' AS today_cost, '
            '(SELECT COALESCE(SUM(e.usage_units),0) FROM events e '
            ' WHERE e.target_id=a.target_id '
            ' AND e.service=a.service AND e.received_at>=?) '
            ' AS today_units, '
            '(SELECT COUNT(*) FROM events e '
            ' WHERE e.target_id=a.target_id '
            ' AND e.service=a.service AND e.received_at>=? '
            ' AND (e.cost_estimate IS NOT NULL '
            ' OR e.usage_units IS NOT NULL)) AS usage_events '
            'FROM assets a LEFT JOIN targets t ON t.id=a.target_id '
            f'WHERE {clause} '
            'AND COALESCE(t.is_selftest,0)=0 '
            'ORDER BY t.name, a.service',
            [_iso(day_start)] * 3 + params).fetchall()
    except sqlite3.OperationalError:
        return []
    out = []
    for row in rows:
        item = dict(row)
        budget = item.get('daily_budget_cost')
        item['budget_pct'] = (
            round(100.0 * item['today_cost'] / budget, 1)
            if budget else None)
        item['over_budget'] = bool(
            budget and item['today_cost'] >= budget)
        out.append(item)
    return out


# ------------------------------------------------------------------
# 10e Web honeytokens (decoy paths / decoy keys)

HONEYTOKEN_TITLE = ('Web honeytoken touched — decoy only an '
                    'attacker would use (Broken Access Control)')


def normalize_decoy_path(value: str) -> str:
    """Canonical decoy path: path component only, lower-cased,
    no trailing slash (except root), bounded."""
    raw = str(value or '').strip()
    if not raw:
        raise Phase10Error(
            'Give the decoy path, e.g. /internal/backup-2026. / '
            'اكتب مسار الطُعم.')
    if '://' in raw:
        raw = urlsplit(raw).path or '/'
    raw = raw.split('?', 1)[0].split('#', 1)[0]
    if not raw.startswith('/'):
        raw = '/' + raw
    raw = re.sub(r'/+', '/', raw).lower()
    if len(raw) > 1:
        raw = raw.rstrip('/')
    if len(raw) > 512 or ' ' in raw:
        raise Phase10Error('Decoy path is too long or invalid.')
    return raw


def decoy_key_hash(value: str) -> str:
    return hashlib.sha256(str(value).encode('utf-8')).hexdigest()


def create_honeytoken(conn, *, target_id: int, kind: str,
                      label: str, path: str = '', key: str = '',
                      actor: str) -> int:
    """Admin creates a decoy (audited; the decoy key itself is
    never stored, only its SHA-256 hash). Caller commits."""
    kind = str(kind or '').strip().lower()
    if kind not in ('path', 'key'):
        raise Phase10Error('Honeytoken kind must be path or key.')
    label = redact_text(str(label or ''))[:128]
    clean_path, key_hash = '', ''
    if kind == 'path':
        clean_path = normalize_decoy_path(path)
        duplicate = conn.execute(
            'SELECT 1 FROM honeytokens WHERE target_id=? '
            "AND kind='path' AND path=?",
            (target_id, clean_path)).fetchone()
        if duplicate:
            raise Phase10Error(
                'That decoy path already exists for this target.')
    else:
        key = str(key or '')
        if len(key) < 12:
            raise Phase10Error(
                'Decoy key must be at least 12 characters (it is '
                'stored only as a hash). / مفتاح الطُعم 12 حرفاً '
                'على الأقل ويُخزن كبصمة فقط.')
        key_hash = decoy_key_hash(key)
        duplicate = conn.execute(
            'SELECT 1 FROM honeytokens WHERE target_id=? '
            "AND kind='key' AND key_hash=?",
            (target_id, key_hash)).fetchone()
        if duplicate:
            raise Phase10Error(
                'That decoy key already exists for this target.')
    cur = conn.execute(
        'INSERT INTO honeytokens(target_id,kind,label,path,'
        'key_hash,enabled,created_by,created_at) '
        'VALUES(?,?,?,?,?,1,?,?)',
        (target_id, kind, label, clean_path, key_hash, actor,
         now_iso()))
    audit(conn, actor, 'honeytoken_created',
          f'honeytoken={cur.lastrowid} target={target_id} '
          f'kind={kind} label={label}'
          + (f' path={clean_path}' if clean_path else ''))
    return cur.lastrowid


def list_honeytokens(conn) -> list:
    """Admin-only listing (decoy paths are sensitive). Key hashes
    are never returned."""
    try:
        rows = conn.execute(
            'SELECT h.id,h.target_id,h.kind,h.label,h.path,'
            'h.enabled,h.created_by,h.created_at,h.last_hit_at,'
            'h.hit_count,t.name AS target_name FROM honeytokens h '
            'LEFT JOIN targets t ON t.id=h.target_id '
            'ORDER BY t.name, h.id').fetchall()
    except sqlite3.OperationalError:
        return []
    return [dict(r) for r in rows]


def set_honeytoken_enabled(conn, honeytoken_id: int, enabled: bool,
                           actor: str) -> bool:
    cur = conn.execute(
        'UPDATE honeytokens SET enabled=? WHERE id=?',
        (1 if enabled else 0, honeytoken_id))
    if cur.rowcount:
        audit(conn, actor, 'honeytoken_toggled',
              f'honeytoken={honeytoken_id} enabled={bool(enabled)}')
    return bool(cur.rowcount)


def delete_honeytoken(conn, honeytoken_id: int, actor: str) -> bool:
    cur = conn.execute('DELETE FROM honeytokens WHERE id=?',
                       (honeytoken_id,))
    if cur.rowcount:
        audit(conn, actor, 'honeytoken_deleted',
              f'honeytoken={honeytoken_id}')
    return bool(cur.rowcount)


def evaluate_honeytoken(conn, event, upsert: Callable) -> list:
    """Match one event against enabled decoys for its target.

    A match is zero-false-positive by construction (nothing
    legitimate knows the decoy), so the rule enforces immediately
    at critical/P1 — see DECISIONS. The connector must send the
    request `path` on http_request events, or `honeytoken_key`
    (hashed at ingest, never stored raw) /
    a honeytoken_access event carrying the decoy path/key."""
    if not config()['honeytokens_enabled']:
        return []
    if event['event_type'] not in ('http_request',
                                   'honeytoken_access'):
        return []
    path = ''
    raw_path = _col(event, 'path', '') or ''
    if raw_path:
        try:
            path = normalize_decoy_path(raw_path)
        except Phase10Error:
            path = ''
    key_hash = _col(event, 'honeytoken_key_hash', '') or ''
    if not path and not key_hash:
        return []
    try:
        rows = conn.execute(
            'SELECT * FROM honeytokens WHERE target_id=? '
            'AND enabled=1', (event['target_id'],)).fetchall()
    except sqlite3.OperationalError:
        return []
    touched = []
    for row in rows:
        matched = (
            (row['kind'] == 'path' and path and path == row['path'])
            or (row['kind'] == 'key' and key_hash
                and hmac.compare_digest(key_hash, row['key_hash'])))
        if not matched:
            continue
        conn.execute(
            'UPDATE honeytokens SET hit_count=hit_count+1, '
            'last_hit_at=? WHERE id=?', (now_iso(), row['id']))
        actor = event['username'] or event['source_ip'] or 'unknown'
        day = str(event['received_at'])[:10]
        key = hashlib.sha256(
            f"honeytoken|{row['id']}|{actor}|{day}".encode()
        ).hexdigest()
        reasons = [
            f"Decoy {row['kind']} "
            f"({row['label'] or row['path'] or 'unlabelled'}) was "
            f'used by {actor}. Nothing legitimate knows this '
            'decoy exists.',
            'EN: Broken Access Control — a honeytoken is a trap '
            'with no real use; touching it means someone is '
            'probing with leaked or guessed material. Treat as '
            'P1 and check what else this actor touched.',
            'AR: طُعم ويب — لا استخدام شرعياً لهذا المسار/المفتاح '
            'المزيف؛ لمسه يعني أن شخصاً يجرّب مادة مسرّبة أو '
            'مخمّنة. تعامل معه كأولوية قصوى P1.',
        ]
        touched.append(upsert(
            conn, key, event['target_id'], HONEYTOKEN_TITLE,
            'critical', 98, reasons, 'T1078',
            event['username'], event['source_ip'], event['id'],
            event['synthetic'], category='A01',
            service=_col(event, 'service', '') or 'frontend',
            rule_id='web_honeytoken'))
    return touched


# ------------------------------------------------------------------
# 10c Rule-quality statistics

def rule_quality(conn, scope=None) -> list:
    """Per-rule quality from incidents + shadow hits + dispositions.

    Global statistics: the Rules page is Admin-only, so scope is
    normally None (all targets); a scope still filters correctly.
    Self-test incidents/hits are excluded so pipeline checks never
    skew quality numbers. TP = disposition CONTAINED (analyst
    confirmed and contained), FP = FALSE_POSITIVE; open/
    investigating incidents are undecided and excluded from the
    FP rate. Suggestions are advice only — nothing auto-tunes."""
    from . import detection  # lazy: detection imports this module
    clause, params = scopemod.clause('target_id', scope)
    stats = {}

    def entry(rule_id):
        return stats.setdefault(rule_id, {
            'rule_id': rule_id, 'incidents': 0, 'shadow_hits': 0,
            'last_fired': None, 'true_positives': 0,
            'false_positives': 0, 'undecided': 0})

    try:
        rows = conn.execute(
            'SELECT rule_id, disposition, COUNT(*) n, '
            'MAX(first_seen) last_seen FROM incidents '
            f'WHERE {clause} '
            'AND COALESCE(target_id,-1) NOT IN '
            '(SELECT id FROM targets WHERE is_selftest=1) '
            'GROUP BY rule_id, disposition', params).fetchall()
    except sqlite3.OperationalError:
        rows = []
    for row in rows:
        item = entry(row['rule_id'] or 'unnamed_rule')
        item['incidents'] += row['n']
        if row['disposition'] == 'CONTAINED':
            item['true_positives'] += row['n']
        elif row['disposition'] == 'FALSE_POSITIVE':
            item['false_positives'] += row['n']
        else:
            item['undecided'] += row['n']
        if row['last_seen'] and (item['last_fired'] is None
                                 or row['last_seen']
                                 > item['last_fired']):
            item['last_fired'] = row['last_seen']
    try:
        hits = conn.execute(
            'SELECT rule_id, SUM(hit_count) total, '
            'MAX(last_seen) last_seen FROM rule_hits '
            f'WHERE {clause} '
            'AND COALESCE(target_id,-1) NOT IN '
            '(SELECT id FROM targets WHERE is_selftest=1) '
            'GROUP BY rule_id', params).fetchall()
    except sqlite3.OperationalError:
        hits = []
    for row in hits:
        item = entry(row['rule_id'])
        item['shadow_hits'] = int(row['total'] or 0)
        if row['last_seen'] and (item['last_fired'] is None
                                 or row['last_seen']
                                 > item['last_fired']):
            item['last_fired'] = row['last_seen']

    modes = {r['rule_id']: r for r in detection.list_rules(
        conn, scope=scope)}
    out = []
    for rule_id in sorted(set(stats) | set(modes)):
        item = entry(rule_id)
        mode_info = modes.get(rule_id, {})
        item['title'] = mode_info.get('title') or rule_id
        item['mode'] = mode_info.get('mode', 'monitor')
        item['fires'] = item['incidents'] + item['shadow_hits']
        decided = item['true_positives'] + item['false_positives']
        item['fp_rate'] = (round(
            100.0 * item['false_positives'] / decided, 1)
            if decided else None)
        item['suggestion'] = _rule_suggestion(item)
        out.append(item)
    out.sort(key=lambda r: (-r['fires'], r['title'].lower()))
    return out


def _rule_suggestion(item: dict) -> str:
    decided = item['true_positives'] + item['false_positives']
    if item['fires'] == 0:
        return ('No fires yet — no evidence either way. '
                '/ لا إطلاقات بعد؛ لا دليل بعد.')
    if item['mode'] == 'monitor':
        if item['shadow_hits'] >= 20 and decided == 0:
            return ('Many shadow hits and no analyst verdicts: '
                    'review the hits before promoting — volume '
                    'alone is not quality. / إطلاقات ظلّية كثيرة '
                    'بلا أحكام محلل؛ راجعها قبل الترقية.')
        return ('Still in monitor mode: review shadow hits, '
                'then promote only if they look real. / ما زالت '
                'في وضع المراقبة؛ راجع الإطلاقات الظلّية أولاً.')
    if decided >= 5 and item['fp_rate'] is not None \
            and item['fp_rate'] >= 50:
        return ('Most decided incidents were false positives: '
                'consider demoting to monitor and tuning the '
                'threshold. Advice only — nothing changes '
                'automatically. / أغلب الحوادث المحسومة إنذارات '
                'كاذبة؛ فكّر في إعادتها للمراقبة وضبط الحد.')
    if decided >= 5 and item['fp_rate'] is not None \
            and item['fp_rate'] <= 10:
        return ('Analysts confirm almost everything this rule '
                'raises: it is earning its alerts. / المحللون '
                'يؤكدون أغلب ما ترفعه؛ القاعدة تستحق تنبيهاتها.')
    if decided == 0:
        return ('Firing, but no analyst has dispositioned its '
                'incidents yet: quality is unknown, not good. '
                '/ تُطلق لكن بلا أحكام محلل بعد؛ الجودة غير '
                'معروفة.')
    return ('Mixed analyst verdicts: keep watching the FP rate '
            'as more incidents are decided. / أحكام مختلطة؛ '
            'تابع معدل الإنذارات الكاذبة.')


# ------------------------------------------------------------------
# 10d Audit checkpoints + verification

def audit_head(conn) -> tuple:
    """(last chained audit id, head hash or genesis)."""
    try:
        row = conn.execute(
            'SELECT id,row_hash FROM audit_log '
            'WHERE row_hash IS NOT NULL ORDER BY id DESC LIMIT 1'
        ).fetchone()
    except sqlite3.OperationalError:
        return None, dbmod.AUDIT_GENESIS
    if row is None:
        return None, dbmod.AUDIT_GENESIS
    return row['id'], row['row_hash']


def create_audit_checkpoint(conn, *, actor: str = 'system',
                            now: Optional[datetime] = None,
                            notify_operator: Optional[bool] = None
                            ) -> dict:
    """Store today's checkpoint (idempotent per UTC day).

    Signed with HMAC-SHA256 under SIEM_AUDIT_CHECKPOINT_KEY when
    set; otherwise the signature field holds a plain SHA-256 of
    day+head and signed=0 — honest unsigned-but-hashed, never
    presented as signed. Optionally enqueues an ops notification
    (SIEM_AUDIT_CHECKPOINT_NOTIFY=1). Caller commits."""
    now = now or datetime.now(timezone.utc)
    day = now.date().isoformat()
    existing = conn.execute(
        'SELECT * FROM audit_checkpoints WHERE day=?',
        (day,)).fetchone()
    if existing is not None:
        return dict(existing) | {'created': False}
    last_id, head = audit_head(conn)
    key = os.environ.get('SIEM_AUDIT_CHECKPOINT_KEY', '')
    material = f'{day}|{last_id}|{head}'
    if key:
        signature = hmac.new(key.encode('utf-8'),
                             material.encode('utf-8'),
                             hashlib.sha256).hexdigest()
        signed = 1
    else:
        signature = hashlib.sha256(
            ('unsigned|' + material).encode('utf-8')).hexdigest()
        signed = 0
    cur = conn.execute(
        'INSERT INTO audit_checkpoints(day,last_audit_id,'
        'head_hash,signature,signed,created_at) VALUES(?,?,?,?,?,?)',
        (day, last_id, head, signature, signed, _iso(now)))
    audit(conn, actor, 'audit_checkpoint_created',
          f'day={day} last_audit_id={last_id} signed={bool(signed)}')
    result = {'id': cur.lastrowid, 'day': day,
              'last_audit_id': last_id, 'head_hash': head,
              'signature': signature, 'signed': signed,
              'created_at': _iso(now), 'created': True}
    if notify_operator is None:
        notify_operator = config()['audit_checkpoint_notify']
    if notify_operator:
        try:
            notify.enqueue(
                conn, 'audit_checkpoint', severity='medium',
                title=f'Audit checkpoint {day}',
                text=('EN: Daily tamper-evident audit checkpoint '
                      f'stored for {day} '
                      f'({"HMAC-signed" if signed else "UNSIGNED — set SIEM_AUDIT_CHECKPOINT_KEY"}).'
                      '\nAR: حُفظت نقطة تحقق يومية لسجل التدقيق '
                      f'ليوم {day}.'),
                dedup_base=f'audit_checkpoint:{day}')
        except Exception:
            pass  # checkpoint stands even if notify is broken
    return result


def verify_audit_chain(conn) -> dict:
    """Verify the hash chain + checkpoints.

    Returns ok, counts, and the first broken link (audit id +
    reason) when verification fails. Pre-chain rows (NULL hashes
    before the first chained row) are reported, not failures;
    an unchained row AFTER the chain started is a broken link."""
    try:
        rows = conn.execute(
            'SELECT id,actor,action,detail,created_at,prev_hash,'
            'row_hash FROM audit_log ORDER BY id').fetchall()
    except sqlite3.OperationalError:
        return {'ok': False, 'chained': 0, 'pre_chain': 0,
                'broken_id': None,
                'reason': 'audit_log has no chain columns '
                          '(unmigrated database)',
                'checkpoints': []}
    prev = dbmod.AUDIT_GENESIS
    chained = pre_chain = 0
    started = False
    broken = None
    for row in rows:
        if row['row_hash'] is None and row['prev_hash'] is None:
            if started:
                broken = (row['id'],
                          'unchained row after the chain started')
                break
            pre_chain += 1
            continue
        started = True
        if row['prev_hash'] != prev:
            broken = (row['id'],
                      'prev_hash does not match the previous '
                      'row_hash (row inserted, deleted or '
                      'reordered)')
            break
        expected = dbmod.audit_row_hash(
            row['prev_hash'], row['actor'], row['action'],
            row['detail'], row['created_at'])
        if not hmac.compare_digest(expected, row['row_hash']):
            broken = (row['id'],
                      'row_hash mismatch (row content was '
                      'modified)')
            break
        prev = row['row_hash']
        chained += 1
    checkpoints = []
    key = os.environ.get('SIEM_AUDIT_CHECKPOINT_KEY', '')
    try:
        cp_rows = conn.execute(
            'SELECT * FROM audit_checkpoints ORDER BY day'
        ).fetchall()
    except sqlite3.OperationalError:
        cp_rows = []
    hashes_by_id = {r['id']: r['row_hash'] for r in rows}
    for cp in cp_rows:
        material = f"{cp['day']}|{cp['last_audit_id']}|{cp['head_hash']}"
        if cp['signed']:
            if not key:
                status = 'signed but key not configured here'
            else:
                expected = hmac.new(
                    key.encode('utf-8'), material.encode('utf-8'),
                    hashlib.sha256).hexdigest()
                status = ('signature ok' if hmac.compare_digest(
                    expected, cp['signature'])
                    else 'SIGNATURE MISMATCH')
        else:
            expected = hashlib.sha256(
                ('unsigned|' + material).encode('utf-8')).hexdigest()
            status = ('unsigned hash ok' if hmac.compare_digest(
                expected, cp['signature'])
                else 'UNSIGNED HASH MISMATCH')
        head_ok = (
            cp['last_audit_id'] is None
            or hashes_by_id.get(cp['last_audit_id'])
            == cp['head_hash'])
        checkpoints.append({
            'day': cp['day'], 'signed': bool(cp['signed']),
            'last_audit_id': cp['last_audit_id'],
            'status': status, 'head_matches_row': head_ok})
        if broken is None and ('MISMATCH' in status or not head_ok):
            broken = (cp['last_audit_id'],
                      f"checkpoint {cp['day']}: {status}"
                      + ('' if head_ok
                         else '; head hash not on that audit row'))
    return {'ok': broken is None, 'chained': chained,
            'pre_chain': pre_chain,
            'broken_id': broken[0] if broken else None,
            'reason': broken[1] if broken else '',
            'head_hash': prev if chained else dbmod.AUDIT_GENESIS,
            'checkpoints': checkpoints}


# ------------------------------------------------------------------
# 10b Pipeline self-test
#
# Design: the run creates/refreshes an internal target labelled
# "Pipeline self-test (synthetic)", ROTATES its API key (fresh
# secret generated in memory, only the salted hash stored — exactly
# like every other target key; the plaintext is never stored,
# logged or shown), then sends signed synthetic events through the
# real ingest route using Flask's in-process test client. No HTTP
# loopback, no external contact, but the full path runs: key auth,
# anti-replay, HMAC, redaction, enrichment, detection, incident,
# notification outbox, risk. The target is revoked again at the
# end of the run. Assertions: ingest 202, a self-test incident
# exists, and a notification outbox row was created on the internal
# self-test channel (which the delivery worker never sends). A
# real test message is additionally enqueued ONLY to channels an
# Admin marked selftest-enabled.

SELFTEST_TARGET_NAME = 'Pipeline self-test (synthetic)'


def ensure_selftest_target(conn, actor: str) -> tuple:
    """(target_id, api_key) with a freshly rotated key. Audited.
    Caller commits before sending (the ingest connection must see
    the new key hash)."""
    row = conn.execute(
        'SELECT id FROM targets WHERE is_selftest=1 '
        'ORDER BY id LIMIT 1').fetchone()
    key_id = secrets.token_hex(6)
    secret = secrets.token_urlsafe(32)
    salt = secrets.token_hex(16)
    digest = hashlib.sha256((salt + secret).encode()).hexdigest()
    if row is None:
        cur = conn.execute(
            'INSERT INTO targets(name,url,key_id,key_salt,key_hash,'
            'revoked,created_at,is_selftest) VALUES(?,?,?,?,?,0,?,1)',
            (SELFTEST_TARGET_NAME, '', key_id, salt, digest,
             now_iso()))
        target_id = cur.lastrowid
        audit(conn, actor, 'selftest_target_created',
              f'target={target_id} (internal, synthetic, '
              'excluded from KPIs/exports/user scopes)')
    else:
        target_id = row['id']
        conn.execute(
            'UPDATE targets SET key_id=?,key_salt=?,key_hash=?,'
            'revoked=0,name=? WHERE id=?',
            (key_id, salt, digest, SELFTEST_TARGET_NAME, target_id))
        audit(conn, actor, 'selftest_key_rotated',
              f'target={target_id}')
    # Internal notification channel: enqueue target for the
    # assertion; the worker skips is_selftest channels, so nothing
    # is ever really sent to it.
    channel = conn.execute(
        'SELECT id FROM notification_channels '
        'WHERE is_selftest=1 ORDER BY id LIMIT 1').fetchone()
    if channel is None:
        cur = conn.execute(
            'INSERT INTO notification_channels(target_id,'
            'user_scope,kind,config_enc,min_severity,quiet_hours,'
            'enabled,created_by,created_at,is_selftest) '
            "VALUES(?,'target','webhook','internal-selftest',"
            "'low','',1,?,?,1)",
            (target_id, actor, now_iso()))
        audit(conn, actor, 'selftest_channel_created',
              f'channel={cur.lastrowid} target={target_id} '
              '(internal; never delivered)')
    return target_id, f'{key_id}.{secret}'


def cleanup_selftest(conn, now: Optional[datetime] = None) -> dict:
    """Retention for self-test data: delete synthetic events,
    incidents, outbox rows and run history older than
    SIEM_SELFTEST_RETENTION_DAYS. Audit rows are never deleted."""
    cfg = config()
    now = now or datetime.now(timezone.utc)
    cutoff = _iso(now - timedelta(
        days=cfg['selftest_retention_days']))
    result = {'events': 0, 'incidents': 0, 'outbox': 0, 'runs': 0}
    target = conn.execute(
        'SELECT id FROM targets WHERE is_selftest=1').fetchone()
    if target is not None:
        target_id = target['id']
        incident_ids = [r['id'] for r in conn.execute(
            'SELECT id FROM incidents WHERE target_id=? '
            'AND first_seen<?', (target_id, cutoff))]
        for incident_id in incident_ids:
            conn.execute(
                'DELETE FROM incident_events WHERE incident_id=?',
                (incident_id,))
            conn.execute(
                'DELETE FROM risk_events WHERE incident_id=?',
                (incident_id,))
            conn.execute(
                'DELETE FROM incident_notes WHERE incident_id=?',
                (incident_id,))
            conn.execute(
                'DELETE FROM incident_links WHERE incident_id=? '
                'OR linked_incident_id=?',
                (incident_id, incident_id))
            cur = conn.execute(
                'DELETE FROM incidents WHERE id=?', (incident_id,))
            result['incidents'] += cur.rowcount or 0
        cur = conn.execute(
            'DELETE FROM notification_outbox WHERE channel_id IN '
            '(SELECT id FROM notification_channels '
            'WHERE is_selftest=1) AND created_at<?', (cutoff,))
        result['outbox'] = cur.rowcount or 0
        conn.execute(
            'DELETE FROM rule_hits WHERE target_id=? '
            'AND last_seen<?', (target_id, cutoff))
        conn.execute(
            'DELETE FROM risk_events WHERE target_id=? AND ts<?',
            (target_id, cutoff))
        cur = conn.execute(
            'DELETE FROM events WHERE target_id=? '
            'AND received_at<? AND id NOT IN '
            '(SELECT event_id FROM incident_events)',
            (target_id, cutoff))
        result['events'] = cur.rowcount or 0
    cur = conn.execute(
        'DELETE FROM selftest_runs WHERE started_at<?', (cutoff,))
    result['runs'] = cur.rowcount or 0
    return result


def _selftest_send(client, api_key: str, payload: dict):
    body = json.dumps(payload).encode()
    ts = str(int(time.time()))
    signature = hmac.new(api_key.encode(),
                         ts.encode() + b'.' + body,
                         hashlib.sha256).hexdigest()
    return client.post('/api/v2/ingest', data=body, headers={
        'X-API-Key': api_key, 'X-Timestamp': ts,
        'X-Signature': signature,
        'Content-Type': 'application/json'})


def run_selftest(app, actor: str = 'system') -> dict:
    """Run the pipeline self-test against a Flask app object.

    Uses app.test_client() in-process (no loopback socket). The
    synthetic event is a honeytoken_access, which deterministically
    creates a critical incident through the normal choke point.
    History is stored in selftest_runs; failure enqueues an ops
    notification. Returns the run record."""
    if not config()['selftest_enabled']:
        raise Phase10Error(
            'Pipeline self-test is disabled '
            '(SIEM_SELFTEST_ENABLED=0).')
    db_path = app.config['DB_PATH']
    started = datetime.now(timezone.utc)
    conn = dbmod.connect(db_path)
    try:
        cleanup_selftest(conn, now=started)
        target_id, api_key = ensure_selftest_target(conn, actor)
        cur = conn.execute(
            'INSERT INTO selftest_runs(actor,started_at,status) '
            "VALUES(?,?,'running')", (actor, _iso(started)))
        run_id = cur.lastrowid
        audit(conn, actor, 'selftest_started', f'run={run_id}')
        conn.commit()
    finally:
        conn.close()

    run_token = uuid.uuid4().hex[:12]
    checks = {}
    incident_id = outbox_id = None
    error = ''
    try:
        client = app.test_client()
        resp = _selftest_send(client, api_key, {
            'event_id': f'selftest-{run_token}',
            'event_type': 'honeytoken_access',
            'username': f'selftest-synthetic-{run_token}',
            'source_ip': '192.0.2.10',
            'table_name': 'honeytoken_selftest',
            'synthetic': True,
            'evidence': 'pipeline self-test synthetic event',
        })
        checks['ingest_status'] = resp.status_code
        payload = resp.get_json(silent=True) or {}
        incident_ids = [i for i in payload.get('incidents', [])
                        if i]
        checks['incident_in_response'] = bool(incident_ids)
        conn = dbmod.connect(db_path)
        try:
            row = conn.execute(
                'SELECT id FROM incidents WHERE target_id=? '
                'AND synthetic=1 ORDER BY id DESC LIMIT 1',
                (target_id,)).fetchone()
            incident_id = row['id'] if row else None
            checks['incident_stored'] = incident_id is not None
            # incident_id lives in payload_json, not a column:
            # match on the payload.
            outbox_id = None
            for candidate in conn.execute(
                    'SELECT o.id,o.payload_json FROM '
                    'notification_outbox o JOIN '
                    'notification_channels c ON c.id=o.channel_id '
                    'WHERE c.is_selftest=1 ORDER BY o.id DESC '
                    'LIMIT 20'):
                try:
                    data = json.loads(candidate['payload_json'])
                except ValueError:
                    continue
                if data.get('incident_id') == incident_id:
                    outbox_id = candidate['id']
                    break
            checks['outbox_row_created'] = outbox_id is not None
            # Real test message ONLY to Admin-marked channels.
            marked = conn.execute(
                'SELECT id FROM notification_channels '
                'WHERE selftest_enabled=1 AND is_selftest=0 '
                'AND enabled=1').fetchall()
            checks['marked_channels'] = len(marked)
            for channel in marked:
                notify.enqueue_test(conn, channel['id'], actor)
            conn.commit()
        finally:
            conn.close()
    except Exception as exc:  # recorded + alerted below
        error = f'{type(exc).__name__}: {exc}'[:300]

    passed = (not error and checks.get('ingest_status') == 202
              and checks.get('incident_stored')
              and checks.get('outbox_row_created'))
    detail = json.dumps({'checks': checks, 'error': error},
                        sort_keys=True)
    conn = dbmod.connect(db_path)
    try:
        # Revoke the self-test key again: it exists only for the
        # duration of a run.
        conn.execute('UPDATE targets SET revoked=1 WHERE id=?',
                     (target_id,))
        conn.execute(
            'UPDATE selftest_runs SET finished_at=?,status=?,'
            'detail=?,incident_id=?,outbox_id=? WHERE id=?',
            (_iso(datetime.now(timezone.utc)),
             'passed' if passed else 'failed', detail,
             incident_id, outbox_id, run_id))
        audit(conn, actor,
              'selftest_passed' if passed else 'selftest_failed',
              f'run={run_id} incident={incident_id} '
              f'outbox={outbox_id}')
        if not passed:
            try:
                notify.enqueue(
                    conn, 'selftest_failed', severity='high',
                    title='Pipeline self-test FAILED',
                    text=('EN: The pipeline self-test failed: '
                          f'{detail[:400]}. Ingest, detection or '
                          'notification enqueue may be broken.\n'
                          'AR: فشل اختبار خط الأنابيب الذاتي؛ قد '
                          'يكون الاستقبال أو الكشف أو الإشعارات '
                          'معطّلاً.'),
                    dedup_base=f'selftest_failed:{run_id}')
            except Exception:
                pass
        conn.commit()
    finally:
        conn.close()
    return {'id': run_id, 'status': 'passed' if passed else 'failed',
            'checks': checks, 'error': error,
            'incident_id': incident_id, 'outbox_id': outbox_id,
            'target_id': target_id}


def run_selftest_db(db_path: str, actor: str = 'cli') -> dict:
    """CLI/scheduler entry: build a TESTING app (no workers, no
    signal handlers) around the database and run in-process."""
    from .app import create_app  # lazy: app imports this module
    app = create_app({'DB_PATH': db_path,
                      'DATA_DIR': os.path.dirname(
                          os.path.abspath(db_path)),
                      'TESTING': True,
                      'SECRET_KEY': 'selftest-local-only'})
    return run_selftest(app, actor=actor)


def selftest_history(conn, limit: int = 20) -> list:
    try:
        return [dict(r) for r in conn.execute(
            'SELECT * FROM selftest_runs ORDER BY id DESC LIMIT ?',
            (limit,))]
    except sqlite3.OperationalError:
        return []


# ------------------------------------------------------------------
# 10f Scoped weekly digest (Arabic + English)

def _digest_scope(conn, user) -> scopemod.Scope:
    """User's target scope with the self-test target always
    removed (Admin scope None stays None; queries exclude the
    self-test target explicitly)."""
    return scopemod.visible_target_ids(conn, user)


def build_digest(conn, user, now: Optional[datetime] = None) -> dict:
    """One user's weekly digest data: only their targets.

    Incidents by severity (last 7 days), MTTA/MTTR, top risky
    entities, silent sources, backup/model health. Honest
    not-enough-data values (None) instead of invented numbers."""
    from . import cases, risk  # lazy, avoid import cycles
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=7)
    scope = _digest_scope(conn, user)
    clause, params = scopemod.clause('target_id', scope)
    exclude = ('AND COALESCE(target_id,-1) NOT IN '
               '(SELECT id FROM targets WHERE is_selftest=1)')
    try:
        rows = [dict(r) for r in conn.execute(
            f'SELECT * FROM incidents WHERE {clause} {exclude} '
            'AND first_seen>=?', params + [_iso(since)])]
    except sqlite3.OperationalError:
        rows = []
    by_severity = {sev: sum(1 for r in rows
                            if r['severity'] == sev)
                   for sev in ('critical', 'high', 'medium', 'low')}
    metrics = cases.metrics(conn, scope, now=now)
    # cases.metrics includes every incident in scope; digest
    # reports its MTTA/MTTR as the current scoped figures.
    top_risky = []
    try:
        for item in risk.top_risky_entities(conn, scope, limit=5,
                                           now=now):
            target = conn.execute(
                'SELECT is_selftest FROM targets WHERE id=?',
                (item['target_id'],)).fetchone() \
                if item['target_id'] else None
            if target and target['is_selftest']:
                continue
            top_risky.append(item)
    except Exception:
        top_risky = []
    silent = []
    try:
        for asset in cases.list_assets(conn, scope):
            if not asset['confirmed']:
                continue
            last = cases.asset_last_activity(conn, asset)
            threshold = asset['expected_heartbeat_seconds'] * 3
            if last is None or \
                    (now - last).total_seconds() > threshold:
                silent.append({
                    'target_name': asset['target_name'],
                    'service': asset['service'],
                    'last_activity': _iso(last) if last else None})
    except Exception:
        silent = []
    health = {}
    try:
        from . import ops
        health['last_backup_at'] = ops.get_state(
            conn, 'last_backup_at')
        health['last_backup_verified_at'] = ops.get_state(
            conn, 'last_backup_verified_at')
    except Exception:
        health = {'last_backup_at': None,
                  'last_backup_verified_at': None}
    try:
        training = conn.execute(
            'SELECT method,trained_at FROM training_runs '
            'ORDER BY id DESC LIMIT 1').fetchone()
        health['last_model_training'] = (
            f"{training['method']} at {training['trained_at']}"
            if training else None)
    except sqlite3.OperationalError:
        health['last_model_training'] = None
    iso = now.isocalendar()
    return {
        'username': user['username'], 'role': user['role'],
        'week': f'{iso[0]}-W{iso[1]:02d}',
        'since': _iso(since), 'until': _iso(now),
        'incidents_total': len(rows),
        'by_severity': by_severity,
        'open': sum(1 for r in rows if r['disposition'] in
                    ('OPEN', 'INVESTIGATING')),
        'mtta_hours': metrics['mtta_hours'],
        'mttr_hours': metrics['mttr_hours'],
        'sla_breach_count': metrics['sla_breach_count'],
        'top_risky': top_risky, 'silent_sources': silent,
        'health': health,
        'targets_in_scope': (None if scope is None else len(scope)),
    }


def digest_text(digest: dict,
                include_entity_keys: bool = False) -> str:
    """Bilingual digest text. Notification payloads never carry
    usernames/IPs (Phase 3 rule), so entity keys are included
    only in the authenticated PDF download."""
    sev = digest['by_severity']
    if include_entity_keys:
        risky = '; '.join(
            f"{r['entity_type']} {r['entity_key']} "
            f"({r['score']} pts)" for r in digest['top_risky']) \
            or 'none / لا شيء'
    else:
        risky = '; '.join(
            f"{r['entity_type']} entity ({r['score']} pts)"
            for r in digest['top_risky']) or 'none / لا شيء'
    silent = '; '.join(
        f"{s['target_name'] or '?'}:{s['service']}"
        for s in digest['silent_sources']) or 'none / لا شيء'
    mtta = digest['mtta_hours']
    mttr = digest['mttr_hours']
    health = digest['health']
    lines = [
        f"Weekly security digest {digest['week']} "
        '(only your targets)',
        f"EN: {digest['incidents_total']} incident(s) in the "
        f"last 7 days — critical {sev['critical']}, high "
        f"{sev['high']}, medium {sev['medium']}, low {sev['low']}; "
        f"{digest['open']} still open. "
        f"MTTA {mtta if mtta is not None else 'not enough data'}h, "
        f"MTTR {mttr if mttr is not None else 'not enough data'}h, "
        f"SLA breaches {digest['sla_breach_count']}.",
        f'Top risky entities: {risky}',
        f'Silent sources: {silent}',
        f"Backup last run: {health.get('last_backup_at') or 'never'}; "
        f"last verified restore: "
        f"{health.get('last_backup_verified_at') or 'never'}; "
        f"last model training: "
        f"{health.get('last_model_training') or 'never'}.",
        f"AR: ملخص أسبوعي {digest['week']}: "
        f"{digest['incidents_total']} حادثة في آخر 7 أيام "
        f"(حرجة {sev['critical']}، عالية {sev['high']}، "
        f"متوسطة {sev['medium']}، منخفضة {sev['low']})، "
        f"وما زالت {digest['open']} مفتوحة. "
        'هذا الملخص يشمل أهدافك فقط. لا يتم حظر أي شيء '
        'تلقائياً؛ القرار للمحلل.',
    ]
    return '\n'.join(lines)


def digest_pdf_lines(digest: dict) -> list:
    return digest_text(
        digest, include_entity_keys=True).splitlines()


def user_channels(conn, user) -> list:
    """Enabled, non-secondary, real channels owned by this user
    (owner_user_id, falling back to creator username for rows
    created before Phase 10)."""
    try:
        return conn.execute(
            'SELECT * FROM notification_channels WHERE enabled=1 '
            'AND COALESCE(is_selftest,0)=0 AND (owner_user_id=? '
            'OR (owner_user_id IS NULL AND created_by=?)) '
            'ORDER BY id',
            (user['id'], user['username'])).fetchall()
    except sqlite3.OperationalError:
        return []


def send_digest(conn, user, actor: str,
                now: Optional[datetime] = None,
                force: bool = False) -> dict:
    """Enqueue one user's digest to their own channels.

    Deduped per user+ISO week+channel (digest_runs + outbox dedup
    key), so the scheduler and a manual run cannot double-send.
    `force` (CLI testing) bypasses the digest_runs record check
    but outbox dedup still applies per week. Caller commits."""
    if not config()['digest_enabled']:
        raise Phase10Error(
            'Weekly digest is disabled (SIEM_DIGEST_ENABLED=0).')
    now = now or datetime.now(timezone.utc)
    digest = build_digest(conn, user, now=now)
    channels = [c for c in user_channels(conn, user)
                if not notify.is_secondary(c)]
    if not force:
        already = conn.execute(
            'SELECT 1 FROM digest_runs WHERE user_id=? AND week=?',
            (user['id'], digest['week'])).fetchone()
        if already:
            return {'username': user['username'],
                    'week': digest['week'], 'channels': 0,
                    'already_sent': True, 'digest': digest}
    inserted = []
    if channels:
        inserted = notify.enqueue(
            conn, 'weekly_digest', severity='medium',
            title=f"Weekly digest {digest['week']}",
            text=digest_text(digest),
            dedup_base=f"weekly_digest:{user['id']}:{digest['week']}",
            channel_ids=[c['id'] for c in channels], now=now)
    conn.execute(
        'INSERT OR IGNORE INTO digest_runs(user_id,week,channels,'
        'created_at) VALUES(?,?,?,?)',
        (user['id'], digest['week'], len(inserted), _iso(now)))
    audit(conn, actor, 'weekly_digest_enqueued',
          f"user={user['username']} week={digest['week']} "
          f'channels={len(inserted)}')
    return {'username': user['username'], 'week': digest['week'],
            'channels': len(inserted), 'already_sent': False,
            'digest': digest}


def run_digests(conn, actor: str = 'system',
                now: Optional[datetime] = None,
                username: Optional[str] = None,
                force: bool = False) -> list:
    """Digest for every enabled user (or one named user). Users
    with no channels get a recorded run with 0 channels — honest,
    and the PDF download remains available. Caller commits."""
    now = now or datetime.now(timezone.utc)
    if username:
        users = conn.execute(
            'SELECT * FROM users WHERE username=? AND disabled=0',
            (username,)).fetchall()
        if not users:
            raise Phase10Error(f'No such enabled user: {username}')
    else:
        users = conn.execute(
            'SELECT * FROM users WHERE disabled=0 ORDER BY username'
        ).fetchall()
    return [send_digest(conn, user, actor, now=now, force=force)
            for user in users]
