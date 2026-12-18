"""Entity risk scoring (Risk-Based Alerting, RBA-lite) — v3 Phase 5.

Every detection that passes through ``detection._upsert_incident``
(the single choke point) also writes risk points here: enforce-mode
incidents write real points, monitor-mode shadow hits write shadow
points that are shown separately and NEVER open an incident.

Points for one detection::

    points = round(risk_score * rule_weight * severity_multiplier
                   * entity_factor * criticality_multiplier)

with weights from the versioned ``rules/risk_weights.json`` config
(fail-safe to the documented defaults below when the file is missing
or invalid — a bad weights file must never crash ingest). An
entity's score is the exponentially decayed sum of its points over
a rolling window (half-life ``SIEM_RISK_HALF_LIFE_HOURS``, default
12; window ``SIEM_RISK_WINDOW_DAYS``, default 7). A
``risk_threshold`` incident opens when the decayed score reaches
``SIEM_RISK_THRESHOLD`` (default 100) or when one actor entity
(user/IP) shows at least ``SIEM_RISK_TECHNIQUES_24H`` (default 3)
distinct MITRE techniques in 24 hours. One open risk incident per
entity + target; after an analyst closes it (CONTAINED or
FALSE_POSITIVE) a later crossing opens a fresh one. Risk incidents
never award points themselves, and nothing is ever blocked
automatically: the score informs, the analyst decides.

See docs/RISK_SCORING.md.
"""
import hashlib
import json
import logging
import math
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import cases, notify, scope as scopemod
from .db import audit, now_iso

logger = logging.getLogger(__name__)

RISK_RULE_ID = 'risk_threshold'
RISK_TITLE = ('Risk threshold crossed — many warning signs for one '
              'entity (Risk-Based Alerting)')
ENTITY_TYPES = ('user', 'ip', 'service')
# Legacy dispositions that close a risk incident; a later
# crossing then opens a new one instead of updating the closed
# story. The lifecycle status (RESOLVED/CLOSED) is authoritative
# since v4 Phase 3; this stays for unmigrated rows.
CLOSED_DISPOSITIONS = ('CONTAINED', 'FALSE_POSITIVE')
SEVERITY_RANK = notify.SEVERITY_RANK

CONFIG_KEYS = (
    'SIEM_RISK_THRESHOLD', 'SIEM_RISK_TECHNIQUES_24H',
    'SIEM_RISK_HALF_LIFE_HOURS', 'SIEM_RISK_WINDOW_DAYS',
    'SIEM_RISK_WEIGHTS_PATH',
)

# Documented defaults; rules/risk_weights.json ships the same values
# so operators can tune per-rule weights without code changes.
# default_weight 0.4 means one high incident (risk ~80) is worth
# ~32 points. A single story is additionally CAPPED (v4 Phase 4):
# without the cap the login story (risk 92 x weight 1.25 x
# critical multiplier 1.25, more with asset criticality) crossed
# the default 100 threshold alone, contradicting the documented
# accumulation model. MAX_SINGLE_STORY_POINTS applies per entity
# per story, including severity-escalation deltas and shadow
# repeats, so one incident can never cross the default threshold
# by itself; accumulation across stories does. Service entities
# get a reduced share because one service aggregates many actors.
MAX_SINGLE_STORY_POINTS = 99
DEFAULT_WEIGHTS = {
    'version': 1,
    'default_weight': 0.4,
    'severity_multipliers': {
        'low': 0.5, 'medium': 0.75, 'high': 1.0, 'critical': 1.25},
    'entity_factors': {'user': 1.0, 'ip': 1.0, 'service': 0.25},
    'rule_weights': {
        # A honeytoken touch has almost no innocent explanation.
        'honeytoken_table_accessed': 0.8,
        # A full failed -> success -> escalation story.
        'login_to_data_attack_story': 1.25,
        # Model flags are hints, not proof; weigh them less.
        'ai_anomaly': 0.75,
        'statistical_baseline': 0.5,
    },
}

_runtime_config: dict = {}
_weights_cache: dict = {}
_weights_warned: set = set()


def set_runtime_config(overrides: Optional[dict]) -> None:
    """Remember the app's config for risk calls made deep inside
    detection (which has no app handle), like notify/enrich."""
    global _runtime_config
    _runtime_config = dict(overrides or {})


def default_weights_path() -> str:
    """Repo-root ``rules/risk_weights.json`` (also shipped in the
    Docker image); overridable via SIEM_RISK_WEIGHTS_PATH."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(root, 'rules', 'risk_weights.json')


def resolve_config(overrides: Optional[dict] = None) -> dict:
    """Effective config: explicit overrides, then the runtime config
    set by the app, then environment, then safe defaults. Invalid
    values fall back to the defaults, never to a crash."""
    merged = dict(_runtime_config)
    if overrides:
        merged.update(overrides)

    def pick(key, default=''):
        if merged.get(key) not in (None, ''):
            return merged[key]
        env = os.environ.get(key)
        return env if env not in (None, '') else default

    def pick_float(key, default, minimum):
        try:
            value = float(pick(key, default))
        except (TypeError, ValueError):
            return default
        return value if math.isfinite(value) and value >= minimum \
            else default

    def pick_int(key, default, minimum):
        try:
            value = int(float(pick(key, default)))
        except (TypeError, ValueError, OverflowError):
            return default
        return value if value >= minimum else default

    return {
        # Decayed-score threshold for a risk incident. 0 is not
        # accepted (it would alert on everything); set a very large
        # value to effectively disable the score trigger.
        'threshold': pick_float('SIEM_RISK_THRESHOLD', 100.0, 0.01),
        # Distinct MITRE techniques in 24h for one user/IP entity.
        # 0 disables the technique-diversity trigger.
        'techniques_24h': pick_int('SIEM_RISK_TECHNIQUES_24H', 3, 0),
        'half_life_hours': pick_float(
            'SIEM_RISK_HALF_LIFE_HOURS', 12.0, 0.01),
        'window_days': pick_float('SIEM_RISK_WINDOW_DAYS', 7.0, 0.01),
        'weights_path': str(pick('SIEM_RISK_WEIGHTS_PATH',
                                 default_weights_path())),
    }


# ---------------------------------------------------------------------
# Weights file (versioned repo config, fail-safe loader)
# ---------------------------------------------------------------------

def _clean_number(value, default, low=0.0, high=10.0):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number):
        return default
    return min(high, max(low, number))


def _validate_weights(raw) -> dict:
    """Merge an operator weights dict over the defaults, keeping
    only known keys with sane numeric values."""
    weights = json.loads(json.dumps(DEFAULT_WEIGHTS))  # deep copy
    if not isinstance(raw, dict):
        return weights
    if 'default_weight' in raw:
        weights['default_weight'] = _clean_number(
            raw['default_weight'], weights['default_weight'])
    for section, allowed in (
            ('severity_multipliers', SEVERITY_RANK),
            ('entity_factors', ENTITY_TYPES)):
        values = raw.get(section)
        if isinstance(values, dict):
            for key in allowed:
                if key in values:
                    weights[section][key] = _clean_number(
                        values[key], weights[section][key])
    rule_weights = raw.get('rule_weights')
    if isinstance(rule_weights, dict):
        for rule_id, value in rule_weights.items():
            if isinstance(rule_id, str) and rule_id:
                weights['rule_weights'][rule_id] = _clean_number(
                    value, weights['default_weight'])
    try:
        weights['version'] = int(raw.get('version', 1))
    except (TypeError, ValueError):
        weights['version'] = 1
    return weights


def load_weights(path: Optional[str] = None,
                 cfg: Optional[dict] = None) -> dict:
    """Load + validate the weights file, cached by path/mtime/size.

    Missing or invalid file: log once per file version and return
    the documented defaults. This must never raise into ingest."""
    cfg = cfg or resolve_config()
    path = path or cfg['weights_path']
    try:
        stat = os.stat(path)
        cache_key = (path, stat.st_mtime_ns, stat.st_size)
    except OSError:
        cache_key = (path, None, None)
    if cache_key in _weights_cache:
        return _weights_cache[cache_key]
    weights = None
    if cache_key[1] is not None:
        try:
            with open(path, encoding='utf-8') as fh:
                weights = _validate_weights(json.load(fh))
        except Exception as exc:  # invalid JSON / unreadable / shape
            if cache_key not in _weights_warned:
                _weights_warned.add(cache_key)
                logger.warning(
                    'risk weights file %s invalid (%s); using '
                    'documented defaults', path, type(exc).__name__)
            weights = None
    elif cache_key not in _weights_warned:
        _weights_warned.add(cache_key)
        logger.warning('risk weights file %s not found; using '
                       'documented defaults', path)
    if weights is None:
        weights = _validate_weights(None)
    _weights_cache.clear()
    _weights_cache[cache_key] = weights
    return weights


def points_for(rule_id: str, severity: str, risk_score,
               entity_type: str, weights: Optional[dict] = None,
               criticality: float = 1.0) -> int:
    """Points one detection awards one entity (see module docstring
    for the formula). A zero rule weight disables that rule's
    points deliberately; otherwise a real detection awards at
    least 1 point."""
    weights = weights or load_weights()
    rule_weight = weights['rule_weights'].get(
        rule_id, weights['default_weight'])
    if rule_weight <= 0:
        return 0
    try:
        risk = max(0.0, float(risk_score or 0))
    except (TypeError, ValueError):
        risk = 0.0
    severity_mult = weights['severity_multipliers'].get(severity, 1.0)
    entity_factor = weights['entity_factors'].get(entity_type, 1.0)
    crit = _clean_number(criticality, 1.0, low=0.0, high=10.0)
    raw = risk * rule_weight * severity_mult * entity_factor * crit
    if raw <= 0:
        return 0
    return min(MAX_SINGLE_STORY_POINTS, max(1, int(round(raw))))


def criticality_multiplier(conn, target_id, entity_type: str,
                           entity_key: str,
                           service: str = '') -> float:
    """Phase 7 assets hook, now wired to the real assets table:
    a confirmed asset's criticality scales the points every
    entity of a detection on that service earns
    (criticality/3; default 3 is neutral). The service is the
    detection's service, or the entity itself for service
    entities. Unconfirmed/unknown assets are neutral, and a
    pre-Phase-7 database returns 1.0. Never raises."""
    try:
        asset_service = service or (
            entity_key if entity_type == 'service' else '')
        if not asset_service:
            return 1.0
        return cases.criticality_multiplier(
            conn, target_id, asset_service)
    except Exception:
        return 1.0


# ---------------------------------------------------------------------
# Entities, decay, scoring
# ---------------------------------------------------------------------

def extract_entities(username, source_ip, service) -> list:
    """(entity_type, entity_key) pairs for one detection: user from
    username, ip from source_ip, service from the generic service
    field. Empty values are skipped."""
    entities = []
    for entity_type, value in (('user', username), ('ip', source_ip),
                               ('service', service)):
        key = str(value or '').strip()[:128]
        if key:
            entities.append((entity_type, key))
    return entities


_TECHNIQUE_RE = re.compile(r'^T\d{4}(?:\.\d{3})?$')


def primary_technique(mitre) -> str:
    """First MITRE technique in a comma list. Only the primary
    technique counts toward technique diversity, so one multi-
    technique story cannot trigger the diversity rule by itself;
    diversity means several different detections."""
    for part in str(mitre or '').split(','):
        part = part.strip()
        if _TECHNIQUE_RE.match(part):
            return part
    return ''


def decayed_value(points, age_hours: float,
                  half_life_hours: float) -> float:
    """Exponential decay: points halve every half-life."""
    age = max(0.0, float(age_hours))
    half_life = max(0.01, float(half_life_hours))
    return float(points) * (0.5 ** (age / half_life))


def _parse_ts(value) -> Optional[datetime]:
    try:
        ts = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def _table_exists(conn) -> bool:
    try:
        return conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='risk_events'").fetchone() is not None
    except sqlite3.Error:
        return False


def _fetch_rows(conn, scope, entity_type=None, entity_key=None,
                target_id='any', since=None) -> list:
    """Risk-event rows inside ``scope`` (None = Admin/all incl.
    NULL-target rows; a set restricts to those targets), optionally
    for one entity / one target, newest first."""
    clause, params = scopemod.clause('r.target_id', scope)
    # Phase 10: self-test risk points never enter leaderboards or
    # entity risk (pipeline checks are not entity behaviour).
    sql = (f'SELECT r.*, t.name AS target_name FROM risk_events r '
           f'LEFT JOIN targets t ON t.id=r.target_id WHERE {clause} '
           'AND COALESCE(t.is_selftest,0)=0')
    if entity_type is not None:
        sql += ' AND r.entity_type=? AND r.entity_key=?'
        params += [entity_type, entity_key]
    if target_id != 'any':
        if target_id is None:
            sql += ' AND r.target_id IS NULL'
        else:
            sql += ' AND r.target_id=?'
            params.append(target_id)
    if since is not None:
        sql += ' AND r.ts>=?'
        params.append(since.isoformat(timespec='seconds'))
    sql += ' ORDER BY r.ts DESC, r.id DESC'
    return [dict(r) for r in conn.execute(sql, params)]


def _summarise(rows: list, now: datetime, cfg: dict) -> dict:
    """Decayed score + shadow score + 24h techniques + contributor
    lists from risk-event rows (already scope-filtered)."""
    window_start = now - timedelta(days=cfg['window_days'])
    day_start = now - timedelta(hours=24)
    score = shadow_score = 0.0
    techniques = set()
    contributors, shadow_contributors = [], []
    for row in rows:
        ts = _parse_ts(row['ts'])
        if ts is None or ts < window_start or ts > now + timedelta(
                minutes=5):
            continue
        age_hours = (now - ts).total_seconds() / 3600
        decayed = decayed_value(row['points'], age_hours,
                                cfg['half_life_hours'])
        try:
            explanation = json.loads(row['explanation_json'] or '{}')
        except (TypeError, ValueError):
            explanation = {}
        # Historical rows stored bilingual explanation text; the
        # stored JSON is untouched, presentation is English-only.
        explanation.pop('ar', None)
        legacy_text = explanation.pop('en', None)
        if legacy_text and 'text' not in explanation:
            explanation['text'] = (
                legacy_text[4:] if str(legacy_text).startswith('EN: ')
                else legacy_text)
        item = {
            'id': row['id'], 'target_id': row['target_id'],
            'target_name': row.get('target_name') or '',
            'entity_type': row['entity_type'],
            'entity_key': row['entity_key'],
            'rule_id': row['rule_id'],
            'title': explanation.get('title') or row['rule_id'],
            'points': row['points'],
            'decayed': round(decayed, 2),
            'mitre': row['mitre'] or '',
            'ts': row['ts'],
            'incident_id': row['incident_id'],
            'shadow': bool(row['shadow']),
            'explanation': explanation,
        }
        if row['shadow']:
            shadow_score += decayed
            shadow_contributors.append(item)
        else:
            score += decayed
            contributors.append(item)
            if row['mitre'] and ts >= day_start:
                techniques.add(row['mitre'])
    return {
        'score': round(score, 2),
        'shadow_score': round(shadow_score, 2),
        'techniques_24h': sorted(techniques),
        'contributors': contributors,
        'shadow_contributors': shadow_contributors,
    }


def entity_risk(conn, scope, entity_type: str, entity_key: str,
                now: Optional[datetime] = None,
                cfg: Optional[dict] = None,
                target_id='any') -> dict:
    """Why-this-score API for one entity (Phase 6 entity pages and
    the risk incident detail page).

    ``scope`` is the signed-in user's visible-target scope
    (None = Admin/all); contributors outside it are never returned.
    ``target_id`` optionally narrows to one target ('any' = every
    target in scope). Shadow (monitor-mode) points are reported
    separately and never count toward the alerting score."""
    cfg = cfg or resolve_config()
    now = now or datetime.now(timezone.utc)
    base = {
        'entity_type': entity_type, 'entity_key': entity_key,
        'score': 0.0, 'shadow_score': 0.0, 'techniques_24h': [],
        'contributors': [], 'shadow_contributors': [],
        'threshold': cfg['threshold'],
        'techniques_threshold': cfg['techniques_24h'],
        'half_life_hours': cfg['half_life_hours'],
        'window_days': cfg['window_days'],
    }
    if entity_type not in ENTITY_TYPES or not entity_key \
            or not _table_exists(conn):
        return base
    since = now - timedelta(days=cfg['window_days'])
    rows = _fetch_rows(conn, scope, entity_type, entity_key,
                       target_id=target_id, since=since)
    base.update(_summarise(rows, now, cfg))
    return base


def top_risky_entities(conn, scope, limit: int = 10,
                       now: Optional[datetime] = None,
                       cfg: Optional[dict] = None) -> list:
    """Overview leaderboard: entities ranked by decayed score
    (per target + entity, matching risk-incident identity), with
    the shadow score shown separately. Scoped like every other
    aggregate; empty scope yields an honest empty list."""
    cfg = cfg or resolve_config()
    now = now or datetime.now(timezone.utc)
    if not _table_exists(conn):
        return []
    since = now - timedelta(days=cfg['window_days'])
    rows = _fetch_rows(conn, scope, since=since)
    groups = {}
    for row in rows:
        key = (row['target_id'], row['entity_type'], row['entity_key'])
        groups.setdefault(key, []).append(row)
    out = []
    for (target_id, entity_type, entity_key), group in groups.items():
        summary = _summarise(group, now, cfg)
        if summary['score'] <= 0 and summary['shadow_score'] <= 0:
            continue
        out.append({
            'target_id': target_id,
            'target_name': group[0].get('target_name') or '',
            'entity_type': entity_type, 'entity_key': entity_key,
            'score': summary['score'],
            'shadow_score': summary['shadow_score'],
            'techniques_24h': summary['techniques_24h'],
            'technique_count_24h': len(summary['techniques_24h']),
            'contributor_count': len(summary['contributors']),
            'shadow_count': len(summary['shadow_contributors']),
            'last_seen': group[0]['ts'],
            'threshold': cfg['threshold'],
            'over_threshold': summary['score'] >= cfg['threshold'],
        })
    out.sort(key=lambda r: (-r['score'], -r['shadow_score'],
                            r['entity_type'], r['entity_key']))
    return out[:max(0, int(limit))]


# ---------------------------------------------------------------------
# Awarding points + opening/updating the risk incident
# ---------------------------------------------------------------------

def _explanation(title, entity_type, entity_key, points, shadow,
                 award, severity, risk_score, rule_weight,
                 severity_mult, entity_factor, criticality,
                 synthetic) -> dict:
    kind_en = 'shadow (monitor-mode) ' if shadow else ''
    return {
        'title': title, 'award': award, 'severity': severity,
        'risk_score': risk_score, 'rule_weight': rule_weight,
        'severity_multiplier': severity_mult,
        'entity_factor': entity_factor,
        'criticality_multiplier': criticality,
        'synthetic': bool(synthetic),
        'text': (f'"{title}" added {points} {kind_en}risk '
               f'points to {entity_type} {entity_key}. Points '
               'decay with a half-life, so recent warning signs '
               'count most; nothing was blocked.'),
    }


def award(conn, *, rule_id: str, title: str, severity: str,
          risk_score, mitre: str, target_id, username, source_ip,
          service, incident_id, shadow: bool, dedup_key: str,
          event_pk=None, synthetic=0, mode: str = 'creation',
          previous: Optional[dict] = None,
          now: Optional[datetime] = None,
          cfg: Optional[dict] = None,
          weights: Optional[dict] = None) -> dict:
    """Write risk points for one detection and, for enforce points,
    open/update the entity's risk incident when a threshold is
    crossed. Caller commits (same transaction as the incident).

    ``mode`` controls double-counting on deduped stories:
    ``creation`` awards full points; ``escalation_delta`` awards
    only the increase over the incident's previous severity/risk
    (minimum 1); plain dedup updates award nothing (the caller
    simply does not call this); ``monitor_creation`` awards full
    shadow points and ``monitor_repeat`` awards a quarter of the
    base per repeat, capped at twice the base per story.
    """
    result = {'awarded': [], 'risk_incident_id': None,
              'risk_incident_created': False}
    if rule_id == RISK_RULE_ID or not _table_exists(conn):
        return result  # risk incidents never award points (no loop)
    cfg = cfg or resolve_config()
    weights = weights or load_weights(cfg=cfg)
    now = now or datetime.now(timezone.utc)
    ts = now.isoformat(timespec='seconds')
    technique = primary_technique(mitre)
    entities = extract_entities(username, source_ip, service)
    for entity_type, entity_key in entities:
        crit = criticality_multiplier(conn, target_id, entity_type,
                                      entity_key, service=service)
        base = points_for(rule_id, severity, risk_score, entity_type,
                          weights, crit)
        if base <= 0:
            continue
        if mode == 'escalation_delta' and previous:
            prev_points = points_for(
                rule_id, previous.get('severity', severity),
                previous.get('risk_score', risk_score), entity_type,
                weights, crit)
            points = max(1, base - prev_points)
            if incident_id is not None:
                # Single-story cap across creation + escalation:
                # the story total for this entity stays below
                # the default threshold.
                already = conn.execute(
                    'SELECT COALESCE(SUM(points),0) total FROM '
                    'risk_events WHERE incident_id=? AND '
                    'entity_type=? AND entity_key=? AND shadow=0',
                    (incident_id, entity_type,
                     entity_key)).fetchone()['total']
                points = min(points, max(
                    0, MAX_SINGLE_STORY_POINTS - int(already or 0)))
                if points <= 0:
                    continue
        elif mode == 'monitor_repeat':
            row = conn.execute(
                'SELECT COALESCE(SUM(points),0) total FROM '
                'risk_events WHERE dedup_key=? AND shadow=1 AND '
                'entity_type=? AND entity_key=? AND '
                'target_id IS ?',
                (dedup_key, entity_type, entity_key,
                 target_id)).fetchone() \
                if target_id is None else conn.execute(
                'SELECT COALESCE(SUM(points),0) total FROM '
                'risk_events WHERE dedup_key=? AND shadow=1 AND '
                'entity_type=? AND entity_key=? AND target_id=?',
                (dedup_key, entity_type, entity_key,
                 target_id)).fetchone()
            already = row['total'] if row else 0
            cap = min(2 * base, MAX_SINGLE_STORY_POINTS)
            if already >= cap:
                continue
            points = min(max(1, int(round(base * 0.25))),
                         cap - already)
        else:  # creation / monitor_creation
            points = base
        explanation = _explanation(
            title, entity_type, entity_key, points, shadow, mode,
            severity, risk_score,
            weights['rule_weights'].get(rule_id,
                                        weights['default_weight']),
            weights['severity_multipliers'].get(severity, 1.0),
            weights['entity_factors'].get(entity_type, 1.0),
            crit, synthetic)
        cur = conn.execute(
            'INSERT INTO risk_events(target_id,entity_type,entity_key,'
            'rule_id,points,mitre,ts,incident_id,explanation_json,'
            'shadow,dedup_key) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
            (target_id, entity_type, entity_key, rule_id, points,
             technique, ts, incident_id, json.dumps(explanation),
             1 if shadow else 0, dedup_key))
        result['awarded'].append({
            'id': cur.lastrowid, 'entity_type': entity_type,
            'entity_key': entity_key, 'points': points,
            'shadow': bool(shadow)})
    if shadow:
        return result  # shadow points never open incidents
    for entity_type, entity_key in entities:
        incident_id_out, created = _maybe_open_risk_incident(
            conn, target_id, entity_type, entity_key, now, cfg,
            event_pk, synthetic)
        if incident_id_out is not None:
            result['risk_incident_id'] = incident_id_out
            result['risk_incident_created'] = created
    return result


def _risk_severity(score: float, technique_count: int,
                   cfg: dict) -> str:
    if score >= 1.5 * cfg['threshold']:
        return 'critical'
    if score >= cfg['threshold'] or (
            cfg['techniques_24h'] and
            technique_count >= cfg['techniques_24h'] + 2):
        return 'high'
    return 'medium'  # technique-diversity trigger only


def _maybe_open_risk_incident(conn, target_id, entity_type,
                              entity_key, now, cfg, event_pk,
                              synthetic):
    """Open/update the one open risk incident for entity+target
    when the decayed score or technique diversity crosses. Shadow
    points are excluded by construction (score/techniques here are
    computed from enforce rows only). Returns (id, created)."""
    summary = entity_risk(conn, None, entity_type, entity_key,
                          now=now, cfg=cfg, target_id=target_id)
    score = summary['score']
    techniques = summary['techniques_24h']
    # Technique diversity is an actor signal (one user/IP using
    # several attacker techniques). A service aggregates many
    # actors, where varied techniques are expected, so services
    # alert on score only.
    technique_trigger = (
        entity_type in ('user', 'ip') and cfg['techniques_24h'] > 0
        and len(techniques) >= cfg['techniques_24h'])
    if score < cfg['threshold'] and not technique_trigger:
        return None, False
    severity = _risk_severity(score, len(techniques), cfg)
    risk_value = max(1, min(100, int(round(score))))
    contributors = summary['contributors'][:5]
    lines = [
        f"Risk-Based Alerting: {entity_type} {entity_key} "
        f"accumulated {score:g} decayed risk points "
        f"(threshold {cfg['threshold']:g}, half-life "
        f"{cfg['half_life_hours']:g}h, window "
        f"{cfg['window_days']:g} days) with "
        f"{len(techniques)} distinct MITRE technique(s) in 24h"
        + (f" ({', '.join(techniques)})" if techniques else '')
        + '. Many small warning signs for one entity can mean a '
          'slow attack that no single rule would catch. Shadow '
          '(monitor-mode) points never count toward this. '
          'Nothing was blocked; an analyst decides.',
    ]
    for item in contributors:
        lines.append(
            f"Contributor: {item['title']} ({item['rule_id']}) "
            f"+{item['points']} points, decayed to "
            f"{item['decayed']:g}, at {item['ts']}"
            + (f", MITRE {item['mitre']}" if item['mitre'] else '')
            + (f", incident INC-{item['incident_id']}"
               if item['incident_id'] else ''))
    mitre = ', '.join(techniques)
    username = entity_key if entity_type == 'user' else ''
    source_ip = entity_key if entity_type == 'ip' else ''
    service = entity_key if entity_type == 'service' else ''
    all_synthetic = bool(contributors) and all(
        item['explanation'].get('synthetic')
        for item in summary['contributors'])
    ts = now.isoformat(timespec='seconds')
    target_clause = ('target_id IS NULL' if target_id is None
                     else 'target_id=?')
    target_params = [] if target_id is None else [target_id]
    existing = conn.execute(
        f"SELECT * FROM incidents WHERE method=? AND {target_clause} "
        'AND username=? AND source_ip=? AND service=? AND '
        f"{cases.status_sql()} IN "
        "('NEW','ACKNOWLEDGED','INVESTIGATING') "
        'ORDER BY id DESC LIMIT 1',
        [RISK_RULE_ID] + target_params
        + [username, source_ip, service]).fetchone()
    if existing is not None:
        new_severity = severity
        if SEVERITY_RANK.get(existing['severity'], 0) > \
                SEVERITY_RANK.get(severity, 0):
            new_severity = existing['severity']  # never downgrade
        conn.execute(
            'UPDATE incidents SET last_seen=?, severity=?, '
            'risk_score=MAX(risk_score,?), reasons=?, mitre=? '
            'WHERE id=?',
            (ts, new_severity, risk_value, json.dumps(lines), mitre,
             existing['id']))
        if event_pk:
            conn.execute(
                'INSERT OR IGNORE INTO incident_events VALUES(?,?)',
                (existing['id'], event_pk))
        if SEVERITY_RANK.get(new_severity, 0) > SEVERITY_RANK.get(
                existing['severity'], 0):
            _notify_risk_incident(conn, existing['id'],
                                  'severity_escalated')
        return existing['id'], False
    generation = conn.execute(
        f"SELECT COUNT(*) n FROM incidents WHERE method=? AND "
        f'{target_clause} AND username=? AND source_ip=? AND '
        'service=?',
        [RISK_RULE_ID] + target_params
        + [username, source_ip, service]).fetchone()['n'] + 1
    dedup_key = hashlib.sha256(
        f'risk|{target_id}|{entity_type}|{entity_key}|{generation}'
        .encode()).hexdigest()
    case_fields = cases.creation_fields(
        conn, severity=severity, title=RISK_TITLE, service=service,
        username=username, source_ip=source_ip, event_pk=event_pk,
        detected_at=now)
    cur = conn.execute(
        'INSERT INTO incidents(dedup_key,target_id,title,severity,'
        'risk_score,reasons,mitre,method,username,source_ip,'
        'first_seen,last_seen,synthetic,category,service,priority,'
        'first_evidence_at,detected_at,sla_ack_due,'
        'sla_resolve_due,evidence_snapshot,rule_id,status,'
        'grouping_explanation,owasp_state) '
        'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        (dedup_key, target_id, RISK_TITLE, severity, risk_value,
         json.dumps(lines), mitre, RISK_RULE_ID, username, source_ip,
         ts, ts, 1 if all_synthetic else 0, '', service,
         case_fields['priority'], case_fields['first_evidence_at'],
         case_fields['detected_at'], case_fields['sla_ack_due'],
         case_fields['sla_resolve_due'],
         case_fields['evidence_snapshot'], RISK_RULE_ID, 'NEW',
         'Grouped by entity + target: one open risk incident '
         'per entity; repeats update it while it is active, '
         'and a crossing after closure opens a fresh '
         'generation.', 'suspicious'))
    incident_id = cur.lastrowid
    if event_pk:
        conn.execute('INSERT OR IGNORE INTO incident_events '
                     'VALUES(?,?)', (incident_id, event_pk))
    _notify_risk_incident(conn, incident_id, 'incident_created')
    return incident_id, True


def _notify_risk_incident(conn, incident_id: int,
                          event_kind: str) -> None:
    """Phase 3 outbox, same transaction; a broken channel/config
    must never fail detection or ingest (audited + swallowed)."""
    try:
        notify.enqueue_incident(conn, incident_id, event_kind)
    except Exception as exc:
        try:
            audit(conn, 'system', 'notification_enqueue_failed',
                  f'incident={incident_id} '
                  f'error={type(exc).__name__}')
        except Exception:
            pass


def entity_for_risk_incident(incident) -> Optional[tuple]:
    """(entity_type, entity_key) a risk incident is about, from the
    one identity field it carries; None for other incidents."""
    try:
        if incident['method'] != RISK_RULE_ID:
            return None
        if incident['username']:
            return 'user', incident['username']
        if incident['source_ip']:
            return 'ip', incident['source_ip']
        if incident['service']:
            return 'service', incident['service']
    except (IndexError, KeyError, TypeError):
        return None
    return None


def incident_risk_detail(conn, scope, incident,
                         now: Optional[datetime] = None,
                         cfg: Optional[dict] = None) -> Optional[dict]:
    """Contributors for a risk incident's detail page, restricted
    to the viewer's scope and the incident's target."""
    entity = entity_for_risk_incident(incident)
    if entity is None:
        return None
    return entity_risk(conn, scope, entity[0], entity[1], now=now,
                       cfg=cfg, target_id=incident['target_id'])
