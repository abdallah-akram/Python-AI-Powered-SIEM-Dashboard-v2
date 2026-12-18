"""Detection-quality, data-quality and posture analytics (v4 Phase 4).

Honesty rules, enforced here rather than in templates:

- Precision / recall / F1 are NEVER computed: there is no ground
  truth for events that produced no incident, so missed detections
  are unknown. What is shown is analyst verdicts on incidents that
  did fire (confirmed / false positive / benign true positive /
  undecided) and, per rule, the decided false-positive share with a
  minimum sample (see phase10.rule_quality).
- Ingest-quality counters start when this phase is deployed. They
  are additive rows in ``ingest_quality_counters``; history before
  deployment is absent and is labelled as such, never backfilled
  with invented numbers. The legacy global counters
  (dropped/parse/ingested) remain Admin-only and unsplit.
- Scores are triage rankings with documented formulas, never
  probabilities. Insufficient telemetry yields an explicit
  "Insufficient Security Visibility" posture with no numeric
  posture score, so blindness can never read as safety.

Scope: ``None`` = Admin (all targets, including unattributed
target_id 0 rows); a frozenset restricts to those targets and
excludes unattributed rows, which cannot be attributed to a source
the viewer may see.
"""
import re
import sqlite3
from datetime import datetime, timedelta, timezone

from . import phase10, scope as scopemod
from .db import now_iso

# Counter kinds recorded at ingest. ``detail`` splits a kind by
# reason/field (bounded, sanitized by the caller).
QUALITY_KINDS = (
    'accepted', 'duplicate', 'missing_field', 'parse_error',
    'invalid_timestamp', 'unknown_event_type', 'late_arriving',
    'future_timestamp', 'dropped_rate_limit', 'dropped_too_large',
    'dropped_auth',
)
_KIND_LABELS = {
    'accepted': 'Accepted events',
    'duplicate': 'Duplicate deliveries (same event_id, ignored)',
    'missing_field': 'Missing fields on received events',
    'parse_error': 'Parse / validation errors (split by reason)',
    'invalid_timestamp': 'Invalid event timestamps',
    'unknown_event_type': 'Unknown event types (rejected)',
    'late_arriving': 'Late-arriving events (event time > 5 min '
                     'before receipt)',
    'future_timestamp': 'Future event timestamps (sender clock '
                        'ahead by > 5 min)',
    'dropped_rate_limit': 'Dropped: ingest rate limit (429)',
    'dropped_too_large': 'Dropped: body too large (413, '
                         'unattributed)',
    'dropped_auth': 'Dropped: authentication / anti-replay '
                    'rejections (unattributed)',
}
_DETAIL_RE = re.compile(r'[^A-Za-z0-9_.:-]+')


def sanitize_detail(detail) -> str:
    """Bounded, safe counter detail (reason/field/event-type)."""
    text = _DETAIL_RE.sub('_', str(detail or ''))[:64].strip('_')
    return text


def record(conn, target_id, kind, detail=''):
    """One additive ingest-quality counter increment.

    Same transaction as the ingest outcome it describes. Raises
    only on programming errors (unknown kind); callers at ingest
    wrap this so a counter failure can never break ingest.
    """
    if kind not in QUALITY_KINDS:
        raise ValueError(f'unknown quality kind {kind!r}')
    ts = now_iso()
    conn.execute(
        'INSERT INTO ingest_quality_counters'
        '(target_id,kind,detail,count,first_seen,last_seen) '
        'VALUES(?,?,?,?,?,?) '
        'ON CONFLICT(target_id,kind,detail) DO UPDATE SET '
        'count=count+1, last_seen=excluded.last_seen',
        (int(target_id or 0), kind, sanitize_detail(detail), 1,
         ts, ts))


def record_many(conn, target_id, items):
    """Record several (kind, detail) outcomes for one request."""
    for kind, detail in items:
        record(conn, target_id, kind, detail)


def _scope_clause(scope, column='target_id'):
    """Scope clause for counter rows (target_id 0 = unattributed,
    Admin-only by construction: a scoped set never contains 0).
    Self-test target counters never enter quality totals."""
    clause, params = scopemod.clause(column, scope)
    clause += (f' AND {column} NOT IN '
               '(SELECT id FROM targets WHERE is_selftest=1)')
    return clause, params


def data_quality(conn, scope) -> dict:
    """Ingest data-quality dashboard data inside ``scope``.

    Per-kind totals split by detail, per-source (target) rows, and
    the honest counters-since stamp. Legacy global counters are
    included for Admins only (they cannot be split per target).
    """
    clause, params = _scope_clause(scope)
    try:
        rows = [dict(r) for r in conn.execute(
            'SELECT kind, detail, SUM(count) n, MIN(first_seen) '
            'first_seen, MAX(last_seen) last_seen '
            f'FROM ingest_quality_counters WHERE {clause} '
            'GROUP BY kind, detail ORDER BY kind, n DESC', params)]
        since = conn.execute(
            'SELECT MIN(first_seen) m FROM '
            f'ingest_quality_counters WHERE {clause}',
            params).fetchone()['m']
    except sqlite3.OperationalError:
        rows, since = [], None
    by_kind = {}
    for row in rows:
        entry = by_kind.setdefault(row['kind'], {
            'kind': row['kind'],
            'label': _KIND_LABELS.get(row['kind'], row['kind']),
            'total': 0, 'details': []})
        entry['total'] += row['n'] or 0
        entry['details'].append({
            'detail': row['detail'] or '(none)', 'n': row['n'] or 0,
            'last_seen': row['last_seen']})
    kinds = [by_kind.get(kind, {
        'kind': kind, 'label': _KIND_LABELS[kind], 'total': 0,
        'details': []}) for kind in QUALITY_KINDS]
    # Per-source ingestion health: one row per target in scope
    # (plus the unattributed bucket for Admins), with the stored
    # event count/last event from the events table itself.
    t_clause, t_params = scopemod.clause('t.id', scope)
    sources = []
    try:
        target_rows = conn.execute(
            'SELECT t.id, t.name, t.revoked, t.last_used_at, '
            '(SELECT COUNT(*) FROM events e WHERE e.target_id=t.id) '
            'stored_events, '
            '(SELECT MAX(received_at) FROM events e '
            'WHERE e.target_id=t.id) last_event '
            f'FROM targets t WHERE {t_clause} '
            'AND COALESCE(t.is_selftest,0)=0 ORDER BY t.name',
            t_params).fetchall()
        counter_rows = conn.execute(
            'SELECT target_id, kind, SUM(count) n FROM '
            f'ingest_quality_counters WHERE {clause} '
            'GROUP BY target_id, kind', params).fetchall()
    except sqlite3.OperationalError:
        target_rows, counter_rows = [], []
    per_target = {}
    for row in counter_rows:
        per_target.setdefault(row['target_id'], {})[row['kind']] = \
            row['n'] or 0
    for target in target_rows:
        counts = per_target.get(target['id'], {})
        sources.append({
            'target_id': target['id'], 'name': target['name'],
            'revoked': bool(target['revoked']),
            'stored_events': target['stored_events'] or 0,
            'last_event': target['last_event'],
            'counts': {kind: counts.get(kind, 0)
                       for kind in QUALITY_KINDS},
            'problems': sum(counts.get(kind, 0) for kind in
                            QUALITY_KINDS if kind != 'accepted'),
        })
    if scope is None and per_target.get(0):
        counts = per_target[0]
        sources.append({
            'target_id': 0,
            'name': 'Unattributed (rejected before a target could '
                    'be authenticated)',
            'revoked': False, 'stored_events': 0, 'last_event': None,
            'counts': {kind: counts.get(kind, 0)
                       for kind in QUALITY_KINDS},
            'problems': sum(counts.get(kind, 0) for kind in
                            QUALITY_KINDS if kind != 'accepted'),
        })
    legacy = None
    if scope is None:
        try:
            legacy = {r['name']: r['value'] for r in conn.execute(
                'SELECT name, value FROM counters')}
        except sqlite3.OperationalError:
            legacy = None
    return {
        'kinds': kinds, 'sources': sources,
        'counters_since': since,
        'history_note': (
            'Per-reason counters start at this deployment'
            + (f' (first recorded {since} UTC)' if since else
               ' (nothing recorded yet)')
            + '. Earlier history was not recorded per reason and '
              'is not reconstructed; the legacy global counters '
              'below are the only pre-existing totals.'),
        'legacy_counters': legacy,
        'scope_admin': scope is None,
    }


def detection_quality(conn, scope, now=None) -> dict:
    """Detection-quality dashboard data inside ``scope``.

    Totals and verdicts from incidents, per-rule activity by
    rule_id (phase10.rule_quality), detection latency (first
    evidence to detection), duplicate deliveries from the ingest
    counters, and a 14-day trend. Precision/recall/F1 are reported
    as unavailable: no ground truth exists for missed detections.
    """
    now = now or datetime.now(timezone.utc)
    clause, params = scopemod.clause('target_id', scope)
    base = (f'WHERE {clause} AND COALESCE(target_id,-1) NOT IN '
            '(SELECT id FROM targets WHERE is_selftest=1)')
    totals = {'incidents': 0, 'confirmed': 0, 'false_positive': 0,
              'benign_true_positive': 0, 'undecided': 0,
              'synthetic': 0}
    latency = {'n': 0, 'mean_seconds': None, 'max_seconds': None}
    trend = []
    try:
        row = conn.execute(
            'SELECT COUNT(*) n, SUM(synthetic) synthetic, '
            "SUM(resolution_classification="
            "'confirmed_security_incident' OR "
            "(COALESCE(resolution_classification,'')='' AND "
            "disposition='CONTAINED')) confirmed, "
            "SUM(resolution_classification='false_positive' OR "
            "(COALESCE(resolution_classification,'')='' AND "
            "disposition='FALSE_POSITIVE')) false_positive, "
            "SUM(resolution_classification="
            "'benign_true_positive') benign "
            f'FROM incidents {base}', params).fetchone()
        totals['incidents'] = row['n'] or 0
        totals['synthetic'] = row['synthetic'] or 0
        totals['confirmed'] = row['confirmed'] or 0
        totals['false_positive'] = row['false_positive'] or 0
        totals['benign_true_positive'] = row['benign'] or 0
        totals['undecided'] = max(
            0, totals['incidents'] - totals['confirmed']
            - totals['false_positive']
            - totals['benign_true_positive'])
        # Detection latency: first evidence (earliest linked event
        # receipt, else the stored first_evidence_at) to detection
        # (detected_at, else first_seen). Negative values (sender
        # clock ahead) are excluded and counted separately in the
        # note via n vs incidents.
        lat = conn.execute(
            'SELECT COUNT(*) n, AVG(diff) mean_s, MAX(diff) max_s '
            'FROM (SELECT (julianday(COALESCE(detected_at,'
            'first_seen)) - julianday(COALESCE(first_evidence_at,'
            '(SELECT MIN(e.received_at) FROM incident_events ie '
            'JOIN events e ON e.id=ie.event_id '
            'WHERE ie.incident_id=incidents.id)))) * 86400 diff '
            f'FROM incidents {base}) WHERE diff IS NOT NULL '
            'AND diff >= 0', params).fetchone()
        latency = {
            'n': lat['n'] or 0,
            'mean_seconds': (round(lat['mean_s'], 1)
                             if lat['mean_s'] is not None else None),
            'max_seconds': (round(lat['max_s'], 1)
                            if lat['max_s'] is not None else None),
        }
        since = (now - timedelta(days=13)).date().isoformat()
        by_day = {r['day']: dict(r) for r in conn.execute(
            'SELECT date(first_seen) day, COUNT(*) n, '
            "SUM(resolution_classification="
            "'confirmed_security_incident') confirmed, "
            "SUM(resolution_classification='false_positive') "
            'false_positive '
            f'FROM incidents {base} AND date(first_seen)>=? '
            'GROUP BY day', params + [since])}
        for offset in range(13, -1, -1):
            day = (now - timedelta(days=offset)).date().isoformat()
            entry = by_day.get(day, {})
            trend.append({
                'day': day, 'incidents': entry.get('n') or 0,
                'confirmed': entry.get('confirmed') or 0,
                'false_positive': entry.get('false_positive') or 0})
    except sqlite3.OperationalError:
        pass
    duplicates = None
    c_clause, c_params = _scope_clause(scope)
    try:
        duplicates = conn.execute(
            'SELECT COALESCE(SUM(count),0) n FROM '
            f'ingest_quality_counters WHERE {c_clause} '
            "AND kind='duplicate'", c_params).fetchone()['n']
    except sqlite3.OperationalError:
        duplicates = None
    rules = phase10.rule_quality(conn, scope=scope) \
        if phase10.config()['rule_stats_enabled'] else []
    return {
        'totals': totals, 'latency': latency, 'trend': trend,
        'rules': rules, 'duplicate_deliveries': duplicates,
        'precision_recall': {
            'available': False,
            'note': 'Precision, recall and F1 are unavailable: '
                    'there is no ground-truth labelling of all '
                    'events, and detections that never fired '
                    'cannot be counted. Verdict counts above '
                    'cover only incidents that did fire and were '
                    'classified by an analyst.'},
        'scope_admin': scope is None,
    }


# ---------------------------------------------------------------------
# Documented scores (Incident Risk / Visibility / Detection Health /
# Overall Posture). Formulas are the contract; docs/ANALYTICS.md and
# the UI repeat them verbatim.
# ---------------------------------------------------------------------

def visibility_score(targets, connected, last_age_s):
    """0-100 Security Visibility score, or 0 when blind.

    Formula: round(100 * (0.7 * connected/targets
    + 0.3 * recency)), recency = 1.0 when the newest event is
    <= 2 minutes old, 0.5 when <= 15 minutes, else 0. No targets
    or no event ever: 0 (and the state is insufficient, so the
    posture score is withheld entirely)."""
    if not targets or last_age_s is None:
        return 0
    recency = 1.0 if last_age_s <= 120 else \
        0.5 if last_age_s <= 900 else 0.0
    return round(100 * (0.7 * connected / targets + 0.3 * recency))


def detection_health_score(rules_total, enforce_with_telemetry,
                           monitor_with_telemetry, ai_error=False):
    """0-100 Detection Health score.

    Formula: round(100 * (enabled rules with telemetry
    + 0.5 * monitor rules with telemetry) / total rules).
    Disabled and blind (Insufficient Telemetry) rules earn
    nothing. A refused AI artifact caps the score at 50: a
    detector the operator believes is running is not."""
    if not rules_total:
        return 0
    score = round(100 * (enforce_with_telemetry
                         + 0.5 * monitor_with_telemetry)
                  / rules_total)
    if ai_error:
        score = min(score, 50)
    return max(0, min(100, score))


def overall_posture(incident_risk, visibility_state,
                    visibility, detection_health):
    """Overall Posture from the three separate signals.

    Formula (higher is better, not a probability):
    round(0.5 * (100 - incident_risk) + 0.3 * visibility
    + 0.2 * detection_health). When visibility is insufficient
    the score is withheld (None) and the label is the explicit
    Insufficient Security Visibility state: missing telemetry
    must never produce a secure-looking number."""
    formula = ('round(0.5 x (100 - incident risk) + 0.3 x '
               'security visibility + 0.2 x detection health)')
    if visibility_state == 'insufficient':
        return {'score': None,
                'label': 'Insufficient Security Visibility',
                'state': 'insufficient', 'formula': formula,
                'detail': 'Posture is not scored while telemetry '
                          'is missing or stale: a number here '
                          'would look like safety and would be '
                          'invented.'}
    score = round(0.5 * (100 - incident_risk)
                  + 0.3 * visibility + 0.2 * detection_health)
    if visibility_state == 'partial':
        label = 'Partial Security Visibility'
        state = 'partial'
    elif score >= 80:
        label, state = 'Posture: good', 'good'
    elif score >= 60:
        label, state = 'Posture: fair', 'fair'
    elif score >= 40:
        label, state = 'Posture: weak', 'weak'
    else:
        label, state = 'Posture: poor', 'poor'
    return {'score': score, 'label': label, 'state': state,
            'formula': formula,
            'detail': 'Higher is better. A triage ranking from '
                      'the three documented signals, not a '
                      'probability of compromise.'}


def flood_baseline(conn, scope, now=None):
    """Adaptive flood baseline from stored HTTP events.

    Baseline = mean HTTP events/minute over the last 24 hours
    excluding the most recent 5 minutes (so a flood in progress
    does not raise its own baseline), over the minutes actually
    observed. Adaptive threshold = max(fixed floor,
    ceil(3 x baseline)). With under 60 observed minutes the
    baseline is unavailable and only the fixed, env-configurable
    threshold applies. The detection rule itself keeps its fixed
    env thresholds; this baseline drives the panel state and is
    labelled as such."""
    from . import detection
    now = now or datetime.now(timezone.utc)
    clause, params = scopemod.clause('target_id', scope)
    clause += (' AND COALESCE(target_id,-1) NOT IN '
               '(SELECT id FROM targets WHERE is_selftest=1)')
    start = (now - timedelta(hours=24)).isoformat(timespec='seconds')
    end = (now - timedelta(minutes=5)).isoformat(timespec='seconds')
    baseline = None
    observed_minutes = 0
    try:
        row = conn.execute(
            'SELECT COUNT(*) n, MIN(received_at) first_seen, '
            'MAX(received_at) last_seen FROM events '
            f"WHERE {clause} AND received_at>=? AND received_at<? "
            "AND event_type IN ('http_request','page_view')",
            params + [start, end]).fetchone()
    except sqlite3.OperationalError:
        row = None
    if row and row['n']:
        first = _parse(row['first_seen'])
        last = _parse(row['last_seen'])
        if first and last:
            observed_minutes = max(
                1, int((last - first).total_seconds() // 60) + 1)
            if observed_minutes >= 60:
                baseline = round(row['n'] / observed_minutes, 2)
    fixed = detection.FLOOD_TARGET_PER_MIN
    adaptive = fixed
    if baseline is not None:
        adaptive = max(fixed, int(-(-3 * baseline // 1)))
    return {
        'baseline_per_min': baseline,
        'observed_minutes': observed_minutes,
        'fixed_threshold': fixed,
        'adaptive_threshold': adaptive,
        'note': ('Adaptive panel threshold = max(fixed '
                 'SIEM_FLOOD_TARGET_PER_MIN floor, 3 x the '
                 '24h baseline excluding the last 5 minutes). '
                 'The flood detection rule keeps its fixed '
                 'env-configurable thresholds.'
                 if baseline is not None else
                 'Baseline unavailable (under 60 observed '
                 'minutes of HTTP telemetry in 24h): fixed '
                 'env-configurable thresholds only.'),
    }


def _parse(value):
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
