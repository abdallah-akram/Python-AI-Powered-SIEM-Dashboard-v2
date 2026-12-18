"""Production model training (v3 Phase 1) — no LAB_MODE required.

Trains the Isolation Forest AI detector (and, in parallel, the
statistical baseline detector) from live stored events. Guardrails,
all enforced here so the web page and the CLI behave identically:

- The operator must explicitly confirm the baseline-poisoning
  warning: training during an attack teaches the model that attack
  traffic is normal.
- Minimum event count (SIEM_TRAIN_MIN_EVENTS, default 2000) and
  minimum time span (SIEM_TRAIN_MIN_SPAN_DAYS, default 7) over the
  chosen window (default last 14 days); training refuses with a
  clear message otherwise.
- Events tied to active incidents (NEW/ACKNOWLEDGED/
  INVESTIGATING) or confirmed security incidents are excluded;
  false-positive and benign-true-positive verdicts release their
  events back into the baseline. Synthetic fixture events are
  never used: production baselines come from live data only.
- Only feature columns are selected; label-like fields (synthetic
  flag, evidence, incident outcomes) never reach the trainers, which
  apply their own feature rules on top (see ai_anomaly.EXCLUDED_FIELDS).
- Artifacts keep the existing SHA-256 verification; a tampered
  artifact is refused at load time, never silently used.
- Every run (and every refusal) writes an audit entry; successful
  runs also write a training_runs metadata row.
- Gate floors (v4 Phase 4): environment/config values can lower
  the defaults (2000 events / 7 days) only to an absolute floor
  (100 events / 1 day). Below-default gates are a loud warning in
  the UI and in every training audit entry, never silent.
- Lab artifacts are separate files with origin='lab' and can
  never overwrite the production artifact. Promotion of a lab
  artifact is explicit (Admin + step-up in the UI) and validated:
  it refuses unless the recorded dataset validation proves the
  production gates (live-only, no synthetic, no incident-tied
  events, count and span at/above the effective gates).

Nothing here blocks anything; training only changes what future
events are flagged for an analyst.
"""
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import ai_anomaly, anomaly
from .db import audit, now_iso

DEFAULT_WINDOW_DAYS = 14
MAX_WINDOW_DAYS = 365

# Feature columns only — deliberately no synthetic/evidence/labels.
_AI_COLUMNS = (
    'id', 'event_id', 'target_id', 'ts', 'received_at', 'username',
    'source_ip', 'event_type', 'outcome', 'service', 'http_status',
    'bytes_out', 'duration_ms', 'rows_returned', 'metric_value',
    'web_category', 'web_confidence',
)
_STAT_COLUMNS = (
    'id', 'event_id', 'target_id', 'ts', 'received_at', 'username',
    'source_ip', 'event_type', 'service',
)


class TrainingRefused(ValueError):
    """Training refused by a guardrail; message is operator-facing."""


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


DEFAULT_MIN_EVENTS = 2000
DEFAULT_MIN_SPAN_DAYS = 7
# Absolute floors: env/config cannot lower production training
# gates below these, even in lab mode. 100 events is the smallest
# baseline where a 98th-percentile threshold is not pure noise;
# 1 day is the smallest span covering a daily cycle.
FLOOR_MIN_EVENTS = 100
FLOOR_MIN_SPAN_DAYS = 1


def min_events() -> int:
    return max(FLOOR_MIN_EVENTS,
               _env_int('SIEM_TRAIN_MIN_EVENTS', DEFAULT_MIN_EVENTS))


def min_span_days() -> int:
    return max(FLOOR_MIN_SPAN_DAYS,
               _env_int('SIEM_TRAIN_MIN_SPAN_DAYS',
                        DEFAULT_MIN_SPAN_DAYS))


def effective_gates(min_count=None, min_span=None) -> dict:
    """Effective gates with floor enforcement + lowered warning.

    Explicit caller values (app config / CLI env) are floored the
    same way as environment values: there is no path that trains
    production below the floor."""
    events = min_events() if min_count is None else max(
        FLOOR_MIN_EVENTS, int(min_count))
    span = min_span_days() if min_span is None else max(
        FLOOR_MIN_SPAN_DAYS, int(min_span))
    lowered = (events < DEFAULT_MIN_EVENTS
               or span < DEFAULT_MIN_SPAN_DAYS)
    return {
        'min_events': events, 'min_span_days': span,
        'default_min_events': DEFAULT_MIN_EVENTS,
        'default_min_span_days': DEFAULT_MIN_SPAN_DAYS,
        'floor_min_events': FLOOR_MIN_EVENTS,
        'floor_min_span_days': FLOOR_MIN_SPAN_DAYS,
        'lowered': lowered,
        'warning': (
            f'WARNING: production training gates are lowered '
            f'below the defaults ({events} events / {span} '
            f'day(s) instead of {DEFAULT_MIN_EVENTS} / '
            f'{DEFAULT_MIN_SPAN_DAYS}). The floor is '
            f'{FLOOR_MIN_EVENTS} events / {FLOOR_MIN_SPAN_DAYS} '
            'day(s); gates cannot go below it. A model trained '
            'on a small baseline is weak evidence.'
            if lowered else ''),
    }


def validate_dataset(rows, *, synthetic_events=0,
                     incident_tied_events=0) -> dict:
    """Dataset validation summary recorded in the artifact and
    the training_runs row. Pure counts over the selected rows;
    no labels are invented."""
    stamps = [t for t in (_parse_ts(r.get('received_at')
                                   or r.get('ts'))
                          for r in rows) if t is not None]
    span_days = ((max(stamps) - min(stamps)).total_seconds() / 86400
                 if len(stamps) >= 2 else 0.0)
    def missing(field):
        return sum(1 for r in rows
                   if not str(r.get(field) or '').strip())
    return {
        'events': len(rows),
        'synthetic_events': int(synthetic_events or 0),
        'incident_tied_events': int(incident_tied_events or 0),
        'span_days': round(span_days, 2),
        'window_start': (min(stamps).isoformat(timespec='seconds')
                         if stamps else None),
        'window_end': (max(stamps).isoformat(timespec='seconds')
                       if stamps else None),
        'distinct_users': len({str(r.get('username') or '')
                               for r in rows} - {''}),
        'distinct_source_ips': len({str(r.get('source_ip') or '')
                                    for r in rows} - {''}),
        'distinct_event_types': len({str(r.get('event_type') or '')
                                     for r in rows} - {''}),
        'missing_username': missing('username'),
        'missing_source_ip': missing('source_ip'),
        'missing_event_type': missing('event_type'),
        'unparseable_timestamps': len(rows) - len(stamps),
    }


def _parse_ts(value) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def select_training_events(conn, columns, window_days: int,
                           target_id: Optional[int] = None,
                           now: Optional[datetime] = None) -> dict:
    """Live (non-synthetic) events in the window, minus events
    tied to active or confirmed incidents. Returns rows + honest
    counts."""
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=window_days)).isoformat(
        timespec='seconds')
    where = ['e.synthetic=0', 'e.received_at>=?']
    params: list = [cutoff]
    if target_id is not None:
        where.append('e.target_id=?')
        params.append(target_id)
    base = ' FROM events e WHERE ' + ' AND '.join(where)
    considered = conn.execute(
        'SELECT COUNT(*) n' + base, params).fetchone()['n']
    excluded = conn.execute(
        'SELECT COUNT(*) n' + base +
        ' AND EXISTS (SELECT 1 FROM incident_events ie '
        'JOIN incidents i ON i.id=ie.incident_id '
        'WHERE ie.event_id=e.id '
        "AND (COALESCE(NULLIF(i.status,''),'NEW') IN "
        "('NEW','ACKNOWLEDGED','INVESTIGATING') "
        "OR i.resolution_classification="
        "'confirmed_security_incident'))",
        params).fetchone()['n']
    rows = [dict(r) for r in conn.execute(
        'SELECT ' + ','.join('e.' + c for c in columns) + base +
        ' AND NOT EXISTS (SELECT 1 FROM incident_events ie '
        'JOIN incidents i ON i.id=ie.incident_id '
        'WHERE ie.event_id=e.id '
        "AND (COALESCE(NULLIF(i.status,''),'NEW') IN "
        "('NEW','ACKNOWLEDGED','INVESTIGATING') "
        "OR i.resolution_classification="
        "'confirmed_security_incident'))"
        ' ORDER BY e.received_at, e.id', params)]
    return {'rows': rows, 'considered': considered,
            'excluded': excluded, 'cutoff': cutoff}


def _prepare(conn, method: str, actor: str, columns,
             window_days: int, target_id: Optional[int],
             confirmed: bool, min_count: Optional[int],
             min_span: Optional[int]) -> dict:
    """Shared guardrails. Audits and raises TrainingRefused on any
    refusal; returns the selection dict on success."""
    def refuse(message: str):
        audit(conn, actor, f'{method}_training_refused', message)
        conn.commit()
        raise TrainingRefused(message)

    if not confirmed:
        refuse('Confirm the baseline-poisoning warning first: '
               'training during an attack teaches the model that '
               'attack traffic is normal.')
    if not isinstance(window_days, int) \
            or not 1 <= window_days <= MAX_WINDOW_DAYS:
        refuse(f'window must be 1-{MAX_WINDOW_DAYS} days')
    if target_id is not None and conn.execute(
            'SELECT 1 FROM targets WHERE id=?',
            (target_id,)).fetchone() is None:
        refuse(f'target {target_id} does not exist')
    selection = select_training_events(conn, columns, window_days,
                                       target_id)
    rows = selection['rows']
    gates = effective_gates(min_count, min_span)
    selection['gates'] = gates
    required = gates['min_events']
    if len(rows) < required:
        refuse(
            f'not enough live events to train safely: {len(rows)} '
            f'usable event(s) in the last {window_days} day(s) '
            f'({selection["considered"]} considered, '
            f'{selection["excluded"]} excluded as tied to open/'
            f'contained incidents, synthetic events never used); '
            f'at least {required} are required '
            f'(SIEM_TRAIN_MIN_EVENTS). Collect more live data or '
            'widen the window.')
    span_required = gates['min_span_days']
    stamps = [t for t in (_parse_ts(r.get('received_at'))
                          for r in rows) if t is not None]
    span_days = ((max(stamps) - min(stamps)).total_seconds() / 86400
                 if stamps else 0)
    if span_days < span_required:
        refuse(
            f'training events span only {span_days:.1f} day(s); at '
            f'least {span_required} day(s) are required '
            f'(SIEM_TRAIN_MIN_SPAN_DAYS) so the baseline covers '
            'normal weekly patterns, not one burst.')
    selection['span_days'] = round(span_days, 2)
    selection['validation'] = validate_dataset(
        rows, synthetic_events=0,
        incident_tied_events=selection['excluded'])
    # Excluded incident-tied events are NOT in the dataset; the
    # validation field promotion checks is the in-dataset count.
    selection['validation']['incident_tied_events'] = 0
    selection['validation']['excluded_incident_tied'] = \
        selection['excluded']
    if selection['validation']['unparseable_timestamps']:
        refuse('training dataset contains events with '
               'unparseable timestamps; refusing to train on '
               'data whose period cannot be proven')
    return selection


def _record_run(conn, method: str, actor: str, window_days: int,
                target_id: Optional[int], selection: dict,
                artifact: dict) -> dict:
    gates = selection.get('gates') or effective_gates()
    detail = (
        f"version={artifact.get('version')} "
        f"origin={artifact.get('origin', 'production')} "
        f"gates={gates['min_events']}events/"
        f"{gates['min_span_days']}days"
        f"{' LOWERED' if gates['lowered'] else ''} "
        f"events_used={len(selection['rows'])} "
        f"considered={selection['considered']} "
        f"excluded_open_contained={selection['excluded']} "
        f"window_days={window_days} target={target_id or 'all'} "
        f"window={artifact.get('window_start')}.."
        f"{artifact.get('window_end')} "
        f"threshold={artifact.get('threshold')} "
        f"sha256={str(artifact.get('sha256'))[:12]}")
    try:
        conn.execute(
            'INSERT INTO training_runs(method,actor,trained_at,'
            'window_days,window_start,window_end,target_id,'
            'events_considered,events_excluded,events_used,'
            'features,threshold,model_version,artifact_sha256,'
            'origin,contamination,validation_json) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (method, actor, artifact.get('trained_at') or now_iso(),
             window_days, artifact.get('window_start'),
             artifact.get('window_end'), target_id,
             selection['considered'], selection['excluded'],
             len(selection['rows']),
             json.dumps(artifact.get('features') or []),
             artifact.get('threshold'),
             artifact.get('version') or '',
             artifact.get('sha256') or '',
             artifact.get('origin') or 'production',
             artifact.get('contamination'),
             json.dumps(artifact.get('validation') or {})))
    except sqlite3.OperationalError:
        # Pre-Phase-4 database not migrated yet: record what the
        # old schema can hold rather than losing the run.
        conn.execute(
            'INSERT INTO training_runs(method,actor,trained_at,'
            'window_days,window_start,window_end,target_id,'
            'events_considered,events_excluded,events_used,'
            'features,threshold,model_version,artifact_sha256) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (method, actor, artifact.get('trained_at') or now_iso(),
             window_days, artifact.get('window_start'),
             artifact.get('window_end'), target_id,
             selection['considered'], selection['excluded'],
             len(selection['rows']),
             json.dumps(artifact.get('features') or []),
             artifact.get('threshold'),
             artifact.get('version') or '',
             artifact.get('sha256') or ''))
    audit(conn, actor, f'{method}_training', detail)
    conn.commit()
    return {
        'method': method, 'actor': actor,
        'trained_at': artifact.get('trained_at'),
        'window_days': window_days, 'target_id': target_id,
        'window_start': artifact.get('window_start'),
        'window_end': artifact.get('window_end'),
        'events_considered': selection['considered'],
        'events_excluded': selection['excluded'],
        'events_used': len(selection['rows']),
        'span_days': selection.get('span_days'),
        'features': artifact.get('features') or [],
        'threshold': artifact.get('threshold'),
        'model_version': artifact.get('version'),
        'origin': artifact.get('origin') or 'production',
        'contamination': artifact.get('contamination'),
        'artifact_sha256': artifact.get('sha256'),
        'validation': artifact.get('validation') or {},
        'gates': gates,
    }


def train_ai(conn, *, actor: str, model_path: str,
             window_days: int = DEFAULT_WINDOW_DAYS,
             target_id: Optional[int] = None, confirmed: bool = False,
             min_count: Optional[int] = None,
             min_span: Optional[int] = None) -> dict:
    """Train the Isolation Forest from live events. See module docs."""
    selection = _prepare(conn, 'ai', actor, _AI_COLUMNS, window_days,
                         target_id, confirmed, min_count, min_span)
    label = (f'last {window_days} days, live events'
             + (f', target {target_id}' if target_id else ', all targets')
             + ', open/contained-incident events excluded')
    try:
        artifact = ai_anomaly.train(
            selection['rows'], window_label=label,
            origin='production',
            validation=selection.get('validation'))
    except (ai_anomaly.SklearnMissing, ValueError) as exc:
        audit(conn, actor, 'ai_training_refused', str(exc))
        conn.commit()
        raise TrainingRefused(str(exc)) from exc
    ai_anomaly.save_model(artifact, model_path)
    return _record_run(conn, 'ai', actor, window_days, target_id,
                       selection, artifact)


def train_statistical(conn, *, actor: str, model_path: str,
                      window_days: int = DEFAULT_WINDOW_DAYS,
                      target_id: Optional[int] = None,
                      confirmed: bool = False,
                      min_count: Optional[int] = None,
                      min_span: Optional[int] = None) -> dict:
    """Train the statistical baseline from live events (parallel to
    train_ai; same guardrails)."""
    selection = _prepare(conn, 'statistical', actor, _STAT_COLUMNS,
                         window_days, target_id, confirmed, min_count,
                         min_span)
    label = (f'last {window_days} days, live events'
             + (f', target {target_id}' if target_id else ', all targets')
             + ', open/contained-incident events excluded')
    artifact = anomaly.train(
        selection['rows'], window_label=label,
        origin='production',
        validation=selection.get('validation'))
    anomaly.save_model(artifact, model_path)
    return _record_run(conn, 'statistical', actor, window_days,
                       target_id, selection, artifact)


def ai_status(model_path: str) -> tuple:
    """(status_dict_or_None, error_or_None). Honest not-trained and
    tampered states; metadata only, no unpickling."""
    try:
        return ai_anomaly.model_status(model_path), None
    except Exception as exc:  # tampered/corrupt: fail closed, say so
        return None, str(exc)


def statistical_status(model_path: str) -> tuple:
    """(status_dict_or_None, error_or_None) for the statistical
    artifact; hash verified by anomaly.load_model."""
    if not os.path.exists(model_path):
        return None, None
    try:
        model = anomaly.load_model(model_path)
    except Exception as exc:
        return None, str(exc)
    status = {k: model.get(k) for k in (
        'version', 'format_version', 'origin', 'method', 'features',
        'trained_at', 'training_window', 'training_events',
        'window_start', 'window_end', 'threshold',
        'threshold_basis', 'validation', 'baseline_shares',
        'promoted_at', 'promoted_by')}
    status['sha256'] = model.get('sha256')
    status.setdefault('format_version', anomaly.MODEL_VERSION)
    status.setdefault('origin', 'production')
    return status, None


def recent_runs(conn, limit: int = 10) -> list:
    try:
        return [dict(r) for r in conn.execute(
            'SELECT * FROM training_runs ORDER BY id DESC LIMIT ?',
            (limit,))]
    except sqlite3.OperationalError:
        return []


# ---------------------------------------------------------------------
# Lab -> production promotion (v4 Phase 4) and drift/staleness
# ---------------------------------------------------------------------

def lab_path_for(production_path: str) -> str:
    """Isolated lab artifact path beside the production artifact:
    ``<dir>/lab/<name>.lab<ext>``. Lab training writes only here;
    production inference reads only the production path."""
    directory = os.path.dirname(os.path.abspath(production_path))
    name, ext = os.path.splitext(os.path.basename(production_path))
    return os.path.join(directory, 'lab', f'{name}.lab{ext or ".json"}')


def promote_lab_model(conn, *, actor: str, kind: str,
                      lab_path: str, production_path: str,
                      confirmed: bool = False,
                      min_count=None, min_span=None) -> dict:
    """Explicit, validated promotion of a lab artifact.

    Refuses (audited) unless the artifact's recorded dataset
    validation proves the production gates: origin lab, zero
    synthetic events, zero incident-tied events in the dataset,
    event count and span at/above the effective (floored) gates,
    hash verified by the loader, features matching the current
    detector. On success the artifact is copied atomically to
    the production path with origin/promotion stamps and a fresh
    hash; the lab file is left in place. Nothing here is
    automatic and the rule's monitor/enforce state is untouched
    (promotion of the artifact is not promotion of the rule).
    """
    if kind not in ('ai', 'statistical'):
        raise TrainingRefused(f'unknown model kind {kind!r}')
    if os.path.abspath(lab_path) == os.path.abspath(production_path):
        raise TrainingRefused(
            'lab and production artifact paths are identical; '
            'refusing to promote in place')

    def refuse(message):
        audit(conn, actor, f'{kind}_model_promotion_refused', message)
        conn.commit()
        raise TrainingRefused(message)

    if not confirmed:
        refuse('Confirm the promotion warning first: the lab '
               'model will replace the production model and '
               'score live events.')
    if not os.path.exists(lab_path):
        refuse('no lab model artifact exists to promote')
    try:
        if kind == 'ai':
            artifact = ai_anomaly._read_verified(lab_path)
            expected_features = list(ai_anomaly.FEATURES)
        else:
            artifact = anomaly.load_model(lab_path)
            expected_features = list(anomaly.FEATURES)
    except Exception as exc:
        refuse(f'lab artifact refused: {exc}')
    gates = effective_gates(min_count, min_span)
    validation = artifact.get('validation') or {}
    problems = []
    if artifact.get('origin') != 'lab':
        problems.append('artifact origin is not lab')
    if list(artifact.get('features') or []) != expected_features:
        problems.append('feature list does not match the current '
                        'detector')
    if validation.get('synthetic_events'):
        problems.append(
            f"dataset contains {validation['synthetic_events']} "
            'synthetic event(s); production baselines are '
            'live-only')
    if validation.get('incident_tied_events'):
        problems.append(
            f"dataset contains "
            f"{validation['incident_tied_events']} event(s) tied "
            'to active/confirmed incidents')
    events_used = int(artifact.get('training_events') or 0)
    if events_used < gates['min_events']:
        problems.append(
            f'{events_used} training events is below the '
            f"production gate of {gates['min_events']}")
    span = float(validation.get('span_days') or 0)
    if span < gates['min_span_days']:
        problems.append(
            f'training span {span:g} day(s) is below the '
            f"production gate of {gates['min_span_days']} day(s)")
    if kind == 'ai':
        contamination = artifact.get('contamination')
        if contamination is None or not (
                ai_anomaly.CONTAMINATION_MIN <= float(contamination)
                <= ai_anomaly.CONTAMINATION_MAX):
            problems.append('contamination parameter missing or '
                            'out of bounds')
    if problems:
        refuse('lab model does not meet production gates: '
               + '; '.join(problems)
               + '. Train in production instead, or retrain the '
                 'lab model on a live, clean, long enough '
                 'baseline.')
    promoted = dict(artifact)
    promoted['origin'] = 'production'
    promoted['promoted_from'] = 'lab'
    promoted['promoted_by'] = actor
    promoted['promoted_at'] = now_iso()
    promoted['lab_artifact_sha256'] = artifact.get('sha256')
    promoted.pop('sha256', None)
    if kind == 'ai':
        promoted['sha256'] = ai_anomaly._hash(promoted)
        ai_anomaly.save_model(promoted, production_path)
    else:
        promoted['sha256'] = anomaly._hash(promoted)
        anomaly.save_model(promoted, production_path)
    selection = {
        'rows': [None] * events_used,
        'considered': events_used,
        'excluded': int(validation.get(
            'excluded_incident_tied') or 0),
        'span_days': span, 'gates': gates,
        'validation': validation,
    }
    result = _record_run(
        conn, kind, actor,
        max(1, int(round(span))) if span else 1, None,
        selection, promoted)
    audit(conn, actor, f'{kind}_model_promoted_from_lab',
          f"version={promoted.get('version')} "
          f"lab_sha256={str(artifact.get('sha256'))[:12]} "
          f"sha256={str(promoted.get('sha256'))[:12]}")
    conn.commit()
    result['promoted_from_lab'] = True
    return result


def model_health(conn, status, scope=None, now=None) -> dict:
    """Age, staleness and event-mix drift for a trained model.

    Drift = total variation distance (0..1) between the training
    event-type shares stored in the artifact and the last 7 days
    of live (non-synthetic, in-scope) event-type shares. It is
    an indicator of mix shift, not a quality score: unavailable
    when the artifact predates baseline shares or fewer than 100
    recent live events exist. Stale = trained more than
    SIEM_MODEL_STALE_DAYS (default 30) ago.
    """
    now = now or datetime.now(timezone.utc)
    health = {'available': bool(status), 'age_days': None,
              'stale': False, 'stale_after_days': 30,
              'drift': None, 'drift_label': 'unavailable',
              'drift_note': 'No trained model.'}
    if not status:
        return health
    try:
        health['stale_after_days'] = max(
            1, int(os.environ.get('SIEM_MODEL_STALE_DAYS', '30')))
    except ValueError:
        health['stale_after_days'] = 30
    trained_at = _parse_ts(status.get('trained_at'))
    if trained_at is not None:
        age = (now - trained_at).total_seconds() / 86400
        health['age_days'] = round(age, 1)
        health['stale'] = age > health['stale_after_days']
    baseline = (status.get('baseline_shares') or {}).get(
        'event_type') or {}
    if not baseline:
        health['drift_note'] = (
            'Drift unavailable: this artifact predates recorded '
            'baseline event-mix shares. Retrain to enable it.')
        return health
    from . import scope as scopemod
    clause, params = scopemod.clause('target_id', scope)
    cutoff = (now - timedelta(days=7)).isoformat(timespec='seconds')
    try:
        rows = conn.execute(
            'SELECT event_type, COUNT(*) n FROM events '
            f'WHERE {clause} AND synthetic=0 AND received_at>=? '
            'AND COALESCE(target_id,-1) NOT IN '
            '(SELECT id FROM targets WHERE is_selftest=1) '
            'GROUP BY event_type', params + [cutoff]).fetchall()
    except sqlite3.OperationalError:
        rows = []
    total = sum(r['n'] for r in rows)
    if total < 100:
        health['drift_note'] = (
            f'Drift unavailable: only {total} live events in '
            'the last 7 days in scope (100 needed for a stable '
            'event-mix comparison).')
        return health
    recent = {r['event_type']: r['n'] / total for r in rows}
    keys = set(baseline) | set(recent)
    tvd = 0.5 * sum(abs(baseline.get(k, 0) - recent.get(k, 0))
                    for k in keys)
    health['drift'] = round(tvd, 3)
    health['drift_label'] = ('low shift' if tvd < 0.15 else
                             'moderate shift' if tvd < 0.35 else
                             'high shift')
    health['drift_note'] = (
        f'Event-type mix shift (total variation distance) '
        f'between the training baseline and {total} live events '
        'in the last 7 days. An indicator to review/retrain, '
        'not a model-quality score.')
    health['recent_events'] = total
    return health
