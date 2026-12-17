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
- Events tied to incidents still OPEN or CONTAINED are excluded, and
  synthetic fixture events are never used: production baselines come
  from live data only.
- Only feature columns are selected; label-like fields (synthetic
  flag, evidence, incident outcomes) never reach the trainers, which
  apply their own feature rules on top (see ai_anomaly.EXCLUDED_FIELDS).
- Artifacts keep the existing SHA-256 verification; a tampered
  artifact is refused at load time, never silently used.
- Every run (and every refusal) writes an audit entry; successful
  runs also write a training_runs metadata row.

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


def min_events() -> int:
    return max(1, _env_int('SIEM_TRAIN_MIN_EVENTS', 2000))


def min_span_days() -> int:
    return max(0, _env_int('SIEM_TRAIN_MIN_SPAN_DAYS', 7))


def _parse_ts(value) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def select_training_events(conn, columns, window_days: int,
                           target_id: Optional[int] = None,
                           now: Optional[datetime] = None) -> dict:
    """Live (non-synthetic) events in the window, minus events tied
    to OPEN/CONTAINED incidents. Returns rows + honest counts."""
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
        "AND i.disposition IN ('OPEN','CONTAINED'))",
        params).fetchone()['n']
    rows = [dict(r) for r in conn.execute(
        'SELECT ' + ','.join('e.' + c for c in columns) + base +
        ' AND NOT EXISTS (SELECT 1 FROM incident_events ie '
        'JOIN incidents i ON i.id=ie.incident_id '
        'WHERE ie.event_id=e.id '
        "AND i.disposition IN ('OPEN','CONTAINED'))"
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
    required = min_events() if min_count is None else max(1, min_count)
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
    span_required = min_span_days() if min_span is None \
        else max(0, min_span)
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
    return selection


def _record_run(conn, method: str, actor: str, window_days: int,
                target_id: Optional[int], selection: dict,
                artifact: dict) -> dict:
    detail = (
        f"version={artifact.get('version')} "
        f"events_used={len(selection['rows'])} "
        f"considered={selection['considered']} "
        f"excluded_open_contained={selection['excluded']} "
        f"window_days={window_days} target={target_id or 'all'} "
        f"window={artifact.get('window_start')}.."
        f"{artifact.get('window_end')} "
        f"threshold={artifact.get('threshold')} "
        f"sha256={str(artifact.get('sha256'))[:12]}")
    conn.execute(
        'INSERT INTO training_runs(method,actor,trained_at,window_days,'
        'window_start,window_end,target_id,events_considered,'
        'events_excluded,events_used,features,threshold,model_version,'
        'artifact_sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        (method, actor, artifact.get('trained_at') or now_iso(),
         window_days, artifact.get('window_start'),
         artifact.get('window_end'), target_id,
         selection['considered'], selection['excluded'],
         len(selection['rows']),
         json.dumps(artifact.get('features') or []),
         artifact.get('threshold'), artifact.get('version') or '',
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
        artifact = ai_anomaly.train(selection['rows'],
                                    window_label=label)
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
    artifact = anomaly.train(selection['rows'], window_label=label)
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
    return {k: model.get(k) for k in (
        'version', 'method', 'features', 'trained_at',
        'training_window', 'training_events', 'window_start',
        'window_end', 'threshold')}, None


def recent_runs(conn, limit: int = 10) -> list:
    try:
        return [dict(r) for r in conn.execute(
            'SELECT * FROM training_runs ORDER BY id DESC LIMIT ?',
            (limit,))]
    except sqlite3.OperationalError:
        return []
