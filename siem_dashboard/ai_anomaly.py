"""Isolation Forest AI anomaly detection (scikit-learn).

Trains on a baseline window of stored events and flags events whose
feature combination is unusual compared with that baseline. This is
unsupervised: there is no label column anywhere in the pipeline, and
fields that would leak the answer (synthetic flag, incident/rule
outcomes, evidence text) are explicitly excluded from features.

Artifact: one JSON file holding metadata + base64 pickled model +
SHA-256 over the canonical payload. The hash is verified BEFORE the
pickle is touched; a tampered artifact is refused (fail closed).
Only ever load artifacts this code produced on your own server.

Nothing is blocked automatically: flagged events become incidents for
an analyst to judge. If scikit-learn or the model is missing, callers
fall back to the statistical detector and say so honestly.
"""
import base64
import hashlib
import json
import math
import os
import pickle
from collections import Counter
from datetime import datetime, timezone

MODEL_VERSION = 'ai-isolation-forest-1'
MIN_TRAINING_EVENTS = 50
# Fields that must never become features (label leakage / free text).
EXCLUDED_FIELDS = ('synthetic', 'label', 'is_attack', 'incident_id',
                   'severity', 'risk_score', 'method', 'evidence',
                   'reasons', 'disposition')
FEATURES = (
    'hour_utc', 'is_night', 'weekday',
    'user_freq_log', 'ip_freq_log', 'event_type_freq_log',
    'service_freq_log', 'outcome_freq_log',
    'is_failed', 'is_login_failed', 'is_privilege_or_export',
    'is_db_event', 'is_web_pattern', 'web_confidence_score',
    'http_status_class', 'is_4xx', 'is_5xx',
    'bytes_out_log', 'duration_ms_log', 'rows_returned_log',
    'metric_value_log',
    'unseen_user', 'unseen_ip', 'unseen_event_type',
)
_FREQ_FIELDS = {'user_freq_log': 'username', 'ip_freq_log': 'source_ip',
                'event_type_freq_log': 'event_type',
                'service_freq_log': 'service',
                'outcome_freq_log': 'outcome'}


class ModelIntegrityError(RuntimeError):
    pass


class SklearnMissing(RuntimeError):
    pass


def sklearn_available():
    try:
        import sklearn  # noqa: F401
        return True
    except ImportError:
        return False


def _parse_ts(event):
    raw = event.get('ts') or event.get('received_at') or ''
    try:
        dt = datetime.fromisoformat(str(raw).replace('Z', '+00:00'))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _log1p(value):
    try:
        return math.log1p(max(float(value or 0), 0.0))
    except (TypeError, ValueError):
        return 0.0


def _context(events):
    counts = {}
    for feature, field in _FREQ_FIELDS.items():
        counts[field] = Counter(str(e.get(field) or '(none)')
                                for e in events)
    return {'total': len(events), 'counts': counts}


def _vector(event, context):
    dt = _parse_ts(event)
    hour = dt.hour if dt else 12
    total = max(context['total'], 1)

    def freq(feature):
        field = _FREQ_FIELDS[feature]
        seen = context['counts'][field].get(
            str(event.get(field) or '(none)'), 0)
        return math.log1p(seen / total * 1000)

    etype = str(event.get('event_type') or '')
    outcome = str(event.get('outcome') or '').lower()
    status = event.get('http_status') or 0
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = 0
    confidence = {'high': 3, 'medium': 2, 'low': 1}.get(
        str(event.get('web_confidence') or '').lower(), 0)
    values = {
        'hour_utc': hour,
        'is_night': 1 if hour < 5 or hour >= 23 else 0,
        'weekday': dt.weekday() if dt else 2,
        'is_failed': 1 if 'fail' in outcome or 'denied' in outcome
        or etype.endswith('_failed') else 0,
        'is_login_failed': 1 if etype == 'login_failed' else 0,
        'is_privilege_or_export': 1 if etype in (
            'privilege_change', 'data_export', 'db_grant',
            'honeytoken_access') else 0,
        'is_db_event': 1 if etype.startswith('db_') else 0,
        'is_web_pattern': 1 if event.get('web_category') else 0,
        'web_confidence_score': confidence,
        'http_status_class': status // 100,
        'is_4xx': 1 if 400 <= status < 500 else 0,
        'is_5xx': 1 if status >= 500 else 0,
        'bytes_out_log': _log1p(event.get('bytes_out')),
        'duration_ms_log': _log1p(event.get('duration_ms')),
        'rows_returned_log': _log1p(event.get('rows_returned')),
        'metric_value_log': _log1p(event.get('metric_value')),
    }
    for feature in _FREQ_FIELDS:
        values[feature] = freq(feature)
    for feature, field in (('unseen_user', 'username'),
                           ('unseen_ip', 'source_ip'),
                           ('unseen_event_type', 'event_type')):
        values[feature] = 1 if context['counts'][field].get(
            str(event.get(field) or '(none)'), 0) == 0 else 0
    return [float(values[name]) for name in FEATURES]


def train(events, window_label='all stored events', contamination=0.02):
    """Train Isolation Forest on baseline events. Returns artifact dict."""
    try:
        import sklearn
        from sklearn.ensemble import IsolationForest
    except ImportError as exc:
        raise SklearnMissing(
            'scikit-learn is not installed; AI model cannot train. '
            'The statistical detector remains available.') from exc
    events = [dict(e) for e in events]
    if len(events) < MIN_TRAINING_EVENTS:
        raise ValueError(
            f'need at least {MIN_TRAINING_EVENTS} baseline events to '
            f'train the AI model, have {len(events)}')
    context = _context(events)
    matrix = [_vector(e, context) for e in events]
    forest = IsolationForest(
        n_estimators=200, contamination=contamination,
        random_state=42, n_jobs=1)
    forest.fit(matrix)
    scores = sorted(-float(s) for s in forest.score_samples(matrix))
    rank = max(1, math.ceil(0.98 * len(scores)))
    threshold = scores[rank - 1]
    stamps = [str(e.get('received_at') or e.get('ts') or '')
              for e in events]
    artifact = {
        'version': MODEL_VERSION,
        'method': 'ai_anomaly',
        'algorithm': 'Isolation Forest (scikit-learn)',
        'sklearn_version': sklearn.__version__,
        'features': list(FEATURES),
        'excluded_fields': list(EXCLUDED_FIELDS),
        'trained_at': datetime.now(timezone.utc).isoformat(
            timespec='seconds'),
        'training_window': window_label,
        'training_events': len(events),
        'window_start': min(stamps) if stamps else None,
        'window_end': max(stamps) if stamps else None,
        'contamination': contamination,
        'threshold': round(threshold, 6),
        'threshold_basis': '98th percentile of baseline anomaly scores',
        'context': {'total': context['total'],
                    'counts': {k: dict(v) for k, v in
                               context['counts'].items()}},
        'model_b64': base64.b64encode(
            pickle.dumps(forest, protocol=4)).decode(),
    }
    artifact['sha256'] = _hash(artifact)
    return artifact


def _hash(artifact):
    payload = {k: v for k, v in artifact.items() if k != 'sha256'}
    canonical = json.dumps(payload, sort_keys=True,
                           separators=(',', ':'))
    return hashlib.sha256(canonical.encode()).hexdigest()


def save_model(artifact, path):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as fh:
        json.dump(artifact, fh, sort_keys=True)
    os.replace(tmp, path)
    return path


def _read_verified(path):
    with open(path, encoding='utf-8') as fh:
        artifact = json.load(fh)
    expected = artifact.get('sha256')
    if not expected or expected != _hash(artifact):
        raise ModelIntegrityError(
            'AI model artifact hash mismatch; refusing to load')
    if artifact.get('version') != MODEL_VERSION:
        raise ModelIntegrityError(
            'unknown AI model version; refusing to load')
    return artifact


def model_status(path):
    """Metadata only (no unpickling). None if absent; raises if tampered."""
    if not os.path.exists(path):
        return None
    artifact = _read_verified(path)
    return {k: artifact.get(k) for k in (
        'version', 'method', 'algorithm', 'sklearn_version', 'features',
        'trained_at', 'training_window', 'training_events',
        'window_start', 'window_end', 'threshold', 'threshold_basis')}


def load_model(path):
    """Verify hash first, then unpickle. Fail closed on any problem."""
    artifact = _read_verified(path)
    try:
        forest = pickle.loads(base64.b64decode(artifact['model_b64']))
    except Exception as exc:
        raise ModelIntegrityError(
            f'AI model artifact unreadable: {exc}') from exc
    context = {'total': artifact['context']['total'],
               'counts': {k: Counter(v) for k, v in
                          artifact['context']['counts'].items()}}
    return {'artifact': artifact, 'forest': forest, 'context': context}


def _reasons(event, context):
    en, ar = [], []
    total = max(context['total'], 1)
    for field, label_en, label_ar in (
            ('username', 'user', 'مستخدم'),
            ('source_ip', 'source IP', 'عنوان مصدر'),
            ('event_type', 'event type', 'نوع حدث')):
        value = str(event.get(field) or '(none)')
        seen = context['counts'][field].get(value, 0)
        if seen == 0:
            en.append(f'{label_en} {value} never seen in the baseline')
            ar.append(f'{label_ar} {value} لم يظهر في فترة الأساس')
        elif seen / total < 0.01:
            en.append(f'{label_en} {value} is rare in the baseline '
                      f'({seen}/{total})')
            ar.append(f'{label_ar} {value} نادر في فترة الأساس '
                      f'({seen}/{total})')
    dt = _parse_ts(event)
    if dt and (dt.hour < 5 or dt.hour >= 23):
        en.append(f'activity at {dt.hour:02d}:00 UTC, outside usual hours')
        ar.append(f'نشاط الساعة {dt.hour:02d}:00 UTC خارج الأوقات المعتادة')
    if (event.get('bytes_out') or 0) >= 1_000_000:
        en.append(f"large data out: {event['bytes_out']} bytes")
        ar.append(f"بيانات خارجة كبيرة: {event['bytes_out']} بايت")
    if (event.get('rows_returned') or 0) >= 1000:
        en.append(f"many rows returned: {event['rows_returned']}")
        ar.append(f"صفوف كثيرة رجعت: {event['rows_returned']}")
    if (event.get('duration_ms') or 0) >= 10000:
        en.append(f"very slow operation: {event['duration_ms']} ms")
        ar.append(f"عملية بطيئة جداً: {event['duration_ms']} مللي ثانية")
    if str(event.get('event_type') or '') in (
            'privilege_change', 'data_export', 'db_grant',
            'honeytoken_access'):
        en.append('sensitive action type (privilege/export)')
        ar.append('نوع إجراء حساس (صلاحيات أو تصدير)')
    if not en:
        en.append('feature combination is unusual versus the baseline')
        ar.append('تركيبة الخصائص غير معتادة مقارنة بفترة الأساس')
    return en, ar


def evaluate(model, events, max_flagged=200):
    """Score events; return flagged above threshold, worst first."""
    artifact, forest, context = (model['artifact'], model['forest'],
                                 model['context'])
    events = [dict(e) for e in events]
    if not events:
        return []
    matrix = [_vector(e, context) for e in events]
    raw = [-float(s) for s in forest.score_samples(matrix)]
    threshold = artifact['threshold']
    flagged = []
    for event, score in zip(events, raw):
        if score <= threshold:
            continue
        # Map distance above threshold to a 55..95 explained risk.
        excess = score - threshold
        risk = int(min(95, 55 + excess * 160))
        reasons_en, reasons_ar = _reasons(event, context)
        flagged.append({
            'event_pk': event.get('id'),
            'event_id': event.get('event_id'),
            'target_id': event.get('target_id'),
            'event_type': event.get('event_type'),
            'username': event.get('username') or '',
            'source_ip': event.get('source_ip') or '',
            'service': event.get('service') or '',
            'received_at': event.get('received_at') or '',
            'ts': event.get('ts') or '',
            'synthetic': bool(event.get('synthetic')),
            'score': round(score, 4),
            'threshold': threshold,
            'risk_score': risk,
            'method': 'ai_anomaly',
            'reasons': reasons_en,
            'reasons_ar': reasons_ar,
        })
    flagged.sort(key=lambda r: -r['score'])
    return flagged[:max_flagged]
