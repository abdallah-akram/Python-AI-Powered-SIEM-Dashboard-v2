"""Isolation Forest AI anomaly detection (scikit-learn).

Trains on a baseline window of stored events and flags events whose
feature combination is unusual compared with that baseline. This is
unsupervised: there is no label column anywhere in the pipeline, and
fields that would leak the answer (synthetic flag, incident/rule
outcomes, evidence text) are explicitly excluded from features.

Artifact: one JSON file holding metadata + base64 pickled model +
SHA-256 over the canonical payload. The plain hash only detects
accidental corruption: anyone who can rewrite the file can recompute
it. Authenticity therefore comes from an HMAC-SHA256 signature over
the same canonical payload, keyed by a key derived from
``SIEM_SECRET_KEY`` (else ``SIEM_ENCRYPTION_KEY``). When a signing
key is configured, loading requires a valid HMAC and a legacy
sha-only artifact is refused (fail closed; scoring fails open to
the other detectors and the refusal is audited by the caller).
With no signing key configured, legacy sha-only behaviour applies
and a warning is logged: set ``SIEM_SECRET_KEY`` (stable across
updates) so artifacts are signed. Verification happens BEFORE the
pickle is touched. Only ever load artifacts this code produced on
your own server.

Nothing is blocked automatically: flagged events become incidents for
an analyst to judge. If scikit-learn or the model is missing, callers
fall back to the statistical detector and say so honestly.
"""
import base64
import hashlib
import hmac
import json
import logging
import math
import os
import pickle
import secrets
from collections import Counter
from datetime import datetime, timezone

# Artifact FORMAT version (loader compatibility). Each training
# run also gets its own unique ``version`` (format + timestamp +
# random suffix) so two runs are never indistinguishable; legacy
# artifacts whose ``version`` is exactly the format string still
# load (production behaviour preserved across the upgrade).
MODEL_VERSION = 'ai-isolation-forest-1'
MIN_TRAINING_EVENTS = 50
DEFAULT_CONTAMINATION = 0.02
CONTAMINATION_MIN = 0.001
CONTAMINATION_MAX = 0.25


def contamination_from_env():
    """SIEM_AI_CONTAMINATION, bounded; invalid values fall back
    to the documented default instead of training a nonsense
    model. The effective value is stored in the artifact and
    shown in the UI."""
    try:
        value = float(os.environ.get(
            'SIEM_AI_CONTAMINATION', DEFAULT_CONTAMINATION))
    except (TypeError, ValueError):
        return DEFAULT_CONTAMINATION
    if not (CONTAMINATION_MIN <= value <= CONTAMINATION_MAX):
        return DEFAULT_CONTAMINATION
    return value


def _run_version(prefix, trained_at):
    stamp = trained_at.replace('-', '').replace(':', '') \
        .replace('+0000', 'Z')
    return f'{prefix}+{stamp}.{secrets.token_hex(3)}'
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


def train(events, window_label='all stored events', contamination=None,
          origin='production', validation=None):
    """Train Isolation Forest on baseline events. Returns artifact dict."""
    try:
        import sklearn
        from sklearn.ensemble import IsolationForest
    except ImportError as exc:
        raise SklearnMissing(
            'scikit-learn is not installed; AI model cannot train. '
            'The statistical detector remains available.') from exc
    if contamination is None:
        contamination = contamination_from_env()
    if not (CONTAMINATION_MIN <= float(contamination)
            <= CONTAMINATION_MAX):
        raise ValueError(
            f'contamination must be between {CONTAMINATION_MIN} '
            f'and {CONTAMINATION_MAX}, got {contamination}')
    contamination = float(contamination)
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
    trained_at = datetime.now(timezone.utc).isoformat(
        timespec='seconds')
    artifact = {
        'version': _run_version(MODEL_VERSION, trained_at),
        'format_version': MODEL_VERSION,
        'origin': origin if origin in ('production', 'lab')
        else 'production',
        'method': 'ai_anomaly',
        'algorithm': 'Isolation Forest (scikit-learn)',
        'sklearn_version': sklearn.__version__,
        'features': list(FEATURES),
        'excluded_fields': list(EXCLUDED_FIELDS),
        'trained_at': trained_at,
        'training_window': window_label,
        'training_events': len(events),
        'window_start': min(stamps) if stamps else None,
        'window_end': max(stamps) if stamps else None,
        'contamination': contamination,
        'threshold': round(threshold, 6),
        'threshold_basis': '98th percentile of baseline anomaly '
                           'scores (flagging threshold; '
                           'contamination is the Isolation '
                           'Forest training parameter, shown '
                           'separately)',
        'validation': validation or {},
        'baseline_shares': _baseline_shares(events),
        'feature_stats': _feature_stats(events),
        'context': {'total': context['total'],
                    'counts': {k: dict(v) for k, v in
                               context['counts'].items()}},
        'model_b64': base64.b64encode(
            pickle.dumps(forest, protocol=4)).decode(),
    }
    artifact['sha256'] = _hash(artifact)
    return artifact


def _baseline_shares(events):
    """Event-type/service/outcome shares of the training set, for
    honest event-mix drift comparison later (no labels)."""
    total = max(len(events), 1)
    shares = {}
    for field in ('event_type', 'service', 'outcome'):
        counts = Counter(str(e.get(field) or '(none)')
                         for e in events)
        shares[field] = {k: round(v / total, 6)
                         for k, v in counts.most_common(50)}
    return shares


def _feature_stats(events):
    """Median/p95 of numeric features in the baseline, so an
    explanation can state deviation magnitude against the
    baseline instead of a bare heuristic claim."""
    stats = {}
    for field in ('bytes_out', 'duration_ms', 'rows_returned',
                  'metric_value'):
        values = sorted(float(e[field]) for e in events
                        if isinstance(e.get(field), (int, float)))
        if not values:
            continue
        def pct(q):
            rank = max(1, math.ceil(q * len(values)))
            return values[rank - 1]
        stats[field] = {'median': pct(0.5), 'p95': pct(0.95),
                        'n': len(values)}
    return stats


def _canonical(artifact):
    payload = {k: v for k, v in artifact.items()
               if k not in ('sha256', 'hmac_sha256')}
    return json.dumps(payload, sort_keys=True,
                      separators=(',', ':')).encode()


def _hash(artifact):
    payload = {k: v for k, v in artifact.items() if k != 'sha256'}
    canonical = json.dumps(payload, sort_keys=True,
                           separators=(',', ':'))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _signing_key():
    """Derived HMAC key, or None when no secret is configured.

    ``SIEM_SECRET_KEY`` first (it must already stay stable across
    updates for sessions), else ``SIEM_ENCRYPTION_KEY``. Rotating
    the chosen secret invalidates existing artifacts: retrain (or
    re-promote) after rotation; scoring fails open meanwhile."""
    secret = (os.environ.get('SIEM_SECRET_KEY')
              or os.environ.get('SIEM_ENCRYPTION_KEY') or '')
    if not secret:
        return None
    return hashlib.sha256(
        b'siem-ai-artifact-hmac-v1\x00'
        + secret.encode()).digest()


def _signature(artifact, key):
    return hmac.new(key, _canonical(artifact),
                    hashlib.sha256).hexdigest()


def sign_artifact(artifact):
    """(Re)sign in place when a signing key is configured and
    refresh the plain hash. Returns True when signed."""
    artifact.pop('hmac_sha256', None)
    key = _signing_key()
    signed = False
    if key is not None:
        artifact['hmac_sha256'] = _signature(artifact, key)
        signed = True
    artifact['sha256'] = _hash(artifact)
    return signed


_warned_unsigned = set()


def save_model(artifact, path):
    sign_artifact(artifact)
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    # Unique tmp name per process/call: two workers training at
    # once must not clobber each other's half-written artifact.
    tmp = f'{path}.{os.getpid()}.{secrets.token_hex(4)}.tmp'
    try:
        with open(tmp, 'w', encoding='utf-8') as fh:
            json.dump(artifact, fh, sort_keys=True)
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    return path


def _read_verified(path):
    with open(path, encoding='utf-8') as fh:
        artifact = json.load(fh)
    expected = artifact.get('sha256')
    if not expected or expected != _hash(artifact):
        raise ModelIntegrityError(
            'AI model artifact hash mismatch; refusing to load')
    key = _signing_key()
    if key is not None:
        signature = artifact.get('hmac_sha256') or ''
        if not signature or not hmac.compare_digest(
                signature, _signature(artifact, key)):
            raise ModelIntegrityError(
                'AI model artifact signature missing or invalid; '
                'refusing to load (retrain the model so it is '
                'signed with the current SIEM_SECRET_KEY)')
    elif path not in _warned_unsigned:
        _warned_unsigned.add(path)
        logging.getLogger(__name__).warning(
            'AI model artifact %s loaded without signature '
            'verification: neither SIEM_SECRET_KEY nor '
            'SIEM_ENCRYPTION_KEY is configured, so only the '
            'plain SHA-256 (corruption check, not authenticity) '
            'was verified.', path)
    fmt = artifact.get('format_version') or artifact.get('version')
    if fmt != MODEL_VERSION:
        raise ModelIntegrityError(
            'unknown AI model version; refusing to load')
    return artifact


def model_status(path):
    """Metadata only (no unpickling). None if absent; raises if tampered."""
    if not os.path.exists(path):
        return None
    artifact = _read_verified(path)
    status = {k: artifact.get(k) for k in (
        'version', 'format_version', 'origin', 'method', 'algorithm',
        'sklearn_version', 'features', 'trained_at',
        'training_window', 'training_events', 'window_start',
        'window_end', 'threshold', 'threshold_basis',
        'contamination', 'validation', 'baseline_shares',
        'promoted_at', 'promoted_by')}
    status['sha256'] = artifact.get('sha256')
    status.setdefault('format_version', MODEL_VERSION)
    status['origin'] = status.get('origin') or 'production'
    return status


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


def _contributions(event, context, artifact=None):
    """Heuristic post-hoc contributing features.

    This is NOT a model-internal attribution (Isolation Forest
    gives no per-feature explanation here): each item states a
    feature, its value, how common it was in the baseline, and
    the deviation magnitude. Callers label it heuristic.
    """
    items = []
    total = max(context['total'], 1)
    for field, label in (
            ('username', 'user'),
            ('source_ip', 'source IP'),
            ('event_type', 'event type')):
        value = str(event.get(field) or '(none)')
        seen = context['counts'][field].get(value, 0)
        if seen == 0:
            items.append({
                'feature': field, 'value': value,
                'baseline': f'never seen in {total} baseline '
                            'events',
                'deviation': 'unseen in baseline',
                'text': f'{label} {value} never seen in the '
                        'baseline'})
        elif seen / total < 0.01:
            items.append({
                'feature': field, 'value': value,
                'baseline': f'{seen}/{total} baseline events '
                            f'({100 * seen / total:.2f}%)',
                'deviation': 'rare in baseline (<1%)',
                'text': f'{label} {value} is rare in the '
                        f'baseline ({seen}/{total})'})
    dt = _parse_ts(event)
    if dt and (dt.hour < 5 or dt.hour >= 23):
        items.append({
            'feature': 'hour_utc', 'value': dt.hour,
            'baseline': 'usual hours in baseline',
            'deviation': 'outside usual hours',
            'text': f'activity at {dt.hour:02d}:00 UTC, '
                    'outside usual hours'})
    stats = (artifact or {}).get('feature_stats') or {}
    for field, label, floor in (
            ('bytes_out', 'data out', 1_000_000),
            ('rows_returned', 'rows returned', 1000),
            ('duration_ms', 'operation duration', 10000)):
        value = event.get(field) or 0
        base = stats.get(field)
        if base and isinstance(value, (int, float)) \
                and value > base['p95'] and value >= floor:
            ratio = (value / base['p95']) if base['p95'] else None
            items.append({
                'feature': field, 'value': value,
                'baseline': f"baseline median {base['median']:g}, "
                            f"p95 {base['p95']:g}",
                'deviation': (f'{ratio:.1f}x the baseline p95'
                              if ratio else 'above baseline p95'),
                'text': f'large {label}: {value} '
                        f"(baseline p95 {base['p95']:g})"})
        elif value >= floor:
            items.append({
                'feature': field, 'value': value,
                'baseline': 'no baseline statistic recorded',
                'deviation': 'above fixed heuristic floor',
                'text': f'large {label}: {value}'})
    if str(event.get('event_type') or '') in (
            'privilege_change', 'data_export', 'db_grant',
            'honeytoken_access'):
        items.append({
            'feature': 'event_type',
            'value': event.get('event_type'),
            'baseline': 'sensitive action type',
            'deviation': 'privilege/export action',
            'text': 'sensitive action type (privilege/export)'})
    if not items:
        items.append({
            'feature': 'combination', 'value': '',
            'baseline': f'{total} baseline events',
            'deviation': 'combined feature rarity',
            'text': 'feature combination is unusual versus '
                    'the baseline'})
    return items


def _reasons(event, context):
    """Plain-English reasons this event looks unusual."""
    return [item['text'] for item in _contributions(event, context)]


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
        contributions = _contributions(event, context, artifact)
        reasons = [item['text'] for item in contributions]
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
            'reasons': reasons,
            'explanation': {
                'kind': 'ml_isolation_forest',
                'heuristic': True,
                'label': 'Heuristic post-hoc explanation (not '
                         'model-internal attribution)',
                'entity': {
                    'username': event.get('username') or '',
                    'source_ip': event.get('source_ip') or '',
                    'service': event.get('service') or '',
                    'event_type': event.get('event_type') or ''},
                'score': round(score, 4),
                'threshold': threshold,
                'deviation': round(score - threshold, 4),
                'baseline': {
                    'training_events':
                        artifact.get('training_events'),
                    'window_start': artifact.get('window_start'),
                    'window_end': artifact.get('window_end'),
                    'model_version': artifact.get('version')},
                'contributing_features': contributions,
            },
        })
    flagged.sort(key=lambda r: -r['score'])
    return flagged[:max_flagged]
