"""Stdlib statistical anomaly detector (no sklearn/joblib).

Baseline = feature counts per user / source IP / event type / hour from
stored events. The model artifact is JSON with a SHA-256 integrity hash
over its canonical payload; loading verifies the hash and fails closed
on any tamper. This is a statistical method, not ML magic, and it never
blocks anything: it flags events for an analyst.
"""
import hashlib
import json
import math
import os
import secrets
from collections import Counter
from datetime import datetime, timezone

# Artifact FORMAT version; each run gets a unique ``version``
# (format + timestamp + random suffix). Legacy artifacts whose
# version is exactly the format string still load.
MODEL_VERSION = 'stat-baseline-1'
FEATURES = ('username', 'source_ip', 'event_type', 'hour_utc')
# Fallback only: train() sets the real threshold from the baseline's own
# score distribution (95th percentile), because absolute rarity sums
# depend on how diverse the training data is.
FLAG_THRESHOLD = 1.8


class ModelIntegrityError(RuntimeError):
    pass


def _hour(ts):
    try:
        dt = datetime.fromisoformat(str(ts).replace('Z', '+00:00'))
    except ValueError:
        return 'unknown'
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return str(dt.astimezone(timezone.utc).hour)


def _features(event):
    return {
        'username': event.get('username') or '(none)',
        'source_ip': event.get('source_ip') or '(none)',
        'event_type': event.get('event_type') or '(none)',
        'hour_utc': _hour(event.get('ts') or event.get('received_at')),
    }


def train(events, window_label='all stored events',
          origin='production', validation=None):
    """Build a baseline from event dicts. Returns the model dict."""
    events = list(events)
    counts = {f: Counter() for f in FEATURES}
    stamps = []
    for event in events:
        feats = _features(event)
        for name in FEATURES:
            counts[name][feats[name]] += 1
        stamps.append(str(event.get('received_at') or event.get('ts') or ''))
    trained_at = datetime.now(timezone.utc).isoformat(
        timespec='seconds')
    stamp = trained_at.replace('-', '').replace(':', '') \
        .replace('+0000', 'Z')
    model = {
        'version': f'{MODEL_VERSION}+{stamp}.'
                   f'{secrets.token_hex(3)}',
        'format_version': MODEL_VERSION,
        'origin': origin if origin in ('production', 'lab')
        else 'production',
        'method': 'statistical',
        'features': list(FEATURES),
        'trained_at': trained_at,
        'validation': validation or {},
        'baseline_shares': _baseline_shares(events),
        'training_window': window_label,
        'training_events': len(events),
        'window_start': min(stamps) if stamps else None,
        'window_end': max(stamps) if stamps else None,
        'counts': {f: dict(counts[f]) for f in FEATURES},
        'threshold': FLAG_THRESHOLD,
    }
    if events:
        scores = sorted(score_event(model, e)[0] for e in events)
        rank = max(1, math.ceil(0.95 * len(scores)))
        model['threshold'] = scores[rank - 1]
        model['threshold_basis'] = '95th percentile of training scores'
    model['sha256'] = _hash(model)
    return model


def _baseline_shares(events):
    total = max(len(events), 1)
    shares = {}
    for field in ('event_type', 'service', 'outcome'):
        counts = Counter(str(e.get(field) or '(none)')
                         for e in events)
        shares[field] = {k: round(v / total, 6)
                         for k, v in counts.most_common(50)}
    return shares


def _hash(model):
    payload = {k: v for k, v in model.items() if k != 'sha256'}
    canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode()).hexdigest()


def save_model(model, path):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as fh:
        json.dump(model, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)
    return path


def load_model(path):
    """Load and verify; fail closed (raise) on missing/tampered artifact."""
    with open(path, encoding='utf-8') as fh:
        model = json.load(fh)
    expected = model.get('sha256')
    if not expected or expected != _hash(model):
        raise ModelIntegrityError(
            'model artifact hash mismatch; refusing to load')
    fmt = model.get('format_version') or model.get('version')
    if fmt != MODEL_VERSION:
        raise ModelIntegrityError('unknown model version; refusing to load')
    return model


def score_event(model, event):
    """Rarity score: sum of -log10(feature share). Higher = rarer."""
    total = max(model.get('training_events') or 0, 1)
    feats = _features(event)
    score, reasons = 0.0, []
    for name in FEATURES:
        seen = model['counts'].get(name, {}).get(feats[name], 0)
        share = (seen + 1) / (total + 1)  # Laplace smoothing
        points = -math.log10(share)
        score += points
        if seen == 0:
            reasons.append(f'{name}={feats[name]} never seen in baseline')
        elif share < 0.02:
            reasons.append(f'{name}={feats[name]} rare in baseline '
                           f'({seen}/{total})')
    return round(score, 2), reasons


def evaluate(model, events):
    """Score events; return flagged list (statistical method label)."""
    flagged = []
    for event in events:
        score, reasons = score_event(model, event)
        if score > model.get('threshold', FLAG_THRESHOLD):
            flagged.append({
                'event_pk': event.get('id'),
                'event_id': event.get('event_id'),
                'target_id': event.get('target_id'),
                'event_type': event.get('event_type'),
                'username': event.get('username') or '',
                'source_ip': event.get('source_ip') or '',
                'service': event.get('service') or '',
                'ts': event.get('ts') or '',
                'received_at': event.get('received_at') or '',
                'synthetic': bool(event.get('synthetic')),
                'score': score,
                'threshold': model.get('threshold', FLAG_THRESHOLD),
                'method': 'statistical',
                'reasons': reasons or ['combined feature rarity above '
                                       'threshold'],
                'explanation': {
                    'kind': 'statistical_baseline',
                    'heuristic': True,
                    'label': 'Statistical rarity explanation '
                             '(not a machine-learning model)',
                    'entity': {
                        'username': event.get('username') or '',
                        'source_ip': event.get('source_ip') or '',
                        'service': event.get('service') or '',
                        'event_type':
                            event.get('event_type') or ''},
                    'score': score,
                    'threshold': model.get('threshold',
                                           FLAG_THRESHOLD),
                    'deviation': round(
                        score - model.get('threshold',
                                          FLAG_THRESHOLD), 4),
                    'baseline': {
                        'training_events':
                            model.get('training_events'),
                        'window_start': model.get('window_start'),
                        'window_end': model.get('window_end'),
                        'model_version': model.get('version')},
                    'contributing_features': [
                        {'feature': name,
                         'value': _features(event)[name],
                         'baseline':
                             f"{model['counts'].get(name, {}).get(_features(event)[name], 0)}"
                             f"/{max(model.get('training_events') or 0, 1)}"
                             ' baseline events',
                         'deviation': 'rarity points in score'}
                        for name in FEATURES],
                },
            })
    flagged.sort(key=lambda r: -r['score'])
    return flagged
