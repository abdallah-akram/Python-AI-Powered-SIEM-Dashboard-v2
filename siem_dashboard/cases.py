"""Case management-lite, SLAs, assets and silence detection
(v3 Phase 7).

An incident is also a case: it has an assignee, a priority
(P1-P4, derived from severity at creation and editable after),
lifecycle timestamps (first evidence, detected, acknowledged,
contained, resolved, closed), SLA due times per severity,
append-only analyst notes, manual links to related incidents and
an evidence snapshot captured at creation.

Lifecycle (v4 Phase 3): NEW -> ACKNOWLEDGED -> INVESTIGATING ->
RESOLVED -> CLOSED, with guarded transitions, a resolution
classification (false positive / benign true positive / confirmed
security incident) plus a required explanation on resolve/close,
and reopening back to INVESTIGATING. ``status`` is authoritative;
the legacy ``disposition`` column is kept in sync as a mirror for
old filters/exports (NEW/ACKNOWLEDGED=OPEN, INVESTIGATING=
INVESTIGATING, RESOLVED/CLOSED confirmed-or-benign=CONTAINED,
false-positive=FALSE_POSITIVE). Acknowledgement is its own state
*and* a first-ack timestamp, so MTTA measures first touch.

Assets are the generic services seen per target
(frontend/graphql/database/storage/payment/tts/stt). Ingest
auto-discovers them as *unconfirmed*; an Admin confirms/edits
criticality (1-5), data class, expected heartbeat interval and
owner. A confirmed asset's criticality scales entity-risk points
(Phase 5 hook) and can raise a documented severity floor for
specified rules. A confirmed asset that emits nothing (no events
for that service, no heartbeat carrying that service) for longer
than ``expected_heartbeat_seconds * SIEM_SILENCE_MULTIPLIER``
opens a ``source_silent`` incident through the normal detection
choke point, so it starts in monitor mode like every new rule
(Phase 1) until an Admin promotes it; maintenance windows
suppress it, and resumed activity auto-resolves it with a note.

Nothing here blocks or contains anything automatically: silence
and SLA breaches only inform (incident + notification); the
analyst decides. See docs/CASES_AND_SLA.md.
"""
import hashlib
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import notify, scope as scopemod, services
from .db import audit, now_iso
from .redactor import redact_text

PRIORITIES = ('P1', 'P2', 'P3', 'P4')
PRIORITY_BY_SEVERITY = {'critical': 'P1', 'high': 'P2',
                        'medium': 'P3', 'low': 'P4'}
SEVERITIES = ('low', 'medium', 'high', 'critical')
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
CLOSED_DISPOSITIONS = ('CONTAINED', 'FALSE_POSITIVE')
OPEN_DISPOSITIONS = ('OPEN', 'INVESTIGATING')
# v4 Phase 3 lifecycle. ACTIVE = still needs work; a RESOLVED
# incident that matches again reopens, a CLOSED one stays closed
# and the repeat opens a fresh generation (detection.py).
STATUSES = ('NEW', 'ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED',
            'CLOSED')
STATUS_LABELS = {'NEW': 'New', 'ACKNOWLEDGED': 'Acknowledged',
                 'INVESTIGATING': 'Investigating',
                 'RESOLVED': 'Resolved', 'CLOSED': 'Closed'}
ACTIVE_STATUSES = ('NEW', 'ACKNOWLEDGED', 'INVESTIGATING')
CLASSIFICATIONS = ('false_positive', 'benign_true_positive',
                   'confirmed_security_incident')
CLASSIFICATION_LABELS = {
    'false_positive': 'False Positive',
    'benign_true_positive': 'Benign True Positive',
    'confirmed_security_incident': 'Confirmed Security Incident',
}
# Guarded transitions. Resolving directly from NEW/ACKNOWLEDGED
# is allowed (a fast false-positive verdict should not need
# theatre), but classification + explanation are always required.
# CLOSED is terminal except for an explicit reopen.
TRANSITIONS = {
    'NEW': ('ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED'),
    'ACKNOWLEDGED': ('INVESTIGATING', 'RESOLVED'),
    'INVESTIGATING': ('RESOLVED',),
    'RESOLVED': ('CLOSED', 'INVESTIGATING'),
    'CLOSED': ('INVESTIGATING',),
}
DATA_CLASSES = ('payment', 'pii', 'public', 'internal')
SILENCE_RULE_ID = 'source_silent'
SILENCE_TITLE = ('Source silent — a monitored service stopped '
                 'sending logs (Security Logging and Monitoring '
                 'Failures)')
# Rules whose severity is floored at 'high' on a very critical
# confirmed asset (criticality 5, or >=4 holding payment/pii
# data). Documented in docs/CASES_AND_SLA.md; toggle with
# SIEM_ASSET_SEVERITY_FLOOR=0. The floor never downgrades.
SEVERITY_FLOOR_RULES = frozenset({
    'honeytoken_table_accessed', 'database_privilege_grant',
    'database_privilege_revoke', 'database_alter_statement',
    'database_drop_statement', 'bulk_database_export',
    'storage_bucket_made_public', 'storage_bucket_policy_change',
    'graphql_admin_or_role_escalation_event',
    'payment_gateway_webhook_signature_verification_failed',
    'login_to_data_attack_story', 'source_silent',
})
SEVERITY_FLOOR = 'high'

CONFIG_KEYS = (
    'SIEM_SLA_CRITICAL_ACK_MINUTES',
    'SIEM_SLA_CRITICAL_RESOLVE_MINUTES',
    'SIEM_SLA_HIGH_ACK_MINUTES', 'SIEM_SLA_HIGH_RESOLVE_MINUTES',
    'SIEM_SLA_MEDIUM_ACK_MINUTES',
    'SIEM_SLA_MEDIUM_RESOLVE_MINUTES',
    'SIEM_SLA_LOW_ACK_MINUTES', 'SIEM_SLA_LOW_RESOLVE_MINUTES',
    'SIEM_SILENCE_MULTIPLIER', 'SIEM_ASSET_SEVERITY_FLOOR',
    'SIEM_ASSET_DEFAULT_HEARTBEAT_SECONDS',
)
# severity -> (ack minutes, resolve minutes) defaults.
_SLA_DEFAULTS = {'critical': (15, 4 * 60), 'high': (60, 24 * 60),
                 'medium': (4 * 60, 3 * 24 * 60),
                 'low': (24 * 60, 7 * 24 * 60)}
_runtime_config: dict = {}


def set_runtime_config(overrides: Optional[dict]) -> None:
    """Remember the app's config, like notify/enrich/risk."""
    global _runtime_config
    _runtime_config = dict(overrides or {})


def resolve_config(overrides: Optional[dict] = None) -> dict:
    """Effective config: overrides, runtime config, environment,
    then safe defaults. Invalid values fall back, never crash."""
    merged = dict(_runtime_config)
    if overrides:
        merged.update(overrides)

    def pick(key):
        raw = merged.get(key)
        if raw in (None, ''):
            raw = os.environ.get(key, '')
        return raw

    def pick_int(key, default, low, high):
        try:
            value = int(float(pick(key)))
        except (TypeError, ValueError, OverflowError):
            return default
        return value if low <= value <= high else default

    def pick_float(key, default, low, high):
        try:
            value = float(pick(key))
        except (TypeError, ValueError, OverflowError):
            return default
        return value if low <= value <= high else default

    sla = {}
    for severity, (ack, resolve) in _SLA_DEFAULTS.items():
        upper = severity.upper()
        sla[severity] = {
            'ack_minutes': pick_int(
                f'SIEM_SLA_{upper}_ACK_MINUTES', ack, 1, 525600),
            'resolve_minutes': pick_int(
                f'SIEM_SLA_{upper}_RESOLVE_MINUTES', resolve,
                1, 525600),
        }
    floor_raw = str(pick('SIEM_ASSET_SEVERITY_FLOOR')).strip().lower()
    return {
        'sla': sla,
        'silence_multiplier': pick_float(
            'SIEM_SILENCE_MULTIPLIER', 3.0, 1.0, 100.0),
        'severity_floor_enabled': floor_raw not in (
            '0', 'false', 'no', 'off'),
        'asset_default_heartbeat_seconds': pick_int(
            'SIEM_ASSET_DEFAULT_HEARTBEAT_SECONDS', 3600, 10,
            30 * 24 * 3600),
    }


class CaseError(ValueError):
    """Operator-facing case/asset problem, safe to show."""


def parse_ts(value) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')


def priority_for_severity(severity: str) -> str:
    return PRIORITY_BY_SEVERITY.get(severity, 'P3')


def incident_status(incident) -> str:
    """Authoritative lifecycle status, deriving it from the
    legacy disposition for rows that predate the status column
    (or were inserted directly in tests)."""
    keys = incident.keys() if hasattr(incident, 'keys') else incident
    status = incident['status'] if 'status' in keys else ''
    disposition = incident['disposition'] \
        if 'disposition' in keys else 'OPEN'
    # A legacy/directly-inserted row can carry the fresh-schema
    # default status NEW beside a non-OPEN disposition; the
    # disposition is the truth for those rows. Rows written by
    # apply_transition always keep both in sync.
    if status in ('', 'NEW') and disposition == 'INVESTIGATING':
        return 'INVESTIGATING'
    if status in ('', 'NEW') \
            and disposition in CLOSED_DISPOSITIONS:
        return 'CLOSED'
    if status in STATUSES:
        return status
    if disposition == 'INVESTIGATING':
        return 'INVESTIGATING'
    if disposition in CLOSED_DISPOSITIONS:
        return 'CLOSED'
    acked = incident['acked_at'] if 'acked_at' in keys else None
    return 'ACKNOWLEDGED' if acked else 'NEW'


def status_sql(prefix: str = '') -> str:
    """SQL expression for the effective lifecycle status.

    Mirrors incident_status(): the status column, except legacy
    rows whose default NEW sits beside a non-OPEN disposition.
    ``prefix`` is a trusted table alias like 'i.' from our code.
    """
    return (
        f"(CASE WHEN COALESCE({prefix}status,'') IN ('','NEW') "
        f"AND {prefix}disposition='INVESTIGATING' "
        f"THEN 'INVESTIGATING' "
        f"WHEN COALESCE({prefix}status,'') IN ('','NEW') "
        f"AND {prefix}disposition IN "
        f"('CONTAINED','FALSE_POSITIVE') THEN 'CLOSED' "
        f"WHEN COALESCE({prefix}status,'')='' THEN 'NEW' "
        f"ELSE {prefix}status END)")


def legacy_disposition(status: str, classification: str = '') -> str:
    """Mirror value for the legacy disposition column."""
    if status in ('NEW', 'ACKNOWLEDGED'):
        return 'OPEN'
    if status == 'INVESTIGATING':
        return 'INVESTIGATING'
    if classification == 'false_positive':
        return 'FALSE_POSITIVE'
    return 'CONTAINED'


def sla_due_times(severity: str, detected_at: datetime,
                  cfg: Optional[dict] = None) -> tuple:
    """(ack_due_iso, resolve_due_iso) for one severity."""
    cfg = cfg or resolve_config()
    window = cfg['sla'].get(severity, cfg['sla']['medium'])
    return (_iso(detected_at + timedelta(
                minutes=window['ack_minutes'])),
            _iso(detected_at + timedelta(
                minutes=window['resolve_minutes'])))


def _event_snapshot(conn, event_pk) -> Optional[dict]:
    if not event_pk:
        return None
    try:
        row = conn.execute(
            'SELECT * FROM events WHERE id=?',
            (event_pk,)).fetchone()
    except sqlite3.OperationalError:
        return None
    if row is None:
        return None
    keys = row.keys()
    safe = {}
    for field in ('id', 'event_id', 'event_type', 'ts',
                  'received_at', 'username', 'source_ip',
                  'service', 'service_operation', 'web_category',
                  'web_pattern', 'synthetic'):
        if field in keys:
            safe[field] = row[field]
    if 'evidence' in keys:
        safe['evidence'] = redact_text(str(row['evidence'] or ''))[:500]
    enrichment = {}
    for field in ('geo_country', 'geo_asn', 'geo_asn_org',
                  'geo_is_hosting'):
        if field in keys and row[field] not in (None, ''):
            enrichment[field] = row[field]
    safe['enrichment'] = enrichment
    return safe


def creation_fields(conn, *, severity: str, title: str,
                    service: str = '', username: str = '',
                    source_ip: str = '', event_pk=None,
                    detected_at: Optional[datetime] = None,
                    asset_id=None,
                    cfg: Optional[dict] = None) -> dict:
    """Case columns for a newly created incident: priority derived
    from severity, lifecycle stamps, SLA dues and the evidence
    snapshot (event ids + enrichment at creation). SLA dues are
    frozen at creation; a later severity escalation does not move
    them (the stricter original clock stands)."""
    detected = detected_at or datetime.now(timezone.utc)
    ack_due, resolve_due = sla_due_times(severity, detected, cfg)
    event = _event_snapshot(conn, event_pk)
    first_evidence = detected
    if event:
        first_evidence = (parse_ts(event.get('received_at'))
                          or parse_ts(event.get('ts')) or detected)
    snapshot = {
        'captured_at': _iso(detected),
        'event_ids': [event['id']] if event else [],
        'events': [event] if event else [],
        'incident': {'title': title, 'severity': severity,
                     'service': service, 'username': username,
                     'source_ip': source_ip},
    }
    return {
        'priority': priority_for_severity(severity),
        'first_evidence_at': _iso(first_evidence),
        'detected_at': _iso(detected),
        'sla_ack_due': ack_due,
        'sla_resolve_due': resolve_due,
        'evidence_snapshot': json.dumps(snapshot),
        'asset_id': asset_id,
    }


# ---------------------------------------------------------------------
# Backfill (migration): existing incidents gain case fields sensibly.
# ---------------------------------------------------------------------

def backfill_incidents(conn, cfg: Optional[dict] = None) -> dict:
    """Fill NULL/empty case fields on pre-Phase-7 incidents.

    detected_at = first_seen; first_evidence_at = earliest linked
    event (received_at), else first_seen; acked/contained/resolved
    are derived from triage_history when present, else NULL
    (documented: an incident closed before Phase 7 with no triage
    row honestly has no resolved_at); reopened_count is derived
    from closed -> open transitions in triage_history; priority
    from severity; SLA dues from detected_at + current severity
    window (the original severity is unknowable). Idempotent: only
    empty fields are filled, so analyst edits are never undone.
    Also discovers assets from services already seen in events.
    Caller commits. Returns counts for logging/tests."""
    cfg = cfg or resolve_config()
    result = {'incidents': 0, 'assets_discovered': 0,
              'statuses_mapped': 0}
    try:
        rows = conn.execute('SELECT * FROM incidents').fetchall()
    except sqlite3.OperationalError:
        return result
    if rows and 'priority' not in rows[0].keys():
        return result  # columns not migrated yet
    for row in rows:
        keys = row.keys()
        status_done = 'status' not in keys or bool(row['status'])
        if row['priority'] and row['detected_at'] \
                and row['first_evidence_at'] \
                and row['sla_ack_due'] and row['sla_resolve_due'] \
                and status_done:
            continue  # already backfilled; skip history scan
        updates = {}
        # v4 Phase 3 lifecycle mapping (documented in
        # DECISIONS): OPEN -> NEW (ACKNOWLEDGED when an ack time
        # proves first touch), INVESTIGATING -> INVESTIGATING,
        # CONTAINED -> CLOSED + confirmed, FALSE_POSITIVE ->
        # CLOSED + false positive. Legacy terminal dispositions
        # were closed in every old query, so they map to CLOSED,
        # with closed_at = resolved_at when known. No resolution
        # explanation is fabricated for legacy rows.
        if 'status' in keys and not row['status']:
            disposition = row['disposition']
            if disposition == 'INVESTIGATING':
                updates['status'] = 'INVESTIGATING'
            elif disposition == 'CONTAINED':
                updates['status'] = 'CLOSED'
                updates['resolution_classification'] = \
                    'confirmed_security_incident'
            elif disposition == 'FALSE_POSITIVE':
                updates['status'] = 'CLOSED'
                updates['resolution_classification'] = \
                    'false_positive'
            elif row['acked_at']:
                updates['status'] = 'ACKNOWLEDGED'
            else:
                updates['status'] = 'NEW'
            result['statuses_mapped'] += 1
        detected = parse_ts(row['detected_at']) or parse_ts(
            row['first_seen'])
        if not row['detected_at'] and detected:
            updates['detected_at'] = _iso(detected)
        if not row['priority']:
            updates['priority'] = priority_for_severity(
                row['severity'])
        if not row['first_evidence_at']:
            first = None
            try:
                found = conn.execute(
                    'SELECT MIN(e.received_at) ts FROM events e '
                    'JOIN incident_events ie ON ie.event_id=e.id '
                    'WHERE ie.incident_id=?',
                    (row['id'],)).fetchone()
                first = parse_ts(found['ts']) if found else None
            except sqlite3.OperationalError:
                first = None
            chosen = first or detected
            if chosen:
                updates['first_evidence_at'] = _iso(chosen)
        history = []
        try:
            history = conn.execute(
                'SELECT disposition, created_at FROM '
                'triage_history WHERE incident_id=? ORDER BY id',
                (row['id'],)).fetchall()
        except sqlite3.OperationalError:
            history = []
        acked = contained = resolved = None
        reopened = 0
        previous = 'OPEN'
        for entry in history:
            disposition = entry['disposition']
            when = entry['created_at']
            if disposition != 'OPEN' and acked is None:
                acked = when
            if disposition == 'CONTAINED' and contained is None:
                contained = when
            if disposition in CLOSED_DISPOSITIONS \
                    and resolved is None:
                resolved = when
            if previous in CLOSED_DISPOSITIONS \
                    and disposition in OPEN_DISPOSITIONS:
                reopened += 1
                resolved = None
            previous = disposition
        if row['disposition'] not in CLOSED_DISPOSITIONS:
            resolved = None
        if not row['acked_at'] and acked:
            updates['acked_at'] = acked
        if not row['contained_at'] and contained:
            updates['contained_at'] = contained
        if not row['resolved_at'] and resolved:
            updates['resolved_at'] = resolved
        if reopened > (row['reopened_count'] or 0):
            updates['reopened_count'] = reopened
        if 'closed_at' in keys and not row['closed_at'] \
                and updates.get('status') == 'CLOSED':
            closed = updates.get('resolved_at') or row['resolved_at']
            if closed:
                updates['closed_at'] = closed
        if detected and (not row['sla_ack_due']
                         or not row['sla_resolve_due']):
            ack_due, resolve_due = sla_due_times(
                row['severity'], detected, cfg)
            if not row['sla_ack_due']:
                updates['sla_ack_due'] = ack_due
            if not row['sla_resolve_due']:
                updates['sla_resolve_due'] = resolve_due
        if updates:
            assignments = ', '.join(f'{name}=?' for name in updates)
            conn.execute(
                f'UPDATE incidents SET {assignments} WHERE id=?',
                list(updates.values()) + [row['id']])
            result['incidents'] += 1
    result['assets_discovered'] = discover_assets_from_events(
        conn, cfg=cfg)
    return result


# ---------------------------------------------------------------------
# Disposition transitions, assignment, priority, notes, links
# ---------------------------------------------------------------------

def apply_transition(conn, incident, status: str, actor: str,
                     classification: str = '',
                     explanation: str = '', notes: str = '',
                     now: Optional[datetime] = None,
                     cfg: Optional[dict] = None) -> dict:
    """Move one incident through the guarded lifecycle.

    NEW -> ACKNOWLEDGED -> INVESTIGATING -> RESOLVED -> CLOSED
    (resolving directly from NEW/ACKNOWLEDGED is allowed).
    Resolving or closing requires a classification (false
    positive / benign true positive / confirmed security
    incident) and a written explanation; closing reuses the
    stored verdict when none is supplied. Reopening
    (RESOLVED/CLOSED -> INVESTIGATING) requires a reason,
    increments reopened_count, clears resolved/closed stamps
    and restarts the resolve SLA clock. First acknowledgement
    stamps acked_at once (MTTA = first touch, preserved across
    reopens). The legacy disposition mirror, triage_history and
    audit log are written in the caller's transaction.
    """
    status = str(status or '').strip().upper()
    if status not in STATUSES:
        raise CaseError('Status must be one of '
                        + ', '.join(STATUSES) + '.')
    # Optimistic locking (pre-push audit): the caller's snapshot
    # may be stale (another analyst/system transition committed
    # after it was read). Re-read the row; if its effective status
    # no longer matches the snapshot, refuse instead of silently
    # overwriting classification/explanation/resolved_at. The
    # UPDATE below is additionally conditional on the snapshot's
    # raw status+disposition, closing the race between this
    # re-read and the write.
    snapshot_previous = incident_status(incident)
    fresh = None
    try:
        fresh = conn.execute(
            'SELECT * FROM incidents WHERE id=?',
            (incident['id'],)).fetchone()
    except Exception:
        fresh = None
    if fresh is not None:
        if incident_status(fresh) != snapshot_previous:
            raise CaseError(
                'Conflict: this incident was changed by someone '
                f'else (it is now '
                f'{STATUS_LABELS[incident_status(fresh)]}). '
                'Reload the incident and repeat the action; '
                'nothing was overwritten.')
        incident = fresh
    previous = incident_status(incident)
    if status == previous:
        raise CaseError(
            f'Incident is already {STATUS_LABELS[status]}.')
    if status not in TRANSITIONS.get(previous, ()):
        raise CaseError(
            f'Cannot move {STATUS_LABELS[previous]} -> '
            f'{STATUS_LABELS[status]}. Allowed: '
            + ', '.join(STATUS_LABELS[t]
                        for t in TRANSITIONS.get(previous, ()))
            + '.')
    keys = incident.keys()
    stored_class = (incident['resolution_classification']
                    if 'resolution_classification' in keys else '')
    stored_expl = (incident['resolution_explanation']
                   if 'resolution_explanation' in keys else '')
    classification = str(classification or '').strip()
    explanation = redact_text(str(explanation or '').strip())[:2000]
    reopened = previous in ('RESOLVED', 'CLOSED') \
        and status == 'INVESTIGATING'
    if status in ('RESOLVED', 'CLOSED'):
        classification = classification or stored_class
        explanation = explanation or stored_expl
        if classification not in CLASSIFICATIONS:
            raise CaseError(
                'Choose a resolution classification: False '
                'Positive, Benign True Positive or Confirmed '
                'Security Incident.')
        if not explanation:
            raise CaseError(
                'Write a resolution explanation: what was '
                'checked and why this verdict is right.')
    if reopened and not (explanation or str(notes or '').strip()):
        raise CaseError('Write why this incident is reopening.')
    now = now or datetime.now(timezone.utc)
    stamp = _iso(now)
    updates = {'status': status}
    acked = incident['acked_at'] if 'acked_at' in keys else None
    if status != 'NEW' and not acked:
        updates['acked_at'] = stamp
    if status == 'RESOLVED':
        updates['resolved_at'] = stamp
        updates['closed_at'] = None
        updates['resolution_classification'] = classification
        updates['resolution_explanation'] = explanation
        if classification == 'confirmed_security_incident':
            updates['contained_at'] = stamp
    elif status == 'CLOSED':
        updates['closed_at'] = stamp
        if not (incident['resolved_at']
                if 'resolved_at' in keys else None):
            updates['resolved_at'] = stamp
        updates['resolution_classification'] = classification
        updates['resolution_explanation'] = explanation
    elif reopened:
        updates['reopened_count'] = (
            (incident['reopened_count'] or 0) + 1
            if 'reopened_count' in keys else 1)
        updates['resolved_at'] = None
        updates['closed_at'] = None
        updates['contained_at'] = None
        updates['resolution_classification'] = ''
        updates['resolution_explanation'] = ''
        _ack, resolve_due = sla_due_times(
            incident['severity'], now, cfg)
        updates['sla_resolve_due'] = resolve_due
    effective_class = updates.get('resolution_classification',
                                  stored_class)
    updates['disposition'] = legacy_disposition(
        status, effective_class if status in ('RESOLVED',
                                              'CLOSED') else '')
    # Only write columns that exist (unmigrated DBs called
    # directly keep working with the legacy subset).
    writable = {k: v for k, v in updates.items() if k in keys}
    assignments = ', '.join(f'{name}=?' for name in writable)
    # Conditional update on the expected current raw
    # status+disposition (optimistic lock): zero rows updated
    # means a concurrent transition won; report a conflict and
    # write no history/audit for the losing transition.
    guard_sql, guard_params = '', []
    if 'status' in keys and 'disposition' in keys:
        guard_sql = (' AND COALESCE(status,\'\')=?'
                     ' AND COALESCE(disposition,\'\')=?')
        guard_params = [incident['status'] or '',
                        incident['disposition'] or '']
    cursor = conn.execute(
        f'UPDATE incidents SET {assignments} WHERE id=?{guard_sql}',
        list(writable.values()) + [incident['id']] + guard_params)
    if guard_sql and cursor.rowcount != 1:
        raise CaseError(
            'Conflict: this incident was changed by someone else '
            'while this action was being saved. Reload the '
            'incident and repeat the action; nothing was '
            'overwritten.')
    history_notes = redact_text(
        str(notes or explanation or ''))[:2000]
    try:
        conn.execute(
            'INSERT INTO triage_history(incident_id,analyst,'
            'disposition,notes,created_at,status,classification) '
            'VALUES(?,?,?,?,?,?,?)',
            (incident['id'], actor, updates['disposition'],
             history_notes, stamp, status,
             effective_class if status in ('RESOLVED', 'CLOSED')
             else ''))
    except sqlite3.OperationalError:
        conn.execute(
            'INSERT INTO triage_history(incident_id,analyst,'
            'disposition,notes,created_at) VALUES(?,?,?,?,?)',
            (incident['id'], actor, updates['disposition'],
             history_notes, stamp))
    audit(conn, actor, 'incident_status_changed',
          f'incident={incident["id"]} {previous}->{status}'
          + (f' classification={effective_class}'
             if status in ('RESOLVED', 'CLOSED') else '')
          + (' reopened' if reopened else ''))
    return {'previous': previous, 'status': status,
            'disposition': updates['disposition'],
            'reopened': reopened, **updates}


def apply_disposition(conn, incident, disposition: str, actor: str,
                      notes: str = '',
                      now: Optional[datetime] = None,
                      cfg: Optional[dict] = None) -> dict:
    """Legacy disposition entry point, mapped onto the lifecycle.

    INVESTIGATING -> INVESTIGATING; CONTAINED -> RESOLVED as a
    confirmed security incident; FALSE_POSITIVE -> RESOLVED as a
    false positive (notes become the required explanation);
    OPEN -> reopen to INVESTIGATING from RESOLVED/CLOSED, or
    acknowledge from NEW. Guards still apply: an invalid legacy
    move raises CaseError instead of silently succeeding.
    """
    if disposition not in OPEN_DISPOSITIONS + CLOSED_DISPOSITIONS:
        raise CaseError('bad disposition')
    current = incident_status(incident)
    if disposition == 'INVESTIGATING':
        return apply_transition(conn, incident, 'INVESTIGATING',
                                actor, notes=notes, now=now,
                                cfg=cfg)
    if disposition == 'CONTAINED':
        return apply_transition(
            conn, incident, 'RESOLVED', actor,
            classification='confirmed_security_incident',
            explanation=notes, notes=notes, now=now, cfg=cfg)
    if disposition == 'FALSE_POSITIVE':
        return apply_transition(
            conn, incident, 'RESOLVED', actor,
            classification='false_positive',
            explanation=notes, notes=notes, now=now, cfg=cfg)
    # OPEN
    if current in ('RESOLVED', 'CLOSED'):
        return apply_transition(conn, incident, 'INVESTIGATING',
                                actor, explanation=notes,
                                notes=notes, now=now, cfg=cfg)
    if current == 'NEW':
        return apply_transition(conn, incident, 'ACKNOWLEDGED',
                                actor, notes=notes, now=now,
                                cfg=cfg)
    raise CaseError(
        f'Incident is already active ({STATUS_LABELS[current]}); '
        'OPEN is not a lifecycle state any more.')


def assignable_users(conn, target_id) -> list:
    """Admin/Analyst users who can see ``target_id`` (Admins see
    every target; Analysts need an assignment). Disabled users
    are never assignable. NULL-target incidents: Admins only."""
    rows = conn.execute(
        "SELECT id, username, role FROM users WHERE disabled=0 "
        "AND role IN ('Admin','Analyst') ORDER BY username"
    ).fetchall()
    out = []
    for row in rows:
        if row['role'] == 'Admin':
            out.append(dict(row))
        elif target_id is not None and conn.execute(
                'SELECT 1 FROM user_targets WHERE user_id=? '
                'AND target_id=?',
                (row['id'], target_id)).fetchone():
            out.append(dict(row))
    return out


def assign_incident(conn, incident, assignee_id, actor: str):
    """Assign (or unassign with None). The assignee must be able
    to see the incident's target; anything else is refused so a
    case is never handed to someone who cannot open it."""
    if assignee_id in (None, '', 0):
        conn.execute(
            'UPDATE incidents SET assignee_id=NULL WHERE id=?',
            (incident['id'],))
        audit(conn, actor, 'incident_unassigned',
              f'incident={incident["id"]}')
        return None
    allowed = {u['id']: u for u in assignable_users(
        conn, incident['target_id'])}
    try:
        assignee_id = int(assignee_id)
    except (TypeError, ValueError):
        raise CaseError('That assignee is not valid.')
    if assignee_id not in allowed:
        raise CaseError(
            "That user cannot see this incident's target, so the case cannot be assigned to them.")
    conn.execute('UPDATE incidents SET assignee_id=? WHERE id=?',
                 (assignee_id, incident['id']))
    audit(conn, actor, 'incident_assigned',
          f'incident={incident["id"]} assignee='
          f'{allowed[assignee_id]["username"]}')
    # Notify through the existing outbox in the same transaction.
    # Channels are target/global (there is no per-user channel),
    # so the message routes like other incident notifications
    # and names the assignee; a broken channel never fails the
    # assignment itself.
    try:
        notify.enqueue(
            conn, 'incident_assigned',
            target_id=incident['target_id'],
            severity=incident['severity'],
            title=incident['title'],
            text=(f"[{incident['severity'].upper()}] "
                  f"INC-{incident['id']} assigned to "
                  f"{allowed[assignee_id]['username']} by "
                  f"{actor}: {incident['title']}\n"
                  f"{notify.incident_link(incident['id'], notify.resolve_config())}"),
            link=notify.incident_link(
                incident['id'], notify.resolve_config()),
            dedup_base=(f"incident:{incident['id']}:assigned:"
                        f"{assignee_id}:{now_iso()}"),
            incident_id=incident['id'],
            risk=incident['risk_score'],
            mitre=incident['mitre'] or '',
            synthetic=bool(incident['synthetic']))
    except Exception as exc:
        try:
            audit(conn, 'system', 'notification_enqueue_failed',
                  f'incident={incident["id"]} '
                  f'error={type(exc).__name__}')
        except Exception:
            pass
    return allowed[assignee_id]


def set_priority(conn, incident, priority: str, actor: str) -> str:
    if priority not in PRIORITIES:
        raise CaseError('Priority must be P1, P2, P3 or P4.')
    conn.execute('UPDATE incidents SET priority=? WHERE id=?',
                 (priority, incident['id']))
    audit(conn, actor, 'incident_priority',
          f'incident={incident["id"]} priority={priority}')
    return priority


def add_note(conn, incident_id: int, author, body: str,
             now: Optional[datetime] = None) -> int:
    """Append one immutable note. Corrections are new notes; the
    database triggers forbid UPDATE/DELETE like the audit log.
    ``author`` is a user row/dict or a plain name ('system')."""
    text = redact_text(str(body or '').strip())[:4000]
    if not text:
        raise CaseError('Write the note first.')
    if isinstance(author, (dict, sqlite3.Row)):
        author_id, author_name = author['id'], author['username']
    else:
        author_id, author_name = None, str(author or 'system')
    cur = conn.execute(
        'INSERT INTO incident_notes(incident_id,author_id,author,'
        'body,created_at) VALUES(?,?,?,?,?)',
        (incident_id, author_id, author_name, text,
         _iso(now or datetime.now(timezone.utc))))
    audit(conn, author_name, 'incident_note_added',
          f'incident={incident_id} note={cur.lastrowid}')
    return cur.lastrowid


def list_notes(conn, incident_id: int) -> list:
    try:
        rows = conn.execute(
            'SELECT * FROM incident_notes WHERE incident_id=? '
            'ORDER BY created_at, id', (incident_id,)).fetchall()
    except sqlite3.OperationalError:
        return []
    out = [dict(r) for r in rows]
    # Historical system notes were bilingual; present English
    # only. Analyst-written notes are shown exactly as written.
    from .detection import present_text  # lazy: cycle
    for note in out:
        if note.get('author') == 'system':
            note['body'] = present_text(note.get('body'))
    return out


def _canonical_pair(a: int, b: int) -> tuple:
    return (a, b) if a < b else (b, a)


def link_incidents(conn, incident, other_id, actor: str,
                   scope) -> dict:
    """Manually link two incidents. Both must be inside the
    actor's scope; an out-of-scope other incident is refused
    without confirming it exists."""
    try:
        other_id = int(other_id)
    except (TypeError, ValueError):
        raise CaseError('Give the other incident id.')
    if other_id == incident['id']:
        raise CaseError('An incident cannot link to itself.')
    other = conn.execute('SELECT * FROM incidents WHERE id=?',
                         (other_id,)).fetchone()
    if other is None or not scopemod.can_see(
            scope, other['target_id']):
        raise CaseError('That incident is not available in your scope.')
    first, second = _canonical_pair(incident['id'], other_id)
    cur = conn.execute(
        'INSERT OR IGNORE INTO incident_links(incident_id,'
        'linked_incident_id,created_by,created_at) '
        'VALUES(?,?,?,?)',
        (first, second, actor, now_iso()))
    if cur.rowcount:
        audit(conn, actor, 'incident_linked',
              f'incident={first} linked={second}')
    return {'incident_id': first, 'linked_incident_id': second,
            'created': bool(cur.rowcount)}


def unlink_incidents(conn, incident, other_id, actor: str) -> bool:
    try:
        other_id = int(other_id)
    except (TypeError, ValueError):
        return False
    first, second = _canonical_pair(incident['id'], other_id)
    cur = conn.execute(
        'DELETE FROM incident_links WHERE incident_id=? '
        'AND linked_incident_id=?', (first, second))
    if cur.rowcount:
        audit(conn, actor, 'incident_unlinked',
              f'incident={first} linked={second}')
    return bool(cur.rowcount)


def linked_incidents(conn, incident_id: int, scope) -> list:
    """Linked incidents visible in ``scope`` (a link to an
    out-of-scope incident is hidden, not leaked)."""
    try:
        rows = conn.execute(
            'SELECT i.*, t.name AS target_name, l.created_by, '
            'l.created_at AS linked_at FROM incident_links l '
            'JOIN incidents i ON i.id = CASE '
            'WHEN l.incident_id=? THEN l.linked_incident_id '
            'ELSE l.incident_id END '
            'LEFT JOIN targets t ON t.id=i.target_id '
            'WHERE l.incident_id=? OR l.linked_incident_id=? '
            'ORDER BY i.id DESC',
            (incident_id, incident_id, incident_id)).fetchall()
    except sqlite3.OperationalError:
        return []
    return [dict(r) for r in rows
            if scopemod.can_see(scope, r['target_id'])]


def link_suggestions(conn, incident, scope, limit: int = 5) -> list:
    """Same-entity incidents in scope that are not linked yet:
    same user, source IP or service on a visible target."""
    clauses, params = [], []
    for column in ('username', 'source_ip', 'service'):
        value = incident[column] if column in incident.keys() else ''
        if value:
            clauses.append(f'i.{column}=?')
            params.append(value)
    if not clauses:
        return []
    scope_clause, scope_params = scopemod.clause('i.target_id',
                                                  scope)
    rows = conn.execute(
        'SELECT i.id, i.title, i.severity, i.disposition, '
        'i.status, '
        'i.target_id, t.name AS target_name FROM incidents i '
        'LEFT JOIN targets t ON t.id=i.target_id '
        f'WHERE {scope_clause} AND i.id<>? '
        f'AND ({" OR ".join(clauses)}) '
        'AND i.id NOT IN (SELECT linked_incident_id FROM '
        'incident_links WHERE incident_id=? UNION SELECT '
        'incident_id FROM incident_links '
        'WHERE linked_incident_id=?) '
        'ORDER BY i.id DESC LIMIT ?',
        scope_params + [incident['id']] + params
        + [incident['id'], incident['id'], limit]).fetchall()
    return [dict(r) for r in rows]


def incident_timeline(conn, incident_id: int) -> list:
    """Merged case timeline: linked events, notes and triage
    transitions, oldest first. Used on the detail page and in
    exports."""
    items = []
    for row in conn.execute(
            'SELECT e.* FROM events e JOIN incident_events ie '
            'ON ie.event_id=e.id WHERE ie.incident_id=?',
            (incident_id,)):
        keys = row.keys()
        items.append({
            'kind': 'event', 'ts': row['received_at'] or row['ts'],
            'event_id': row['id'], 'event_type': row['event_type'],
            'username': row['username'],
            'source_ip': row['source_ip'],
            'service': row['service'],
            'http_method': row['http_method']
            if 'http_method' in keys else '',
            'path_template': row['path_template']
            if 'path_template' in keys else '',
            'http_status': row['http_status']
            if 'http_status' in keys else None,
            'web_category': row['web_category']
            if 'web_category' in keys else '',
            'web_pattern': row['web_pattern']
            if 'web_pattern' in keys else '',
            'web_confidence': row['web_confidence']
            if 'web_confidence' in keys else '',
            'request_id': row['request_id']
            if 'request_id' in keys else '',
            'session_id_hash': row['session_id_hash']
            if 'session_id_hash' in keys else '',
            'evidence': redact_text(str(row['evidence'] or '')),
        })
    for note in list_notes(conn, incident_id):
        items.append({'kind': 'note', 'ts': note['created_at'],
                      'author': note['author'],
                      'body': note['body']})
    from .detection import present_text  # lazy: cycle
    for row in conn.execute(
            'SELECT * FROM triage_history WHERE incident_id=?',
            (incident_id,)):
        tkeys = row.keys()
        items.append({
            'kind': 'triage', 'ts': row['created_at'],
            'author': row['analyst'],
            'disposition': row['disposition'],
            'status': row['status'] if 'status' in tkeys else '',
            'classification': row['classification']
            if 'classification' in tkeys else '',
            'body': (present_text(row['notes'])
                     if row['analyst'] == 'system'
                     else row['notes'])})
    items.sort(key=lambda item: (item['ts'] or '', item['kind']))
    return items


def incident_audit(conn, incident_id: int, limit: int = 100) -> list:
    """Audit-log rows that mention this incident, newest first.

    Detail strings are written as ``incident=<id> ...`` or the
    legacy ``incident <id> -> ...``; matching uses exact ids with
    delimiters so INC-1 never matches INC-12. Linked-incident
    rows (``linked=<id>``) are included too.
    """
    ident = str(int(incident_id))
    try:
        rows = conn.execute(
            'SELECT * FROM audit_log WHERE detail=? OR detail=? '
            'OR detail LIKE ? OR detail LIKE ? OR detail LIKE ? '
            'OR detail LIKE ? ORDER BY id DESC LIMIT ?',
            (f'incident={ident}', f'incident {ident}',
             f'incident={ident} %', f'incident {ident} %',
             f'% linked={ident}', f'% linked={ident} %',
             limit)).fetchall()
    except sqlite3.OperationalError:
        return []
    return [dict(r) for r in rows]


def evidence_view(conn, incident) -> dict:
    """Creation snapshot when present; otherwise the current
    linked evidence, labelled as such (pre-Phase-7 incidents)."""
    raw = incident['evidence_snapshot'] \
        if 'evidence_snapshot' in incident.keys() else None
    if raw:
        try:
            snapshot = json.loads(raw)
            return {'snapshot': True, 'data': snapshot}
        except ValueError:
            pass
    events = []
    for row in conn.execute(
            'SELECT e.* FROM events e JOIN incident_events ie '
            'ON ie.event_id=e.id WHERE ie.incident_id=? '
            'ORDER BY e.received_at, e.id', (incident['id'],)):
        snap = _event_snapshot(conn, row['id'])
        if snap:
            events.append(snap)
    return {'snapshot': False, 'data': {
        'captured_at': None,
        'event_ids': [e['id'] for e in events],
        'events': events,
        'incident': {'title': incident['title'],
                     'severity': incident['severity']}}}


# ---------------------------------------------------------------------
# SLA state, breach check, metrics
# ---------------------------------------------------------------------

def sla_state(incident, now: Optional[datetime] = None) -> dict:
    """Breach flags for badges. A breach is late acknowledgement
    (acked after the ack due time, or still OPEN past it) or late
    resolution (resolved after the resolve due time, or still
    open past it)."""
    now = now or datetime.now(timezone.utc)
    keys = incident.keys() if hasattr(incident, 'keys') else incident
    get = (lambda name: incident[name] if name in keys else None)
    ack_due, resolve_due = parse_ts(get('sla_ack_due')), parse_ts(
        get('sla_resolve_due'))
    acked, resolved = parse_ts(get('acked_at')), parse_ts(
        get('resolved_at'))
    status = get('status')
    if status not in STATUSES:
        disposition = get('disposition') or 'OPEN'
        status = ('INVESTIGATING' if disposition == 'INVESTIGATING'
                  else 'CLOSED' if disposition in CLOSED_DISPOSITIONS
                  else 'ACKNOWLEDGED' if acked else 'NEW')
    ack_breach = bool(ack_due and (
        (acked and acked > ack_due)
        or (not acked and status == 'NEW' and now > ack_due)))
    resolve_breach = bool(resolve_due and (
        (resolved and resolved > resolve_due)
        or (not resolved and status in ACTIVE_STATUSES
            and now > resolve_due)))
    return {'ack_breach': ack_breach,
            'resolve_breach': resolve_breach,
            'breached': ack_breach or resolve_breach,
            'ack_due': get('sla_ack_due'),
            'resolve_due': get('sla_resolve_due')}


def check_sla_breaches(conn, cfg: Optional[dict] = None,
                       now: Optional[datetime] = None) -> dict:
    """Notify once per breached SLA clock (deduped by due time,
    primary + secondary channels). Worker/CLI callable; the
    caller commits. Complements the Phase 3 ack escalation,
    which re-notifies critical/high every interval; this is the
    one-shot breach record for every severity."""
    now = now or datetime.now(timezone.utc)
    result = {'ack_breaches': 0, 'resolve_breaches': 0,
              'notifications': 0}
    try:
        rows = conn.execute(
            'SELECT * FROM incidents WHERE '
            "(CASE WHEN COALESCE(status,'') IN ('','NEW') AND disposition='INVESTIGATING' THEN 'INVESTIGATING' WHEN COALESCE(status,'') IN ('','NEW') AND disposition IN ('CONTAINED','FALSE_POSITIVE') THEN 'CLOSED' WHEN COALESCE(status,'')='' THEN 'NEW' ELSE status END) IN "
            "('NEW','ACKNOWLEDGED','INVESTIGATING')").fetchall()
    except sqlite3.OperationalError:
        return result
    for row in rows:
        if 'sla_ack_due' not in row.keys():
            continue
        state = sla_state(row, now)
        checks = []
        if incident_status(row) == 'NEW' and state['ack_breach'] \
                and not row['acked_at']:
            checks.append(('ack', row['sla_ack_due']))
        if state['resolve_breach'] and not row['resolved_at']:
            checks.append(('resolve', row['sla_resolve_due']))
        for kind, due in checks:
            inserted = notify.enqueue_incident(
                conn, row['id'], 'sla_breach',
                dedup_suffix=f':sla-{kind}:{due}',
                include_secondary=True, now=now)
            result[f'{kind}_breaches'] += 1
            result['notifications'] += len(inserted)
    return result


def metrics(conn, scope, now: Optional[datetime] = None) -> dict:
    """Scoped case metrics for the Overview, aggregated in SQL
    (v4 Phase 2: no full incident-table load on every refresh).

    MTTA = mean(acked_at - detected_at) over acknowledged (first touch; ack is its own lifecycle state)
    incidents; MTTR = mean(resolved_at - detected_at) over
    resolved incidents; breach count = incidents that breached
    either SLA clock (late or currently overdue, same definition
    as sla_state); open by age = active (NEW/ACKNOWLEDGED/INVESTIGATING) incidents
    bucketed by detected age. ``None`` means honestly not enough
    data yet. Unparseable timestamps are excluded by julianday()
    returning NULL, exactly as the old Python filter excluded
    them."""
    now = now or datetime.now(timezone.utc)
    clause, params = scopemod.clause('target_id', scope)
    # Phase 10: self-test incidents are pipeline checks, not
    # case metrics.
    where = (f'{clause} AND COALESCE(target_id,-1) NOT IN '
             '(SELECT id FROM targets WHERE is_selftest=1)')
    empty = {
        'mtta_hours': None, 'mtta_n': 0,
        'mttr_hours': None, 'mttr_n': 0,
        'sla_breach_count': 0, 'open_n': 0,
        'open_by_age': [{'label': label, 'n': 0} for label in
                        ('< 1h', '1h–24h', '1d–7d', '> 7d')],
        'open_by_priority': {p: 0 for p in PRIORITIES},
        'unassigned_open': 0, 'reopened_total': 0,
    }
    start_expr = 'COALESCE(detected_at, first_seen)'
    try:
        row = conn.execute(
            'SELECT '
            f'AVG(CASE WHEN julianday(acked_at) >= '
            f'julianday({start_expr}) THEN '
            f'(julianday(acked_at) - julianday({start_expr})) '
            '* 24 END) mtta, '
            f'SUM(julianday(acked_at) >= julianday({start_expr})) '
            'mtta_n, '
            f'AVG(CASE WHEN julianday(resolved_at) >= '
            f'julianday({start_expr}) THEN '
            f'(julianday(resolved_at) - julianday({start_expr})) '
            '* 24 END) mttr, '
            f'SUM(julianday(resolved_at) >= '
            f'julianday({start_expr})) mttr_n, '
            'SUM('
            '(sla_ack_due IS NOT NULL AND ('
            '(acked_at IS NOT NULL AND '
            'julianday(acked_at) > julianday(sla_ack_due)) OR '
            "(acked_at IS NULL AND (CASE WHEN COALESCE(status,'') IN ('','NEW') AND disposition='INVESTIGATING' THEN 'INVESTIGATING' WHEN COALESCE(status,'') IN ('','NEW') AND disposition IN ('CONTAINED','FALSE_POSITIVE') THEN 'CLOSED' WHEN COALESCE(status,'')='' THEN 'NEW' ELSE status END)='NEW' AND "
            'julianday(?) > julianday(sla_ack_due)))) OR '
            '(sla_resolve_due IS NOT NULL AND ('
            '(resolved_at IS NOT NULL AND '
            'julianday(resolved_at) > julianday(sla_resolve_due)) OR '
            "(resolved_at IS NULL AND (CASE WHEN COALESCE(status,'') IN ('','NEW') AND disposition='INVESTIGATING' THEN 'INVESTIGATING' WHEN COALESCE(status,'') IN ('','NEW') AND disposition IN ('CONTAINED','FALSE_POSITIVE') THEN 'CLOSED' WHEN COALESCE(status,'')='' THEN 'NEW' ELSE status END) IN "
            "('NEW','ACKNOWLEDGED','INVESTIGATING') AND "
            'julianday(?) > julianday(sla_resolve_due))))) '
            'breaches, '
            "SUM((CASE WHEN COALESCE(status,'') IN ('','NEW') AND disposition='INVESTIGATING' THEN 'INVESTIGATING' WHEN COALESCE(status,'') IN ('','NEW') AND disposition IN ('CONTAINED','FALSE_POSITIVE') THEN 'CLOSED' WHEN COALESCE(status,'')='' THEN 'NEW' ELSE status END) IN ('NEW','ACKNOWLEDGED','INVESTIGATING')) open_n, "
            "SUM((CASE WHEN COALESCE(status,'') IN ('','NEW') AND disposition='INVESTIGATING' THEN 'INVESTIGATING' WHEN COALESCE(status,'') IN ('','NEW') AND disposition IN ('CONTAINED','FALSE_POSITIVE') THEN 'CLOSED' WHEN COALESCE(status,'')='' THEN 'NEW' ELSE status END) IN ('NEW','ACKNOWLEDGED','INVESTIGATING') AND "
            'assignee_id IS NULL) unassigned_open, '
            'SUM(COALESCE(reopened_count,0)) reopened_total '
            f'FROM incidents WHERE {where}',
            [_iso(now), _iso(now)] + params).fetchone()
        age = conn.execute(
            'SELECT '
            'SUM(age>=0 AND age<3600) a0, '
            'SUM(age>=3600 AND age<86400) a1, '
            'SUM(age>=86400 AND age<604800) a2, '
            'SUM(age>=604800) a3 FROM ('
            f'SELECT (julianday(?) - julianday({start_expr})) '
            '* 86400 age '
            f'FROM incidents WHERE {where} '
            "AND (CASE WHEN COALESCE(status,'') IN ('','NEW') AND disposition='INVESTIGATING' THEN 'INVESTIGATING' WHEN COALESCE(status,'') IN ('','NEW') AND disposition IN ('CONTAINED','FALSE_POSITIVE') THEN 'CLOSED' WHEN COALESCE(status,'')='' THEN 'NEW' ELSE status END) IN ('NEW','ACKNOWLEDGED','INVESTIGATING'))",
            [_iso(now)] + params).fetchone()
        by_priority = {p: 0 for p in PRIORITIES}
        for r in conn.execute(
                'SELECT priority, COUNT(*) n FROM incidents '
                f'WHERE {where} '
                "AND (CASE WHEN COALESCE(status,'') IN ('','NEW') AND disposition='INVESTIGATING' THEN 'INVESTIGATING' WHEN COALESCE(status,'') IN ('','NEW') AND disposition IN ('CONTAINED','FALSE_POSITIVE') THEN 'CLOSED' WHEN COALESCE(status,'')='' THEN 'NEW' ELSE status END) IN ('NEW','ACKNOWLEDGED','INVESTIGATING') "
                'GROUP BY priority', params):
            if r['priority'] in by_priority:
                by_priority[r['priority']] = r['n']
    except sqlite3.OperationalError:
        return empty
    return {
        'mtta_hours': (round(row['mtta'], 2)
                       if row['mtta'] is not None else None),
        'mtta_n': row['mtta_n'] or 0,
        'mttr_hours': (round(row['mttr'], 2)
                       if row['mttr'] is not None else None),
        'mttr_n': row['mttr_n'] or 0,
        'sla_breach_count': row['breaches'] or 0,
        'open_n': row['open_n'] or 0,
        'open_by_age': [
            {'label': label, 'n': age[key] or 0}
            for label, key in (('< 1h', 'a0'), ('1h–24h', 'a1'),
                               ('1d–7d', 'a2'), ('> 7d', 'a3'))],
        'open_by_priority': by_priority,
        'unassigned_open': row['unassigned_open'] or 0,
        'reopened_total': row['reopened_total'] or 0,
    }


def discover_asset(conn, target_id, service: str,
                   now: Optional[datetime] = None,
                   cfg: Optional[dict] = None) -> Optional[int]:
    """Record one seen (target, service) as an unconfirmed asset
    (or refresh last_seen_at). Returns the asset id, or None for
    an unknown/empty service. Caller commits."""
    service = str(service or '').strip().lower()
    if target_id is None or service not in services.SERVICES:
        return None
    cfg = cfg or resolve_config()
    stamp = _iso(now or datetime.now(timezone.utc))
    try:
        conn.execute(
            'INSERT INTO assets(target_id,service,criticality,'
            'data_class,expected_heartbeat_seconds,owner,'
            'discovered_at,confirmed,last_seen_at) '
            'VALUES(?,?,3,?,?,?,?,0,?) '
            'ON CONFLICT(target_id,service) DO UPDATE SET '
            "last_seen_at=MAX(COALESCE(last_seen_at,''),"
            'excluded.last_seen_at)',
            (target_id, service, 'internal',
             cfg['asset_default_heartbeat_seconds'], '', stamp,
             stamp))
        row = conn.execute(
            'SELECT id FROM assets WHERE target_id=? AND service=?',
            (target_id, service)).fetchone()
    except sqlite3.OperationalError:
        return None  # pre-Phase-7 database; migration adds table
    return row['id'] if row else None


def discover_assets_from_events(conn,
                                cfg: Optional[dict] = None) -> int:
    """Migration/startup discovery from services already present
    in stored events (unconfirmed, like ingest discovery)."""
    try:
        pairs = conn.execute(
            "SELECT target_id, service, MAX(received_at) last_seen "
            "FROM events WHERE service<>'' "
            'GROUP BY target_id, service').fetchall()
    except sqlite3.OperationalError:
        return 0
    created = 0
    for pair in pairs:
        before = conn.execute(
            'SELECT id FROM assets WHERE target_id=? AND service=?',
            (pair['target_id'], pair['service'])).fetchone() \
            if _table_exists(conn, 'assets') else None
        if before is not None:
            continue  # ingest maintains last_seen_at
        asset_id = discover_asset(
            conn, pair['target_id'], pair['service'],
            now=parse_ts(pair['last_seen']), cfg=cfg)
        if asset_id:
            created += 1
    return created


def _table_exists(conn, name: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,)).fetchone() is not None


def list_assets(conn, scope) -> list:
    clause, params = scopemod.clause('a.target_id', scope)
    try:
        rows = conn.execute(
            'SELECT a.*, t.name AS target_name FROM assets a '
            'LEFT JOIN targets t ON t.id=a.target_id '
            f'WHERE {clause} ORDER BY a.confirmed, t.name, a.service',
            params).fetchall()
    except sqlite3.OperationalError:
        return []
    return [dict(r) for r in rows]


def unconfirmed_asset_count(conn, scope) -> int:
    clause, params = scopemod.clause('target_id', scope)
    try:
        return conn.execute(
            'SELECT COUNT(*) n FROM assets WHERE confirmed=0 '
            f'AND {clause}', params).fetchone()['n']
    except sqlite3.OperationalError:
        return 0


def get_asset(conn, asset_id: int):
    try:
        return conn.execute('SELECT * FROM assets WHERE id=?',
                            (asset_id,)).fetchone()
    except sqlite3.OperationalError:
        return None


def update_asset(conn, asset_id: int, *, criticality, data_class,
                 expected_heartbeat_seconds, owner, confirmed,
                 actor: str, daily_budget_cost=None,
                 now: Optional[datetime] = None) -> dict:
    """Admin confirm/edit one asset (audited)."""
    asset = get_asset(conn, asset_id)
    if asset is None:
        raise CaseError('asset not found')
    try:
        criticality = int(criticality)
        heartbeat = int(expected_heartbeat_seconds)
    except (TypeError, ValueError):
        raise CaseError('Criticality and heartbeat must be numbers.')
    if not 1 <= criticality <= 5:
        raise CaseError('Criticality must be 1-5.')
    if data_class not in DATA_CLASSES:
        raise CaseError('Data class must be payment, pii, public '
                        'or internal.')
    if not 10 <= heartbeat <= 30 * 24 * 3600:
        raise CaseError('Expected heartbeat must be 10 seconds '
                        'to 30 days.')
    # Phase 10 daily cost budget: blank/None clears it; a set
    # budget must be a positive number (same unit as the
    # connector's cost_estimate).
    budget = None
    if daily_budget_cost not in (None, ''):
        try:
            budget = float(daily_budget_cost)
        except (TypeError, ValueError):
            raise CaseError(
                'Daily budget must be a number.')
        if budget <= 0:
            raise CaseError(
                'Daily budget must be positive, or blank for no budget.')
    stamp = _iso(now or datetime.now(timezone.utc))
    confirmed = 1 if confirmed else 0
    try:
        conn.execute(
            'UPDATE assets SET criticality=?, data_class=?, '
            'expected_heartbeat_seconds=?, owner=?, confirmed=?, '
            'confirmed_by=?, confirmed_at=?, '
            'daily_budget_cost=? WHERE id=?',
            (criticality, data_class, heartbeat,
             redact_text(str(owner or ''))[:128], confirmed,
             actor if confirmed else None,
             stamp if confirmed else None, budget, asset_id))
    except sqlite3.OperationalError:
        # Pre-Phase-10 database without the budget column.
        conn.execute(
            'UPDATE assets SET criticality=?, data_class=?, '
            'expected_heartbeat_seconds=?, owner=?, confirmed=?, '
            'confirmed_by=?, confirmed_at=? WHERE id=?',
            (criticality, data_class, heartbeat,
             redact_text(str(owner or ''))[:128], confirmed,
             actor if confirmed else None,
             stamp if confirmed else None, asset_id))
    audit(conn, actor, 'asset_confirmed' if confirmed
          else 'asset_updated',
          f'asset={asset_id} service={asset["service"]} '
          f'criticality={criticality} data_class={data_class}')
    return dict(get_asset(conn, asset_id))


def confirmed_asset(conn, target_id, service: str):
    if target_id is None or not service:
        return None
    try:
        return conn.execute(
            'SELECT * FROM assets WHERE target_id=? AND service=? '
            'AND confirmed=1', (target_id, service)).fetchone()
    except sqlite3.OperationalError:
        return None


def criticality_multiplier(conn, target_id, service: str) -> float:
    """Risk-points multiplier for a confirmed asset:
    criticality/3, so the default 3 is neutral (1.0), 5 weighs
    1.67x and 1 weighs 0.33x. Unconfirmed/unknown assets are
    neutral: discovery alone never changes scoring."""
    asset = confirmed_asset(conn, target_id, service)
    if asset is None:
        return 1.0
    return round(max(1, min(5, asset['criticality'])) / 3.0, 4)


def severity_floor(conn, rule_id: str, target_id, service: str,
                   severity: str,
                   cfg: Optional[dict] = None) -> str:
    """Apply the documented severity floor for specified rules on
    very critical confirmed assets. Never downgrades."""
    cfg = cfg or resolve_config()
    if not cfg['severity_floor_enabled'] \
            or rule_id not in SEVERITY_FLOOR_RULES:
        return severity
    asset = confirmed_asset(conn, target_id, service)
    if asset is None:
        return severity
    very_critical = asset['criticality'] >= 5 or (
        asset['criticality'] >= 4
        and asset['data_class'] in ('payment', 'pii'))
    if very_critical and SEVERITY_RANK.get(severity, 0) \
            < SEVERITY_RANK[SEVERITY_FLOOR]:
        return SEVERITY_FLOOR
    return severity


# ---------------------------------------------------------------------
# Maintenance windows + silence detection
# ---------------------------------------------------------------------

def create_maintenance_window(conn, *, target_id, service: str,
                              starts_at: str, ends_at: str,
                              reason: str, actor: str) -> int:
    service = str(service or '').strip().lower()
    if service and service not in services.SERVICES:
        raise CaseError('unknown service')
    start, end = parse_ts(starts_at), parse_ts(ends_at)
    if start is None or end is None or end <= start:
        raise CaseError('Maintenance window needs a start before its end (ISO times, UTC).')
    if not str(reason or '').strip():
        raise CaseError('Give a maintenance reason.')
    cur = conn.execute(
        'INSERT INTO maintenance_windows(target_id,service,'
        'starts_at,ends_at,reason,created_by,created_at) '
        'VALUES(?,?,?,?,?,?,?)',
        (target_id, service, _iso(start), _iso(end),
         redact_text(str(reason))[:500], actor, now_iso()))
    audit(conn, actor, 'maintenance_window_created',
          f'target={target_id} service={service or "all"} '
          f'{_iso(start)}..{_iso(end)}')
    return cur.lastrowid


def list_maintenance_windows(conn, scope) -> list:
    clause, params = scopemod.clause('m.target_id', scope)
    try:
        rows = conn.execute(
            'SELECT m.*, t.name AS target_name FROM '
            'maintenance_windows m LEFT JOIN targets t '
            f'ON t.id=m.target_id WHERE {clause} '
            'ORDER BY m.starts_at DESC', params).fetchall()
    except sqlite3.OperationalError:
        return []
    return [dict(r) for r in rows]


def delete_maintenance_window(conn, window_id: int,
                              actor: str) -> bool:
    cur = conn.execute(
        'DELETE FROM maintenance_windows WHERE id=?', (window_id,))
    if cur.rowcount:
        audit(conn, actor, 'maintenance_window_deleted',
              f'window={window_id}')
    return bool(cur.rowcount)


def _in_maintenance(conn, target_id, service: str,
                    now: datetime) -> bool:
    try:
        row = conn.execute(
            'SELECT 1 FROM maintenance_windows WHERE target_id=? '
            "AND (service='' OR service=?) AND starts_at<=? "
            'AND ends_at>? LIMIT 1',
            (target_id, service, _iso(now), _iso(now))).fetchone()
    except sqlite3.OperationalError:
        return False
    return row is not None


def asset_last_activity(conn, asset) -> Optional[datetime]:
    """Newest event for this asset's service on its target
    (heartbeats count when the sender tags them with the
    service). Falls back to confirmation/discovery time so a
    newly confirmed asset gets a full interval before alerting."""
    row = conn.execute(
        'SELECT MAX(received_at) ts FROM events WHERE target_id=? '
        'AND service=?', (asset['target_id'], asset['service'])
    ).fetchone()
    last = parse_ts(row['ts']) if row else None
    baseline = parse_ts(asset['confirmed_at']) or parse_ts(
        asset['discovered_at'])
    if last is None:
        return baseline
    if baseline and baseline > last:
        return baseline
    return last


def _open_silence_incident(conn, asset_id: int):
    try:
        return conn.execute(
            "SELECT * FROM incidents WHERE method=? AND asset_id=? "
            "AND (CASE WHEN COALESCE(status,'') IN ('','NEW') AND disposition='INVESTIGATING' THEN 'INVESTIGATING' WHEN COALESCE(status,'') IN ('','NEW') AND disposition IN ('CONTAINED','FALSE_POSITIVE') THEN 'CLOSED' WHEN COALESCE(status,'')='' THEN 'NEW' ELSE status END) IN ('NEW','ACKNOWLEDGED','INVESTIGATING') "
            'ORDER BY id DESC LIMIT 1',
            (SILENCE_RULE_ID, asset_id)).fetchone()
    except sqlite3.OperationalError:
        return None


def resolve_silence_for_activity(conn, target_id, service: str,
                                 now: Optional[datetime] = None
                                 ) -> list:
    """Auto-resolve open silence incidents for one asset when
    activity resumes: RESOLVED as a benign true positive (the
    silence was real; activity returning is the resolution;
    nothing was blocked) plus an explanatory note."""
    now = now or datetime.now(timezone.utc)
    asset = None
    try:
        asset = conn.execute(
            'SELECT * FROM assets WHERE target_id=? AND service=?',
            (target_id, service)).fetchone()
    except sqlite3.OperationalError:
        return []
    if asset is None:
        return []
    incident = _open_silence_incident(conn, asset['id'])
    if incident is None:
        return []
    apply_transition(
        conn, incident, 'RESOLVED', 'system',
        classification='benign_true_positive',
        explanation='Activity resumed for this service; '
                    'silence incident auto-resolved.',
        now=now)
    add_note(conn, incident['id'], 'system',
             'Auto-resolved: events/heartbeat for this service resumed. Nothing was blocked.', now=now)
    audit(conn, 'system', 'source_silent_resolved',
          f'incident={incident["id"]} asset={asset["id"]}')
    return [incident['id']]


def check_silence(conn, cfg: Optional[dict] = None,
                  now: Optional[datetime] = None) -> dict:
    """Open (or shadow-record) silence incidents for confirmed
    assets past their silence threshold, and auto-resolve ones
    whose activity resumed. One open silence incident per asset;
    maintenance windows suppress opening. Goes through
    detection._upsert_incident, so monitor mode, notifications,
    risk points and case fields all behave like any rule.
    Caller commits."""
    cfg = cfg or resolve_config()
    now = now or datetime.now(timezone.utc)
    result = {'checked': 0, 'opened': [], 'shadow_hits': 0,
              'resolved': [], 'suppressed_maintenance': 0,
              'suppressed_closed': 0}
    try:
        assets = conn.execute(
            'SELECT * FROM assets WHERE confirmed=1').fetchall()
    except sqlite3.OperationalError:
        return result
    from . import detection  # lazy: detection imports this module
    for asset in assets:
        result['checked'] += 1
        last = asset_last_activity(conn, asset)
        open_incident = _open_silence_incident(conn, asset['id'])
        if open_incident is not None:
            detected = parse_ts(open_incident['detected_at']) \
                or parse_ts(open_incident['first_seen'])
            if last and detected and last > detected:
                result['resolved'] += resolve_silence_for_activity(
                    conn, asset['target_id'], asset['service'],
                    now=now)
            continue
        if last is None:
            continue
        threshold = asset['expected_heartbeat_seconds'] \
            * cfg['silence_multiplier']
        silent_for = (now - last).total_seconds()
        if silent_for <= threshold:
            continue
        if _in_maintenance(conn, asset['target_id'],
                           asset['service'], now):
            result['suppressed_maintenance'] += 1
            continue
        severity = 'high' if asset['criticality'] >= 4 else 'medium'
        reasons = [
            f'Source silent: the {asset["service"]} service '
            f'on this target sent no events or heartbeat for '
            f'{int(silent_for)}s (expected every '
            f'{asset["expected_heartbeat_seconds"]}s, alert after '
            f'{cfg["silence_multiplier"]:g}x that). Silence can '
            'mean a broken connector, a stopped service, or '
            'logging switched off during an attack (Security '
            'Logging and Monitoring Failures). Nothing was '
            'blocked; check the source, then decide.',
        ]
        dedup_key = hashlib.sha256(
            f'silence|{asset["id"]}|{_iso(last)}'.encode()
        ).hexdigest()
        # A manually resolved/closed silence incident for this
        # exact silence period stays closed until activity
        # resumes and stops again (new last-activity = new key);
        # the generic closed-repeat fresh-generation rule must
        # not resurrect it every check.
        prior = conn.execute(
            'SELECT status FROM incidents WHERE dedup_key=?',
            (dedup_key,)).fetchone()
        if prior is not None and prior['status'] in (
                'RESOLVED', 'CLOSED'):
            result['suppressed_closed'] = \
                result.get('suppressed_closed', 0) + 1
            continue
        incident_id = detection._upsert_incident(
            conn, dedup_key, asset['target_id'], SILENCE_TITLE,
            severity, 70 if severity == 'high' else 55, reasons,
            'T1562.001', '', '', None, 0, category='A09',
            service=asset['service'], method=SILENCE_RULE_ID,
            rule_id=SILENCE_RULE_ID, asset_id=asset['id'])
        if incident_id is None:
            result['shadow_hits'] += 1
        else:
            result['opened'].append(incident_id)
    return result


def check_all(conn, cfg: Optional[dict] = None,
              now: Optional[datetime] = None) -> dict:
    """Periodic case checks: SLA breaches + silence. Called by
    the notification worker tick and the cases-check CLI."""
    cfg = cfg or resolve_config()
    return {'sla': check_sla_breaches(conn, cfg=cfg, now=now),
            'silence': check_silence(conn, cfg=cfg, now=now)}


def note_activity(conn, target_id, service: str,
                  now: Optional[datetime] = None,
                  cfg: Optional[dict] = None) -> dict:
    """Ingest hook: discover the asset (unconfirmed) and
    auto-resolve any open silence incident for it."""
    asset_id = discover_asset(conn, target_id, service, now=now,
                              cfg=cfg)
    resolved = []
    if asset_id is not None:
        resolved = resolve_silence_for_activity(
            conn, target_id, service, now=now)
    return {'asset_id': asset_id, 'resolved': resolved}


# ---------------------------------------------------------------------
# Case export
# ---------------------------------------------------------------------

def case_export(conn, incident, scope) -> dict:
    """One case as a JSON-ready dict: fields, SLA state, notes,
    merged timeline, linked incidents and evidence (snapshot or
    labelled current evidence). Caller checks scope + audits."""
    keys = incident.keys()
    fields = {}
    for name in ('id', 'title', 'severity', 'priority',
                 'risk_score', 'reasons', 'mitre', 'method',
                 'category', 'service', 'username', 'source_ip',
                 'target_id', 'disposition', 'status',
                 'resolution_classification',
                 'resolution_explanation', 'closed_at',
                 'grouping_explanation', 'owasp_state',
                 'synthetic',
                 'assignee_id', 'first_seen', 'last_seen',
                 'first_evidence_at', 'detected_at', 'acked_at',
                 'contained_at', 'resolved_at', 'sla_ack_due',
                 'sla_resolve_due', 'reopened_count', 'asset_id'):
        if name in keys:
            fields[name] = incident[name]
    try:
        from .detection import present_reasons  # lazy: cycle
        fields['reasons'] = present_reasons(
            json.loads(fields.get('reasons') or '[]'))
    except (ValueError, TypeError):
        fields['reasons'] = [str(fields.get('reasons') or '')]
    assignee = None
    if fields.get('assignee_id'):
        row = conn.execute(
            'SELECT username FROM users WHERE id=?',
            (fields['assignee_id'],)).fetchone()
        assignee = row['username'] if row else None
    target_name = None
    if fields.get('target_id'):
        row = conn.execute('SELECT name FROM targets WHERE id=?',
                           (fields['target_id'],)).fetchone()
        target_name = row['name'] if row else None
    evidence = evidence_view(conn, incident)
    return {
        'case': fields,
        'target_name': target_name,
        'assignee': assignee,
        'sla': sla_state(incident),
        'evidence_is_creation_snapshot': evidence['snapshot'],
        'evidence': evidence['data'],
        'notes': list_notes(conn, incident['id']),
        'timeline': incident_timeline(conn, incident['id']),
        'linked_incidents': [
            {name: (row[name] if name in row.keys() else '')
             for name in
             ('id', 'title', 'severity', 'disposition', 'status',
              'target_id', 'target_name')}
            for row in linked_incidents(conn, incident['id'],
                                        scope)],
        'exported_at': now_iso(),
        'note': ('Secrets redacted. Nothing was blocked automatically.'),
    }
