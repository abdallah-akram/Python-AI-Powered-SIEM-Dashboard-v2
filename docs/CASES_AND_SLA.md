# Cases, SLA, assets and silence detection (v4 lifecycle)

## Lifecycle (v4 Phase 3)

New → Acknowledged → Investigating → Resolved → Closed, with
guarded transitions (same-state and invalid jumps are refused).
The acknowledgement timestamp is separate from status: it records
first touch and is kept across reopens, so MTTA is not polluted by
later state changes. Resolving or closing requires a
classification — False Positive, Benign True Positive, or
Confirmed Security Incident — plus a written resolution
explanation. Reopening (Resolved/Closed → Investigating) requires
a reason, clears resolved/closed stamps and the stored verdict,
and restarts the resolve SLA clock. A repeat detection matching a
Resolved incident reopens it; a repeat matching a Closed incident
opens a fresh incident so the closed verdict stands (silence
incidents are the documented exception for the same silence
period). Assignment notifies through the existing notification
outbox. The incident page shows one merged timeline (events,
notes, triage) and a per-incident audit history.

Legacy migration mapping: OPEN without ack → New; OPEN with ack →
Acknowledged; INVESTIGATING → Investigating; CONTAINED → Closed +
Confirmed Security Incident; FALSE_POSITIVE → Closed + False
Positive; legacy `closed_at` comes from the known `resolved_at`;
no resolution explanation is fabricated for legacy rows. The old
`disposition` column remains as a synced mirror for compatibility
filters/exports, and the legacy triage values map onto the
lifecycle. Quality metrics: TP = confirmed, FP = false positive,
benign true positive counted separately; the FP rate needs at
least 5 decided TP/FP incidents.

An incident is also a **case**: it can be assigned, prioritised,
noted, linked, exported and measured against an SLA. Assets are
the generic services seen per target
(`frontend/graphql/database/storage/payment/tts/stt`); confirmed
assets weigh risk points, can raise a severity floor, and get
silence detection. Nothing here blocks or contains anything
automatically — breaches and silence only inform (incident +
notification + badge); the analyst decides.

## Case fields

Every new incident (detection choke point and risk incidents
alike) is created with:

| Field | Meaning |
|---|---|
| `priority` | P1–P4 derived from severity at creation (critical→P1, high→P2, medium→P3, low→P4), editable afterwards by Admin/Analyst. |
| `assignee_id` | Optional owner. The assignee must be an Admin or an Analyst assigned to the incident's target; assigning to someone who cannot open the case is refused. |
| `first_evidence_at` | Received time of the triggering event (else detection time). |
| `detected_at` | When the incident was created. |
| `acked_at` | First touch: first transition out of New (kept across reopens). |
| `contained_at` | Latest confirmed resolution (cleared on reopen). |
| `resolved_at` | Entry into Resolved (cleared on reopen). |
| `closed_at` | Entry into Closed (cleared on reopen). |
| `status` | Lifecycle state (authoritative; `disposition` is a synced legacy mirror). |
| `resolution_classification` / `resolution_explanation` | Verdict and required explanation on resolve/close. |
| `grouping_explanation` | Why repeats group into this incident (rule grouping, actor, session/request when supplied). |
| `sla_ack_due`, `sla_resolve_due` | Frozen at creation from the severity window below; a later severity escalation does not move them. Reopening restarts only the resolve clock. |
| `reopened_count` | Closed → OPEN/INVESTIGATING transitions. |
| `evidence_snapshot` | JSON captured at creation: event ids, safe event fields, redacted evidence excerpt and enrichment (country/ASN/hosting) at that moment. Later events never rewrite it. Pre-Phase-7 incidents have no snapshot and show their **current** evidence, labelled as such. |
| `asset_id` | Set on silence incidents (the silent asset). |

Transitions are guarded and recorded in `triage_history` with
status and classification; the legacy disposition mirror is kept
in sync.

**Backfill on upgrade** (inside the pre-migration backup):
`detected_at = first_seen`; `first_evidence_at` = earliest linked
event, else `first_seen`; acked/contained/resolved and
`reopened_count` are derived from `triage_history` when present,
else NULL/0 — an incident closed before Phase 7 with no triage
row honestly has no `resolved_at`. Priority comes from severity;
SLA dues from `detected_at` + the current severity window (the
original severity is unknowable). Only empty fields are filled,
so restarts never undo analyst edits. Assets are also discovered
from services already present in stored events.

## Notes, links, export

- **Notes are append-only**: database triggers forbid UPDATE and
  DELETE (like the audit log); corrections are new notes.
  Admin/Analyst add notes on the incident page (scoped, CSRF,
  audited); Viewers read. Notes appear in the incident case
  timeline and on the entity timeline (user/IP/service), always
  under the viewer's target scope. Retention purge retains
  incidents that carry notes, like the audit log.
- **Links** are manual and unordered (one row per pair). Both
  incidents must be inside the actor's scope; linking to an
  out-of-scope incident is refused without confirming it exists.
  Same-entity incidents in scope are shown as suggestions.
  Link/unlink are audited.
- **Case export** (`/incidents/<id>/export.json` / `.pdf`,
  Admin/Analyst, scoped, audited) contains case fields, SLA
  state, notes, the merged timeline, linked incidents and the
  evidence snapshot (or labelled current evidence). Secrets are
  redacted. The stdlib PDF font is ASCII-only, so non-ASCII text is
  replaced there; the JSON export preserves it exactly.

## SLA windows and breaches

Per-severity ack/resolve targets, env-configurable in minutes:

| Severity | Ack | Resolve | Env vars |
|---|---|---|---|
| critical | 15m | 4h | `SIEM_SLA_CRITICAL_ACK_MINUTES` / `SIEM_SLA_CRITICAL_RESOLVE_MINUTES` |
| high | 1h | 24h | `SIEM_SLA_HIGH_ACK_MINUTES` / `SIEM_SLA_HIGH_RESOLVE_MINUTES` |
| medium | 4h | 3d | `SIEM_SLA_MEDIUM_ACK_MINUTES` / `SIEM_SLA_MEDIUM_RESOLVE_MINUTES` |
| low | 1d | 7d | `SIEM_SLA_LOW_ACK_MINUTES` / `SIEM_SLA_LOW_RESOLVE_MINUTES` |

A **breach** is late acknowledgement (acked after the ack due
time, or still OPEN past it) or late resolution (resolved after
the resolve due time, or still open past it). Breached cases
carry a visible **SLA breached** badge on the list and detail
pages. The periodic check (`cases.check_all`, run by the
notification worker tick and the `cases-check` CLI) enqueues one
`sla_breach` notification per breached clock (primary +
secondary channels, deduped by due time, English). This
complements the Phase 3 ack escalation, which keeps re-notifying
critical/high every interval; the SLA breach is the one-shot
record for every severity. Low-severity breach notifications
follow the normal hourly digest routing.

**Overview metrics** (scoped): MTTA = mean(`acked_at −
detected_at`) over acknowledged incidents; MTTR =
mean(`resolved_at − detected_at`) over resolved incidents; SLA
breach count; open cases by age (<1h, 1h–24h, 1d–7d, >7d) and by
priority; unassigned open count. With no acknowledged/resolved
incidents the card honestly says *not enough data yet* instead
of showing 0.

## Assets

Ingest auto-discovers each seen (target, generic service) pair
as an **unconfirmed** asset (default criticality 3, data class
`internal`, expected heartbeat
`SIEM_ASSET_DEFAULT_HEARTBEAT_SECONDS`, default 3600). The
Overview services panel and the Assets page warn while assets
are unconfirmed. An Admin confirms/edits on the Assets page
(audited): criticality 1–5, data class
`payment|pii|public|internal`, expected heartbeat seconds,
owner. Analyst/Viewer see only assets on assigned targets.

Only **confirmed** assets have effects:

- **Risk points**: the Phase 5 criticality multiplier is
  `criticality / 3` (default 3 is neutral 1.0; 5 weighs 1.67×,
  1 weighs 0.33×), applied to every entity of a detection on
  that service. Unconfirmed/unknown assets are neutral, so
  discovery alone never changes scoring.
- **Severity floor**: for the documented rules below, severity
  is floored at `high` when the confirmed asset is criticality
  5, or criticality ≥4 holding `payment`/`pii` data. The floor
  never downgrades, applies to shadow hits too (honest
  previews), and is toggled by `SIEM_ASSET_SEVERITY_FLOOR`
  (default on; `0` disables). Rules: honeytoken access,
  database privilege GRANT/REVOKE, database ALTER/DROP, bulk
  database export, storage bucket made public / policy change,
  GraphQL admin or role escalation, payment webhook signature
  verification failed, login-to-data attack story, source
  silent.
- **Silence detection** (below).

## Silence detection

A confirmed asset that emits nothing — no events for that
service on that target, and no heartbeat tagged with that
service — for longer than
`expected_heartbeat_seconds × SIEM_SILENCE_MULTIPLIER`
(default multiplier 3) opens a **Source silent — a monitored
service stopped sending logs (Security Logging and Monitoring
Failures)** incident (category A09, MITRE T1562.001, severity
high at criticality ≥4 else medium, plain-English reasons)
through the normal detection choke point, so notifications,
risk points and case fields behave like any rule. One open
silence incident per asset; a manually closed silence incident
does not re-open until activity resumes and stops again.

`source_silent` is a new alerting rule, so per the Phase 1 rule
it starts in **monitor mode**: shadow hits are recorded on the
Rules page, no incident or notification, until an Admin
promotes it after the monitor period. Silence false-alarms
during deploys and outages; observing first is deliberate.

- **Auto-resolve**: when events/heartbeat for the service
  resume (checked on ingest and by the periodic check), the
  open silence incident moves to **Resolved** (classification:
  Benign True Positive) with an explanatory system note. Nothing
  was blocked.
- **Maintenance windows**: Admin-defined (target, optional
  service — empty means all services — start, end, reason;
  audited) suppress opening silence incidents inside the
  window. An already-open incident is not auto-resolved by a
  window starting.
- **Baseline**: a newly confirmed asset with no events gets a
  full threshold from its confirmation/discovery time before
  alerting. Targets with no confirmed asset get no silence
  detection — confirm the asset to enable it. A target-wide
  `connector_heartbeat` without a service tag proves the
  connector is alive, not the service, so it does not count as
  service activity; senders may tag heartbeats with `service`.

Run the periodic checks from cron when the worker is off:

```bash
python -m siem_dashboard.cli cases-check
```

## Honest limitations

- SLA dues are frozen at creation severity; escalation does not
  tighten them, and backfilled dues use current severity.
- MTTA/MTTR only cover incidents with the relevant stamps;
  pre-Phase-7 closures without triage history are excluded, not
  estimated.
- Silence detection is only as good as the confirmed asset
  inventory and heartbeat expectations; unconfirmed assets
  never alert.
- The case PDF replaces non-ASCII text (ASCII stdlib font); use JSON
  for exact text.
