# Analytics — detection quality and data quality

The **Analytics** page (`/analytics`) is visible to Admins (global)
and Analysts (assigned targets only). Viewers do not get it. Nothing
on the page is a probability, and no metric is fabricated: where a
number cannot be computed honestly it is marked unavailable.

## Scores

Incident Risk, Security Visibility, Detection Health and Overall
Posture are separate documented scores; formulas and factors are in
docs/RISK_SCORING.md and shown on the overview. Insufficient
telemetry yields **Insufficient Security Visibility** with the
posture score withheld, never a secure-looking number.

## Detection quality

- Totals in scope (synthetic incidents counted and labelled),
  split by analyst verdict: **confirmed security incident**,
  **false positive**, **benign true positive**, undecided.
- **Rule activity by `rule_id`** (not title): deduped fires,
  incidents, shadow stories and raw shadow hits, verdict split,
  last fired, rule state and Insufficient Telemetry flag. The
  false-positive share is shown only with at least 5 decided
  true/false-positive verdicts and is labelled a decided-verdict
  share, **not precision**.
- **Detection latency**: first evidence to detection, mean / max /
  sample count; unusable timestamps are excluded, not guessed.
- **Duplicate deliveries** from the ingest quality counters.
- **14-day trend** by incident first-seen day: incidents, confirmed,
  false positives.
- **Precision, recall and F1 are unavailable.** There is no ground
  truth for missed detections, so those numbers would be invented.
  The page says so explicitly.

The overview detector panel also groups hits by `rule_id` with
detection kind (rule / statistical / ML / risk) and confirmed /
false-positive / benign counts.

## Data quality (ingest counters)

Schema v13 adds `ingest_quality_counters` (additive migration with
the pre-migration backup; admin, targets, keys and incidents
survive). Counters are recorded in the same transaction as the
ingest outcome, behind a savepoint so a counter failure can never
break ingest, and the ingest contract is unchanged. Counter kinds:

| Kind | Detail split |
|---|---|
| `accepted` | — |
| `duplicate` | duplicate `event_id` deliveries |
| `missing_field` | field name (`username`, `outcome`, `service`, `source_ip`, `timestamp`, `event_id`, `event_type`) |
| `parse_error` | reason (`invalid_json`, `field_too_long:<field>`, `query_params_too_large`, `rows_returned_not_integer`, `session_id_too_long`, …) |
| `invalid_timestamp` | unparseable event timestamp |
| `unknown_event_type` | sanitized event type |
| `late_arriving` | event timestamp more than 300s before receipt |
| `future_timestamp` | sender clock more than 300s ahead |
| `dropped_rate_limit` | HTTP 429 |
| `dropped_too_large` | HTTP 413 |
| `dropped_auth` | malformed/unknown/revoked/invalid key, bad timestamp header, anti-replay, bad signature |

Attribution and scoping: authenticated outcomes belong to that
target; authentication and 413 rejections are unattributed
(`target_id=0`) and Admin-only, so an Analyst cannot infer global
or other-target volume. Self-test target counters are excluded from
quality totals. Missing `service` means the sender did not supply a
service tag, even if inference later fills the stored value.

**Historical absence is labelled honestly:** per-reason counters
start at this deployment; earlier history is not reconstructed. The
first recorded counter timestamp is shown when available, and the
legacy global counters are shown separately to Admins only.

Per-source ingestion health lists each in-scope target with stored
events, last event, accepted / duplicates / missing fields / parse
errors / unknown types / late events / dropped, and a problems
total.

## Chart baselines

- **Previous-period overlay:** the event-rate chart for bounded
  windows (15m / 1h / 24h) draws an equal-length previous-period
  series (dashed, muted) with its total in the legend. The all-time
  window states that no previous period exists.
- **Flood baseline:** the overview flood panel computes an adaptive
  threshold, `max(fixed SIEM_FLOOD_TARGET_PER_MIN floor,
  ceil(3 x baseline))`, where the baseline is mean HTTP
  events/minute over the last 24 hours excluding the most recent
  5 minutes, over minutes actually spanned by HTTP telemetry. With
  under 60 observed minutes the baseline is unavailable and the
  fixed floor applies. The **detection rule itself keeps fixed,
  env-configurable thresholds** (`SIEM_FLOOD_TARGET_PER_MIN`,
  `SIEM_FLOOD_IP_PER_MIN`); the UI distinguishes the adaptive panel
  threshold from the fixed rule thresholds.
