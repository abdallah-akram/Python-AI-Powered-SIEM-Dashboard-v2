# Part B integration — production services (SIEM-side adapters)

**Status: adapters built and tested on synthetic fixtures only.
Nothing is connected to production yet.** No credentials were used,
requested in chat, or stored. The adapters cover common production
service types: web frontend, GraphQL API, database, object storage,
payment gateway, text-to-speech API and speech-to-text GPU service.

Priority order and why: GraphQL first (it is the data door — auth,
permissions, introspection, expensive queries), then Database (the
data itself), payment gateway (money + webhook forgery), object storage (file exfiltration
and public-bucket accidents), text-to-speech (key misuse and cost),
speech-to-text (GPU health, queue, cost burn). Web-frontend generic HTTP/login
events already flow through Part A and show in the Services panel.

## How an adapter works

Each source sends log-shaped events to the existing signed ingest
(`POST /api/v2/ingest`, HMAC + anti-replay + idempotent `event_id`).
Normalization (`siem_dashboard/services.py`) whitelists safe fields
before storage: service, operation name/type, resource name, hashed
identifiers, bounded metrics, amount **bucket**. Detection
(`siem_dashboard/detection.py`) applies documented thresholds and
creates deduped incidents with risk, MITRE label and reasons. The
dashboard Services panel shows health per service and stays at
`NO_LOG_SOURCE` until a connector actually sends data — that state
means "nothing arrived", never "all is well".

Never stored, even if a sender includes them: GraphQL variables or
raw queries, admin secrets, API keys, passwords, tokens, card
numbers/PAN/CVV, webhook secrets, raw SQL, audio content, object
keys (hashed), exact payment amounts (bucketed), transaction/job ids
(hashed).

## 1. GraphQL API

Events: `graphql_operation`, `graphql_auth_failed`,
`graphql_permission_denied`, `graphql_introspection`,
`graphql_admin_event`, `graphql_error`. Fields: `operation_name`,
`operation_type`, `outcome`, `duration_ms`, `query_depth`,
`query_complexity`/`query_cost`, `operation_fingerprint`.

Rules/thresholds (env-overridable): introspection attempt = incident
(high 78); admin/role event = critical 90; auth failures ≥10/10 min;
permission denied ≥10/10 min; GraphQL errors ≥20/10 min; slow
operations ≥5 at ≥2000 ms/10 min; query depth ≥10; complexity/cost
≥1000.

Operator must enable: GraphQL structured logs (or an event trigger /
log shipper in the service backend) forwarded by a small connector holding
the SIEM target key in env/secret manager; a read-only role for
monitoring; confirm whether JWT auth or webhook auth is used.
Hardening: introspection **off** in production, admin secret only in
secret manager and never in the frontend, least-privilege row/column
permissions per role, query depth/complexity limits in GraphQL,
allow-list for production operations if feasible.

## 2. Database

Events: existing `db_*` Part A types plus `db_connection_failed`,
`db_long_query`, `db_lock_wait`, `db_replication_lag`.
Rules: connection failures ≥10/10 min; long query ≥30 s; lock wait
≥10 s; replication lag ≥60 s; plus Part A GRANT/REVOKE/DROP/ALTER,
bulk export ≥1000 rows, honeytoken, failed DB login, injection
fingerprint.

Operator must enable: database audit logging (or provider audit logs) shipped
read-only; a dedicated monitoring role with no write/DDL rights;
confirm managed vs self-hosted and SSL mode.
Hardening: SSL required, per-service DB users (no shared superuser),
database access rules least privilege, statement timeout, backups + restore test,
alert on role changes.

## 3. Payment gateway

Events: `payment_webhook`, `payment_transaction`, `payment_refund`,
`payment_void`. Fields: `outcome`
(success/failed/declined/signature_failed/duplicate/refunded/voided),
`transaction_id` (hashed), `amount_minor` (bucketed, exact value
dropped). **HMAC verification must happen in the service backend/connector**
with the payment-gateway secret in env/secret manager; the SIEM receives only
the verdict event. Card data must never be sent.

Rules: signature failure = incident (high 85); payment failures
≥10/10 min per user/IP (card-testing signal); duplicate webhooks
≥3/hour for one transaction hash; amount bucket `over_10k` flagged
for review.

Operator must enable: webhook endpoint in the service backend that verifies
HMAC, enforces idempotency on transaction id, then forwards the
verdict event. Hardening: secret rotation, replay window, amount/
currency re-check server-side before fulfilment, refund/void role
restriction and audit.

## 4. Object storage

Events (audit-log-shaped): `storage_object_access` with
`operation` GetObject/PutObject/DeleteObject, `bucket`,
`object_key` (hashed), `bytes_out`; `storage_policy_change`;
`storage_access_denied`.

Rules: bucket made public = critical 92; policy change = high 80;
deletes ≥20/10 min; uploads ≥100/10 min; access denied ≥20/10 min;
download egress ≥1 GB/10 min.

Operator must enable: object-storage audit logging (data events for
the monitored buckets), forwarded read-only with a least-privilege
identity (read logs only, no storage write).
Hardening: block public access, bucket policies least-privilege,
versioning + MFA delete where suitable, default encryption, access
logging, lifecycle rules.

## 5. Text-to-speech API

Events: `tts_api`, `tts_usage`. Fields: `outcome`
(success/error/quota_exceeded/rate_limited/auth_failed), metrics
`characters`, `cost_usd`. API keys are never sent or stored.

Rules: auth failures ≥5/10 min; error/quota ≥10/10 min; cost
≥50 USD in reported window; characters ≥500,000 in reported window.

Operator must enable: usage/error polling or backend instrumentation
around TTS calls, key held in secret manager. Hardening: scoped keys
per environment, quota alerts, key rotation, per-user rate limits in
their backend.

## 6. Speech-to-text GPU

Events: `stt_health` (metrics `gpu_util_pct`, `gpu_temp_c`,
`gpu_memory_pct`, `queue_depth`, `cost_per_hour_usd`),
`stt_job` (outcome success/failed, `job_id` hashed),
`stt_auth_failed`. No audio content is sent or stored.

Rules: endpoint auth failures ≥5/10 min; job failures ≥5/10 min;
GPU temp ≥85 °C; util ≥95%; memory ≥95%; queue ≥50; cost burn
≥20 USD/hour.

Operator must enable: endpoint metrics/health polling or worker
instrumentation, endpoint API key in secret manager. Hardening:
authenticated endpoint only, request size/time limits, autoscaling
caps + spend alerts, worker image updates.

## Web frontend

Generic `http_request`, `page_view`, `login_success`, `login_failed`,
`privilege_change`, `data_export` with `service: "frontend"` (inferred
when omitted). OWASP/flood/auth rules from Part A apply. Owner must
enable: server-side structured logs from web frontend/API routes (never
browser-only telemetry for security events), forwarded by the same
connector pattern.

## Staging-first + ground-truth verification (per service)

1. Enable the source in staging first; send one known-good and one
   known-bad event per rule; compare source log vs SIEM event vs
   incident (counts, user, time, outcome must match).
2. Verify secrets never appear: search stored events for the staging
   secret/variable/card-like string — must be absent.
3. Kill the connector: panel must move Connected → LOST; restart:
   queued events arrive once (idempotent `event_id`, no duplicates).
4. Spoof tests: wrong HMAC rejected, replayed timestamp rejected,
   payload `target_id` ignored; invalid `source_ip` falls back to the connection address.
5. Only then enable production, one service at a time, GraphQL first,
   with thresholds tuned on a week of real baseline.

## What is needed to enable a source

Per service: (a) who can enable logs/audit in staging, (b) read-only
access or a log export to build against, (c) where the connector will
run and where its SIEM target key will live (env/secret manager),
(d) confirmation of auth model (GraphQL JWT/webhook, payment webhook
ownership, speech-to-text endpoint auth). No passwords, keys or secrets in chat —
ever; use the secret manager / secure vault route.
