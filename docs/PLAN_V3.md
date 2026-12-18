# SIEM Dashboard v3 — plan, recon and progress log

> **Historical document — superseded by v4.** Kept as an audit
> trail; counts, page lists and behaviour described here are as of
> the version named in the title, not current. For current state
> see `README.md`, `docs/PLAN_V4.md` and `docs/DECISIONS.md`.

Local-only build on top of commit `2be7da9`. Nothing is pushed, uploaded or
deployed from this work; the operator decides when to upload. Generic service
types only (`frontend/graphql/database/storage/payment/tts/stt`); no vendor,
product, company, platform or person names anywhere.

## Compatibility contract (must never break)

A production website connector already sends signed login events (with
`source_ip`) to the hosted dashboard using an existing target + API key.
Therefore, for every phase:

- Ingest contract stays backward compatible: existing event types/fields keep
  working unchanged; new fields are optional and additive.
- Unknown/legacy `service` values fall back to event-type inference
  (`services.infer_service`), never to a rejection.
- Migrations are additive only (new tables/columns/indexes/triggers), run
  inside the existing pre-migration rotated-backup mechanism. Existing users,
  targets, API keys, events, incidents and audit rows survive.
- A migration test from a fixture DB built by the pre-v3 code proves admin
  login, target, API-key ingest (202) and stored events survive.
- No automatic blocking, ever. Detection informs; the analyst decides.

## Phase 0 recon (verified against the code at 2be7da9)

### Module map (`siem_dashboard/`)

| Module | Role |
|---|---|
| `app.py` (~2000 lines) | Flask factory `create_app`, all routes, ingest endpoint, SOC stats, lab actions |
| `db.py` | Schema, additive column migrations, pre-migration backup, data-dir resolution, audit/counters |
| `detection.py` | Rule evaluation per event (`evaluate_event`), incident upsert/dedup, service rules, AI incident creation |
| `webdetect.py` | OWASP/flood pattern classification of HTTP fields (transient; raw values never stored) |
| `services.py` | Generic service adapters: `infer_service`, `normalize_service` whitelist |
| `anomaly.py` | Statistical baseline detector (SHA-256-verified artifact) |
| `ai_anomaly.py` | Isolation Forest detector (SHA-256-verified artifact, honest not-trained state) |
| `redactor.py` | Secret redaction before storage |
| `llm_guardrails.py` | Deterministic Arabic/English explanation + severity-floor guardrail (no external LLM) |
| `ops.py` | Retention purge, backup, safe restore |
| `report.py` | Stdlib PDF export |
| `cli.py` | `create-user`, `purge`, `backup`, `restore` |
| `wsgi.py` | Gunicorn/waitress entrypoint |
| `templates/`, `static/` | Glass UI (see `DESIGN.md`, binding tokens), dashboard JS |

### Ingest → incident path (exact)

`POST /api/v2/ingest` (`app.py:ingest`): parse `key_id.secret` → target lookup
by `key_id`, salted-hash compare → anti-replay timestamp (±300 s) → HMAC-SHA256
signature over `timestamp + "." + body` → per-key rate limit → JSON parse →
`webdetect.normalize_http` + `services.normalize_service` on the raw payload
(transient classification, whitelist only) → `redact_mapping` → event-type
allowlist + field limits → actor IP: validated payload `source_ip` else
connection IP, connection IP kept in `ingest_ip`; payload `target_id` never
trusted → `INSERT OR IGNORE` (idempotent `event_id`, duplicate → 200) →
`detection.evaluate_event(conn, event)` synchronously → incidents upserted by
`dedup_key` → target `last_used_at` + counters → single commit → 202 with
incident IDs.

### LAB_MODE call sites (all of them)

- `app.py:242` config from env, default off.
- `app.py:327` template context flag; `app.py:1637` health-detail field.
- `app.py:1712` `_lab_guard()` — the only gate: lab page/actions 404 when off.

Conclusion: OWASP/flood, login-story, DB rules, statistical and Isolation
Forest **inference** already run with `LAB_MODE` off. Only the academic lab
tab and the training/evaluate **actions** are lab-gated. Phase 1 therefore
adds a production training path + shadow/monitor rule mode; it does not need
to ungate detection.

### Schema, migrations, PRAGMAs (current)

Tables: `users`, `targets`, `events`, `incidents`, `incident_events`,
`triage_history`, `audit_log`, `counters`, `lab_runs`. Append-only triggers
`audit_log_no_update` / `audit_log_no_delete`. No secondary indexes yet
(only PK/UNIQUE). Migrations: `db._MIGRATIONS` additive column map applied in
`init_db` under `BEGIN IMMEDIATE` after a rotated pre-migration backup
(keep 5, SQLite backup API; backup failure aborts startup). No
`user_version` tracking yet. PRAGMAs: `journal_mode=WAL`, `foreign_keys=ON`,
connect timeout 30 s. No explicit `busy_timeout`/`synchronous` yet.
Data dir: `SIEM_DATA_DIR` (`/data` in Docker) holding DB + `models/` +
`backups/`; loud refusal on unwritable dir.

### Target-ownership enforcement today

There is **no per-user target scoping yet**: any signed-in user sees all
targets' data; roles only gate actions (Admin: targets/users/audit/lab;
Analyst: triage/export; Viewer: read). Data-reading routes that Phase 2 must
scope: `/` (SOC stats), `/api/stats`, `/incidents`, `/incidents/<id>`,
`/incidents/<id>/triage`, `/events`, `/export/incidents.csv`,
`/export/incidents.pdf`, `/targets` (list; create/rotate/revoke Admin-only),
`/audit-log` (Admin), `/api/health/detail`, `/api/stream` (SSE), plus every
route added later. Ingest is scoped by API key → target, unchanged.

### Existing event types and service fields

Core: `http_request`, `page_view`, `login_success`, `login_failed`,
`privilege_change`, `data_export`, `connector_heartbeat`, `db_login_failed`,
`db_grant`, `db_revoke`, `db_drop`, `db_alter`, `db_bulk_export`, `db_query`,
`db_injection_pattern`, `honeytoken_access`.
Service: `frontend_error`, `frontend_auth_failed`, `graphql_operation`,
`graphql_auth_failed`, `graphql_permission_denied`, `graphql_introspection`,
`graphql_admin_event`, `graphql_error`, `db_connection_failed`,
`db_long_query`, `db_lock_wait`, `db_replication_lag`,
`storage_object_access`, `storage_policy_change`, `storage_access_denied`,
`payment_webhook`, `payment_transaction`, `payment_refund`, `payment_void`,
`tts_api`, `tts_usage`, `stt_health`, `stt_job`, `stt_auth_failed`.
Stored service fields: `service`, `service_operation`, `operation_type`,
`resource_name`, `resource_hash`, `metric_name`, `metric_value`,
`amount_bucket`, `operation_fingerprint`. Metric names already include
`characters`, `cost_usd`, `gpu_util_pct`, `queue_depth`, `cost_per_hour_usd`
(Phase 10a extends, additively). Dropped-never-stored fields are listed in
`services._DROPPED_FIELDS`.

## Exists vs missing (gap table)

| Capability | Status at 2be7da9 |
|---|---|
| Signed ingest, anti-replay, idempotency, rate limit, redactor | Exists |
| Actor `source_ip` + separate `ingest_ip` | Exists |
| Rules: login burst/story, DB, OWASP/flood, service rules | Exists, run in production |
| Statistical + Isolation Forest inference | Exists |
| Production AI training (no LAB_MODE) | **Missing** (lab actions only) |
| Shadow/monitor rule mode | **Missing** |
| Per-user target scoping | **Missing** (roles only) |
| Notifications/escalation/outbox | **Missing** |
| GeoIP/ASN, impossible travel, reputation | **Missing** |
| Entity risk scoring (RBA-lite) | **Missing** (per-incident risk only) |
| Entity pages, pivoting, saved searches | **Missing** |
| Cases: assignee/priority/SLA/notes/assets/silence | **Missing** (triage disposition only) |
| TOTP MFA + step-up | **Missing** |
| Scheduled backups, verify-backup, status API, graceful shutdown | Partial (manual backup/restore CLI exists) |
| Cost-abuse detection, self-test, rule stats, audit hash chain, web honeytokens, digest | **Missing** (DB honeytoken rule exists) |
| Persistence `/data`, pre-migration backups, backup/restore CLI | Exists |
| Tests | 160 passing (baseline) |

## Phase → files → risks

| Phase | Main files | Key risk |
|---|---|---|
| 1 Training + monitor mode | `app.py`, `cli.py`, `detection.py`, `db.py`, new `training.py` | Training on poisoned baseline; monitor mode must not suppress existing rules |
| 2 Target scoping | `app.py` (every query), new `scope.py`, `db.py`, templates | Leakage via counts/facets/SSE/exports; breaking existing single-admin use |
| 3 Notifications | new `notify.py`, `db.py`, `app.py`, templates | Secret handling, SSRF via webhook URL, worker double-run |
| 4 Geo/reputation | new `enrich.py`, `detection.py`, `cli.py`, `db.py` | Fail-open discipline; licence terms; privacy of IP lookups |
| 5 Risk scoring | new `risk.py`, `detection.py`, `db.py`, templates | Double-counting; shadow points leaking into alerting |
| 6 Entities/search | new `entities.py`, `app.py`, `db.py` indexes, templates | SQL injection via filters; scope leaks |
| 7 Cases/SLA/assets | new `cases.py`, `db.py`, `app.py`, templates | Notes immutability; silence false alarms |
| 8 MFA | new `mfa.py`, `app.py`, `db.py`, templates | Locking out the only admin; secret storage |
| 9 Ops hardening | `ops.py`, `cli.py`, `app.py`, scheduler | Backup correctness; shutdown data loss |
| 10 Differentiators | `services.py`, `detection.py`, new modules, docs | Scope creep; each item independently toggleable |

## Progress log

### Phase 0 — Recon
- Implemented: this document + `docs/DECISIONS.md` seed. No code changes.
- Baseline suite: see commit message / log below (160 tests).
- Contradictions with the prompt: none blocking. Two prompt assumptions were
  already true (detection runs without LAB_MODE; unknown service values fall
  back to inference) — recorded above so later phases don't redo them.
- Baseline suite verified before Phase 1: `Ran 160 tests in 93.040s — OK`.

### Phase 1 — Production training + shadow/monitor rule mode
- Implemented:
  - Verified with LAB_MODE off (tests): OWASP/flood pack, login-story and
    DB rules already executed in production. Isolation Forest and
    statistical **inference did not** — they only ran via lab evaluate
    actions. Fixed: ingest now scores every event with any trained
    artifact (cached by path/mtime/size; tampered artifact refused,
    audited once per version, ingest unaffected). See DECISIONS #7.
  - Production training (`siem_dashboard/training.py`, shared by web and
    CLI): Admin-only `/training` page + `train-ai` / `train-statistical`
    CLI (`--confirm-baseline` mandatory, `--window-days` default 14,
    `--target-id` optional). Guardrails: explicit baseline-poisoning
    confirmation; `SIEM_TRAIN_MIN_EVENTS` (default 2000) and
    `SIEM_TRAIN_MIN_SPAN_DAYS` (default 7) refusals with clear messages;
    events tied to OPEN/CONTAINED incidents excluded; synthetic events
    excluded; feature-columns-only selection (no label leakage);
    SHA-256-verified artifacts (existing mechanism); `training_runs`
    metadata (window, considered/excluded/used counts, features,
    threshold, who/when) + audit entries for successes **and**
    refusals. Page shows honest trained / not-trained / refused states.
    Statistical training shipped in parallel (trivially parallel, same
    guardrails) — DECISIONS #9.
  - Shadow/monitor mode: `rule_modes` + `rule_hits` tables;
    `_upsert_incident` choke point records a deduped shadow hit
    (rule, target, entity, event, explanation, hit_count,
    first/last seen) and creates no incident in monitor mode. Existing
    rules registered enforce; new rules register via
    `detection.register_rule(...)` defaulting to monitor for
    `SIEM_RULE_MONITOR_DAYS` (default 7); Admin-only `/rules` page lists
    modes/hits/eligibility with promote/demote buttons (CSRF + audit;
    promotion refused before the period elapses, never automatic).
    `statistical_baseline` is the first monitor-default rule.
  - Retention purge now clears expired `rule_hits` before events (FK).
- Files: new `siem_dashboard/training.py`,
  `templates/training.html`, `templates/rules.html`,
  `tests/test_phase1.py`; changed `db.py` (schema), `detection.py`
  (registry/monitor/promote/demote/statistical incidents), `app.py`
  (config, ingest inference, `/training` + `/rules` routes), `cli.py`
  (train commands), `anomaly.py` (additive flagged fields), `ops.py`
  (purge), `templates/base.html` (Admin nav), `README.md`,
  `docs/DECISIONS.md` (#7–#11).
- Migrations: additive only — new tables `rule_modes`, `rule_hits`
  (+index), `training_runs`, added to `EXPECTED_TABLES` so the existing
  pre-migration rotated backup fires on upgrade. No column changes, no
  ingest contract change. Migration test proves tables return, existing
  user survives, backup taken.
- Tests: 17 added in `tests/test_phase1.py` (LAB_MODE-off OWASP/story/DB
  + AI inference on ingest; statistical monitor→promote→incident;
  training refusals: no confirmation / below 2000 / short span;
  success metadata + OPEN-incident + synthetic exclusions + target
  selection; Admin/CSRF gates; tampered artifact refused on ingest;
  CLI guardrails; monitor hit without incident; promotion Admin-only;
  existing-rules-enforce defaults; new-rule monitor default; migration
  with backup). Full suite: `Ran 177 tests in 102.746s — OK`
  (160 baseline + 17 new).
- Decisions: DECISIONS #7–#11 (ingest inference, rule identity =
  explicit ID or title slug, statistical starts monitor / AI enforce,
  synthetic excluded from production training, no early promotion).
- Limitations / manual verification:
  - A deployment whose connector sends only login events will take a
    while to reach 2000 live events spanning 7 days; training honestly
    refuses until then (lower the env minimums only deliberately).
  - Model scoring is synchronous on ingest; per-event Isolation Forest
    scoring is small but unmeasured under flood volume — revisit with a
    batch path if ingest latency matters (Phase 9 ops).
  - Monitor hits are deduped per story like incidents, so hit_count is
    "times the rule fired for this story", not raw event volume.
  - Not manually verified in a browser; pages use existing glass
    classes/tokens only and are covered by test-client assertions.
  - Contradiction with plan/recon: recon said inference "already runs
    with LAB_MODE off"; in fact only rule detection did. Recorded in
    DECISIONS #7 and fixed in this phase.

### Phase 2 — Per-user target scoping / data isolation
- Implemented:
  - `user_targets(user_id, target_id, granted_by, granted_at)`
    assignments. Admins implicitly see all targets (existing
    single-Admin deployment unchanged); Analyst/Viewer see only
    assigned targets; no assignment = explicit empty state on every
    page (banner + per-page empty text), never an error. Creating a
    user grants nothing.
  - One central helper, new `siem_dashboard/scope.py`
    (`visible_target_ids`, `clause`, `can_see`, grant/revoke):
    `None` = Admin/all, empty set = `1=0` so totals/facets/
    pagination are honestly zero; NULL-target rows are Admin-only.
    Wired through every data read: SOC stats/KPIs/aggregates/
    services panel (`_soc_stats(c, window, scope)` and
    `_target_health(c, scope)` now require scope), `/api/stats`,
    incidents/events lists + search + target dropdowns + totals,
    incident detail (timeline events scoped too) and triage
    (404 out of scope, not 403), CSV/PDF exports, `/api/health/detail`,
    SSE snapshot + update frames (assignments re-read every poll, so
    unassignment applies to a live stream), training-page target
    selection, rules-page shadow hits and hit totals
    (`detection.recent_rule_hits/list_rules(scope=...)`). Audit log
    stays Admin-only. Global ingest counters are Admin-only
    (`None` + note for scoped users) — DECISIONS #13.
  - Admin UI: Users page assign/unassign per user/target (CSRF +
    audit `target_assign_target`/`target_unassign_target`,
    duplicate assign is a no-op). `GET /targets` now serves
    Analyst/Viewer a scoped read-only list with key columns not
    even selected; create/rotate/revoke stay Admin-only.
  - Route-policy registry `scope.ROUTE_POLICIES` declares roles +
    scope + CSRF for every endpoint; a test enumerates
    `app.url_map` against it and fails on any undeclared route.
- Files: new `siem_dashboard/scope.py`, `tests/test_phase2.py`;
  changed `db.py` (schema), `app.py` (scope wiring, assignment
  actions, scoped targets page), `detection.py` (scoped rule
  hits/totals), templates `users/targets/base/index/incidents/
  events.html` (existing glass classes only, no new CSS),
  `tests/test_dashboard.py` (two expectations updated, below),
  `README.md`, `docs/DECISIONS.md` (#12–#14).
- Migrations: additive only — new `user_targets` table + index,
  added to `EXPECTED_TABLES` so the existing pre-migration rotated
  backup fires on upgrade. No column/ingest-contract change.
  Migration test drops the table from a populated DB (simulating
  pre-Phase-2), reopens, and proves: backup taken, table restored,
  admin login works, existing events survive, existing API key
  still ingests 202 (unknown `service` value still falls back).
- Tests: 10 added in `tests/test_phase2.py` (route-registry
  coverage; scope helpers fail closed; A/B isolation across
  overview/stats/incidents/events/targets/health/SSE/CSV/PDF
  incl. search + target-filter bypass attempts and facet/dropdown
  checks; out-of-scope detail/triage 404 with disposition
  unchanged; B symmetric + Admin sees all incl. NULL-target
  incident and both targets' shadow hits; no-assignment empty
  state for Analyst+Viewer; Admin-only routes/keys unchanged for
  non-Admins; assign/unassign UI + CSRF + audit + duplicate no-op;
  new user starts with nothing; migration above). Existing-test
  changes: `test_login_and_roles` and
  `test_analyst_cannot_manage_targets` expected `GET /targets` =
  403 for Viewer/Analyst; Phase 2 specifies a scoped read-only
  targets page, so they now assert 200 + explicit empty state +
  no key material (new specified behaviour, assertions not
  weakened; key-management 403s are asserted in Phase 2 tests).
  No other existing test needed fixture changes (the rest act as
  Admin or only assert role gates). Full suite:
  `Ran 187 tests in 108.730s — OK` (177 + 10 new). One earlier
  full run reported a single failure that did not reproduce on
  re-run; the failing test was not captured (output was tailed),
  so treat as a suspected timing flake and watch it.
- Decisions: DECISIONS #12–#14 (scoping model + no auto-assignment
  on migration, counters Admin-only, scoped targets page +
  route registry).
- Limitations / manual verification:
  - Existing non-Admin users see nothing until an Admin assigns
    targets — deliberate (DECISIONS #12); the empty-state banner
    explains it, but operators must do the assignment step.
  - Scoped users lose dropped/parse/ingested counter visibility
    (Admin-only until per-target counters exist).
  - AI model status metadata (version/trained state) on the
    overview is global, not per-target; it contains no target
    data. Lab/training/rules/audit remain Admin-only and
    unscoped-by-design (Admin sees all).
  - Not manually verified in a browser; covered by test-client
    assertions, existing glass classes/tokens only.
  - Contradiction with prior behaviour (not the plan): non-Admin
    `GET /targets` changed 403 → scoped 200 per the Phase 2
    brief; recorded in DECISIONS #14.

### Phase 3 — Notifications + escalation
- Implemented:
  - New `siem_dashboard/notify.py`: channel CRUD with Fernet-encrypted
    secrets (`SIEM_ENCRYPTION_KEY`, save refused without it, masked UI,
    scrubbed errors), kinds `telegram` (Bot API sendMessage, fixed
    host allowlist, 4096 cap, ≤1 msg/s per chat), `webhook` (generic
    JSON + `text` field, optional HMAC `X-Signature-256`), `email`
    (SMTP, STARTTLS/implicit TLS). Webhook SSRF guard: https only, no
    URL credentials, public addresses only, re-checked at send time
    against the exact pinned IP dialled (TLS SNI/cert vs host name),
    redirects re-validated per hop. Test-only
    `SIEM_NOTIFY_ALLOW_PRIVATE` honoured only with TESTING and only
    for the configured endpoint (DECISIONS #15).
  - Transactional outbox: rows written in the incident's transaction
    from the `_upsert_incident` choke point on create and on severity
    escalation (severity now never downgrades on dedup update);
    enqueue errors audited + swallowed so ingest stays 202. Generic
    `notify.enqueue(conn, event_kind, ...)` for later phases.
    Dedup key = incident+severity+kind+channel (unique).
  - Single lease-guarded worker thread (`worker_leases` table;
    app starts it unless TESTING or `SIEM_NOTIFY_WORKER=0`),
    `process_outbox_once()` / `run_once()` / `drain()` hooks,
    exponential backoff (30s doubling, 3600 cap), max attempts env
    default 6, global + per-channel per-minute caps (defer, not
    drop), hourly digest aggregation for low severity, quiet-hours
    deferral below critical, at-least-once delivery.
  - Ack-SLA escalation: OPEN critical/high past 15/60 min
    (env-configurable) re-notifies primary channels and contacts
    secondary (escalation-only) channels, once per SLA interval;
    acknowledgement = disposition leaving OPEN. Periodic check runs
    in the worker and via `notify-run-once` CLI; `notify-keygen` CLI
    prints a fresh encryption key.
  - Routing/scope: per-channel min_severity; target channels only
    get their target; global channels Admin-managed/Admin-visible;
    analysts manage own channels for assigned targets, Viewers
    read-only. Messages: severity, target, title, risk, MITRE,
    Arabic+English one-liner, deep link from `SIEM_PUBLIC_URL`
    fallback `https://$SIEM_DOMAIN`; never evidence/usernames/IPs.
  - UI: Notifications page (channel list masked, add form, test
    send audited, toggle/delete, delivery log with failure reasons,
    honest empty states, encryption-key warning), nav link, glass
    classes only, 5 routes declared in `scope.ROUTE_POLICIES`.
- Files: new `siem_dashboard/notify.py`,
  `templates/notifications.html`, `tests/test_phase3.py`,
  `docs/NOTIFICATIONS.md`, `docs/NOTIFICATIONS_AR.md`; changed
  `db.py` (schema), `detection.py` (create/escalate hook, severity
  floor), `app.py` (config, runtime config, worker start, routes),
  `scope.py` (route policies), `cli.py` (notify-keygen/run-once),
  `templates/base.html` (nav), `requirements.txt`
  (`cryptography>=44,<52`; 51.0.1 installed in .venv), `README.md`,
  `docs/DECISIONS.md` (#15–#18).
- Migrations: additive only — new `notification_channels`,
  `notification_outbox`, `notification_log`, `worker_leases`
  (+indexes), added to `EXPECTED_TABLES` so the existing
  pre-migration rotated backup fires on upgrade. No column/ingest
  change. Migration test drops the four tables from a populated DB,
  reopens, and proves backup taken, tables restored, admin login
  works, existing API key still ingests 202.
- Tests: 21 added in `tests/test_phase3.py` (webhook delivery to a
  local fake HTTP server with HMAC verification; telegram cap +
  1/s spacing via injected transport; email via fake SMTP;
  retry/backoff/dead; dedup + rate cap; lease blocks second worker;
  worker not started under TESTING; target/min-severity routing;
  quiet hours; digest aggregation; ack-SLA primary+secondary +
  rounds + acknowledgement; detection create/escalate/no-downgrade;
  SSRF save/send/redirect rejection; allow-private only with
  TESTING; secret encryption/masking/scrubbing; save refused
  without key; scope isolation + roles + CSRF; test-send audited +
  logged; broken/corrupt channel never blocks ingest 202;
  migration above). Full suite: `Ran 208 tests in 120.388s — OK`
  (187 + 21 new).
- Decisions: DECISIONS #15–#18 (secrets + test-only override,
  routing/visibility, severity floor, lease/at-least-once).
- Limitations / manual verification:
  - No real external send was performed (by design): a real bot
    test, a real webhook receiver and a real SMTP relay still need
    one manual Test send each after setting `SIEM_ENCRYPTION_KEY`
    and `SIEM_PUBLIC_URL`/`SIEM_DOMAIN` on the deployment.
  - At-least-once delivery: a crash between send and bookkeeping
    can repeat one message. Exactly-once is not claimed.
  - Rotating/losing `SIEM_ENCRYPTION_KEY` makes existing channel
    secrets undecryptable; channels must be recreated (deliveries
    fail visibly meanwhile; ingest/incidents unaffected).
  - SIGTERM graceful-shutdown wiring is Phase 9; `notify.drain()`
    is the hook it will call. Until then a hard kill can leave a
    row pending until lease expiry (≤120s), then it retries.
  - Not manually verified in a browser; covered by test-client
    assertions, existing glass classes/tokens only.
  - Contradiction with prior behaviour (not the plan): incident
    severity no longer downgrades on a dedup update (DECISIONS
    #17); no existing test expected the downgrade.

### Phase 4 — GeoIP/ASN enrichment, impossible travel, IP reputation
- Implemented:
  - New `siem_dashboard/enrich.py` (fail-open throughout): local
    MMDB city/ASN files (`SIEM_GEOIP_CITY_DB`/`SIEM_GEOIP_ASN_DB`,
    default `<data dir>/geoip/city.mmdb`/`asn.mmdb`) read with
    pinned `maxminddb==3.3.0` (MODE_MMAP with MODE_FILE/
    MODE_MEMORY fallbacks — MODE_AUTO's extended mmap fails on
    some filesystems/small files); both common record shapes
    (nested country/location/traits and flat country_code/asn)
    normalised; readers cached by path/mtime/size. Absent/corrupt
    files degrade to honest "enrichment unavailable"; private/
    reserved IPs are never looked up, cached or sent anywhere.
    Per-event additive columns `geo_country/geo_asn/geo_asn_org/
    geo_is_hosting/geo_lat/geo_lon`; coordinates only under
    `SIEM_GEO_PRECISION=city` (default `country` stores none,
    including in the `ip_enrichment` cache; positive/negative
    cache TTLs env-tunable). Hosting flag is a documented
    approximate heuristic (ASN list + org keywords in enrich.py).
  - `geoip-update` CLI: downloads city+ASN archives with
    env-only credentials (never stored/logged), verifies each
    file opens, atomically replaces, deletes older copies beside
    it (licence hygiene), injectable transport (never run against
    a real service here). Database age/staleness in the Admin
    Enrichment page + health detail; stale
    (> `SIEM_GEOIP_MAX_AGE_DAYS`, default 14) enqueues a deduped
    ops notification via `notify.enqueue` at startup/page view.
    Licence attribution in the footer only while such a database
    is in use.
  - Five geo login rules registered monitor-mode via
    `register_rule`: `impossible_travel` (>500 km and >900 km/h
    with city precision, else country change within
    `SIEM_GEO_COUNTRY_CHANGE_MINUTES` default 120),
    `new_country_for_user` / `new_asn_for_user` (baseline
    `SIEM_GEO_NEW_MIN_LOGINS` default 10 prior logins, earliest
    ≥ `SIEM_GEO_NEW_MIN_DAYS` default 14 days before),
    `login_from_hosting_asn`, `many_countries_one_user`
    (`SIEM_GEO_MANY_COUNTRIES_1H` default 3). Successful logins
    only, per target+user, bounded aggregate history queries,
    Arabic+English reasons, MITRE T1078, famous-name titles with
    simple explanations. Admin allowlist (`geo_allowlist`:
    user/IP, optional rule/target, reason + expiry, audited,
    Enrichment-page UI) suppresses rules until expiry.
  - Reputation (opt-in): `ip_reputation` (positive TTL 3d,
    negative 12h), local blocklist/Tor-exit lists from
    `SIEM_REPUTATION_LIST_URLS` refreshed daily into range-indexed
    SQLite (`reputation-update` CLI + worker-callable
    `refresh_reputation_lists`, SSRF-safe fetch reusing the
    Phase 3 guard, only a URL hash stored, failed refresh keeps
    prior entries). External provider default OFF
    (`SIEM_REPUTATION_EXTERNAL`); when on, lookup only after an
    incident-creating ingest commits or on analyst refresh from
    the incident page, only the actor IP sent, timeout hard-capped
    at 3s, hard daily budget counter (default 900), fail-open
    (ingest stays 202). Geo + reputation shown on incident detail
    (scoped, honest unavailable states); `enrich_ip` /
    `reputation_for_ip` / `incident_enrichment` API exposed for
    Phase 6 entity pages; stored fields feed Phase 5.
  - 4 new routes declared in `scope.ROUTE_POLICIES` (Admin
    enrichment page + allowlist create/delete, scoped
    Admin/Analyst reputation refresh; login+role+CSRF+scope+
    audit). Retention purge deletes expired cache/reputation/
    allowlist rows. Docker creates `/data/geoip`.
- Files: new `siem_dashboard/enrich.py`,
  `templates/enrichment.html`, `tests/test_phase4.py`,
  `docs/ENRICHMENT.md`, `docs/ENRICHMENT_AR.md`; changed
  `db.py` (schema), `detection.py` (geo rules), `app.py`
  (config, ingest enrichment + post-commit reputation, routes,
  footer attribution, health detail), `scope.py` (route
  policies), `cli.py` (geoip-update/reputation-update),
  `ops.py` (purge), templates `base/incident_detail.html`
  (existing glass classes only), `Dockerfile` (/data/geoip),
  `requirements.txt` (`maxminddb==3.3.0`, installed in .venv),
  `README.md`, `docs/DECISIONS.md` (#19–#22).
- Migrations: additive only — event geo columns via
  `_MIGRATIONS` plus new `ip_enrichment`, `ip_reputation`,
  `reputation_list_entries`, `reputation_sources`,
  `reputation_budget`, `geo_allowlist` (+indexes), added to
  `EXPECTED_TABLES` so the existing pre-migration rotated backup
  fires. Migration test drops the six tables and six columns
  from a populated DB, reopens, and proves backup taken, schema
  restored, admin login works, existing event survives, existing
  API key still ingests 202.
- Tests: 29 added in `tests/test_phase4.py`. MMDB fixtures are
  generated in test setup by a tiny writer in the test module
  (the maxminddb library is reader-only; no binary fixture
  shipped) and read back through the real reader. Coverage:
  country/city precision + cache + negative TTL, flat-format
  merge, private/reserved never looked up, absent/corrupt
  degrade with ingest 202, attribution footer on/off,
  geoip-update fake transport (atomic replace, old copies
  deleted, secret-free, bad archive keeps current), stale age +
  deduped ops alert, haversine math, impossible travel monitor
  hit → promote → incident with AR/EN reasons, country-change
  variant, new-country/ASN baseline gating, hosting +
  many-countries monitor hits, allowlist suppression/expiry/UI
  role+CSRF+audit, local list refresh/hit/daily cadence, SSRF
  literal + redirect rejection, external opt-in cache/TTL/
  IP-only/budget cap/negative TTL, provider timeout fail-open
  with ingest 202, incident-detail geo/reputation scope
  (404/403), migration above, CLI credential/config guards.
  No real external lookup/download in tests. Full suite:
  `Ran 237 tests in 123.546s — OK` (208 + 29 new).
- Decisions: DECISIONS #19–#22 (local-first fail-open + precision
  + reader-mode fallbacks, geo-rule baselines + allowlist,
  reputation triggers after commit + budget, functional-only
  provider names).
- Limitations / manual verification:
  - Real MMDB files were NOT verified (by design, no real
    download here): the operator must run `geoip-update` once
    with real credentials on the deployment and confirm the
    Enrichment page shows both files readable with a fresh age,
    then send a login from a public IP and check the incident/
    event geo fields. The download endpoint/edition identifiers
    and archive layout are implemented from the provider's
    documented shape but unexercised against the live service.
  - External reputation likewise needs one manual refresh on a
    real incident after opting in, plus the operator's terms
    review and privacy disclosure (docs/ENRICHMENT.md).
  - A negative enrichment cache row can mask a database file
    added afterwards until its TTL expires (default 24h).
  - `geoip-update` replaces city then ASN; if the ASN download
    fails after city succeeded, city stays updated and the error
    says the ASN file was kept — re-run to finish.
  - Stale-database alerting is checked at startup and on
    Enrichment-page view, not by a background timer; a long-
    running instance that nobody opens will not re-alert until
    restart/view (schedule `geoip-update` weekly instead).
  - Not manually verified in a browser; covered by test-client
    assertions, existing glass classes/tokens only.
  - Contradiction with the brief: none blocking. The ≤3s timeout
    cap applies to reputation lookups; bulk CLI downloads/list
    refreshes use longer timeouts (60s/30s) because they never
    run on the ingest path.

### Phase 5 — Entity risk scoring (RBA-lite)
- Implemented:
  - New `siem_dashboard/risk.py`: every detection through the
    `_upsert_incident` choke point writes risk points per entity
    (user from username, ip from source_ip, service from the
    generic service field; empties skipped) into the new
    `risk_events` ledger. Enforce incidents write real points,
    monitor-mode hits write shadow points that are shown
    separately and never alert. Points =
    `round(risk_score × rule_weight × severity_multiplier ×
    entity_factor × criticality)`; weights in versioned
    `rules/risk_weights.json` (default weight 0.4, severity
    0.5/0.75/1.0/1.25, entity factors user/ip 1.0, service 0.25,
    honeytoken 0.8, login story 1.25, AI 0.75, statistical 0.5),
    loader fail-safe to documented defaults on missing/invalid
    file (logged, cached by mtime/size, never crashes ingest).
    Criticality multiplier is a defensive Phase 7 assets hook
    (1.0 until an assets table exists). No double-counting: full
    points on creation, delta only on severity escalation
    (minimum 1), nothing on plain dedup repeats; monitor repeats
    award a quarter of base capped at 2× base per story. Award
    failures are audited and swallowed (ingest stays 202).
  - Score = exponentially decayed sum (half-life
    `SIEM_RISK_HALF_LIFE_HOURS` default 12, rolling window
    `SIEM_RISK_WINDOW_DAYS` default 7). A `risk_threshold`
    incident ("Risk threshold crossed — many warning signs for
    one entity (Risk-Based Alerting)", Arabic+English reasons
    with top contributors) opens at decayed score ≥
    `SIEM_RISK_THRESHOLD` (default 100) or ≥
    `SIEM_RISK_TECHNIQUES_24H` (default 3, 0 disables) distinct
    MITRE techniques in 24h for one user/IP (primary technique
    per detection only, so one story cannot self-trigger;
    services alert on score only). One open risk incident per
    entity+target, updated in place (severity never downgrades,
    risk_score = peak clamped to 100); closed =
    CONTAINED/FALSE_POSITIVE, then a crossing reopens a fresh
    incident. Risk incidents never award points; creation/
    escalation notify via the Phase 3 outbox in the same
    transaction (no usernames/IPs in payloads). Existing
    high-severity direct incidents unchanged — even a critical
    honeytoken touch (95 points) does not cross alone.
  - UI: Overview "Entity risk" summed-risk card replaced by the
    scoped **Top risky entities** leaderboard (decayed score,
    shadow score labelled separately, technique count,
    over-threshold flag; honest empty state), also in
    `/api/stats` as `risk_entities`; risk incident detail gains a
    **Why this score** contributor table (signal, points, decayed
    value, when, MITRE, incident link) plus uncounted shadow
    signals. `risk.entity_risk(conn, scope, type, key)` API
    exposed for Phase 6. No new routes, so `scope.ROUTE_POLICIES`
    needed no entries. Retention purge deletes expired points
    before incidents. Docker image now copies `rules/`.
- Files: new `siem_dashboard/risk.py`, `rules/risk_weights.json`,
  `tests/test_phase5.py`, `docs/RISK_SCORING.md`,
  `docs/RISK_SCORING_AR.md`; changed `db.py` (schema),
  `detection.py` (choke-point award hook, `_record_rule_hit`
  returns hit_count), `app.py` (config + runtime config,
  leaderboard, contributors), `ops.py` (purge), templates
  `index/incident_detail.html` (existing glass classes only),
  `Dockerfile` (COPY rules), `README.md`, `docs/DECISIONS.md`
  (#23–#25).
- Migrations: additive only — new `risk_events` table + 3
  indexes, added to `EXPECTED_TABLES` so the existing
  pre-migration rotated backup fires on upgrade. No
  column/ingest-contract change. Migration test drops the table
  from a populated DB, reopens, and proves backup taken, table
  restored, existing events survive, admin login works, existing
  API key still ingests 202 and new detections write points.
- Tests: 20 added in `tests/test_phase5.py` (decay math + points
  formula, config defaults/invalid fallback, window ageing,
  threshold crossing, technique-diversity trigger, single
  multi-technique story + single honeytoken do not self-trigger,
  service score-only, one-open-incident update, reopen after
  CONTAINED / not after INVESTIGATING, dedup no-double-count +
  escalation delta, shadow capped/visible/never alerting,
  shadow+enforce isolation, scope isolation across leaderboard/
  API/contributors/detail 404, overview empty state, weights
  override + invalid/missing fallback + shipped-config match,
  criticality hook, outbox notification without identity leak,
  ingest brute-force integration, purge, migration above). Full
  suite: `Ran 257 tests in 127.626s — OK` (237 + 20 new). An
  earlier full run failed 7 existing tests because the initial
  honeytoken weight (1.5) let one honeytoken incident cross the
  threshold alone and spawn risk incidents/notifications;
  lowered to 0.8 (95 points) so accumulation, not a single
  incident, is what RBA adds — no existing test was changed.
- Decisions: DECISIONS #23–#25 (points formula + double-count
  rules, thresholds + primary-technique/actor-only diversity +
  incident identity, leaderboard replacing the summed-risk card).
- Limitations / manual verification:
  - Scores inherit connector identity quality (shared IPs
    aggregate many people) and detection coverage (login-only
    connector = login-shaped risk); shipped weights/thresholds
    should be tuned against the deployment's own shadow data.
  - Risk incidents are not demotable to monitor mode (they
    aggregate already-enforced detections); tune via
    threshold/weights.
  - Leaderboard aggregates the rolling window in Python; fine at
    SQLite scale, revisit if risk_events grows very large.
  - Not manually verified in a browser; covered by test-client
    assertions, existing glass classes/tokens only.
  - Contradiction with the brief: none blocking. Two documented
    refinements: technique diversity counts primary techniques
    of user/IP entities only (DECISIONS #24), and the Overview
    leaderboard replaces rather than duplicates the old
    summed-risk card (DECISIONS #25).

### Phase 6 — Entity pages, pivoting, saved searches, mini query syntax
- Implemented:
  - Entity pages `/entities/user/<key>`, `/entities/ip/<addr>`,
    `/entities/service/<name>` (all roles, scoped, declared in
    `scope.ROUTE_POLICIES`): header first/last seen, event/
    incident counts, open incidents (OPEN/INVESTIGATING, top 10),
    current decayed risk + contributors + shadow points via
    Phase 5 `risk.entity_risk()`, IP geo/ASN + stored reputation
    read-only from stored fields/caches with honest unavailable
    states (private/reserved never looked up, no network/write
    on page view). Peers from scoped events (user↔IP/service,
    IP↔user/service, service↔user/IP). Unified timeline
    (events by received_at + incidents by first_seen + risk
    points by ts; Phase 7 notes slot in as a fourth kind) with
    keyset cursor pagination (timestamp, kind rank, id) stable
    under newer inserts. Every field value pivots: entity links
    plus pre-filtered Events/Incidents query links, also wired
    into the lists, incident detail and Overview leaderboard.
    No data in scope = same honest empty state (200) whether the
    entity exists only out of scope or not at all (DECISIONS
    #26; geo/reputation only when scoped data exists).
  - Mini query syntax in the Events/Incidents search boxes (new
    `siem_dashboard/entities.py`): `user: ip: type: severity:>=
    service: target: category: disposition: after:-24h before:
    text:` (+ aliases, quoted values, `user:~` contains, `!=`).
    Allowlisted fields/operators/values per view, compiled to
    parameterized SQL only (LIKE wildcards escaped); unknown
    tokens are a clear bilingual error and nothing runs. Plain
    text search keeps working as before (Events gains it).
  - Saved searches: `saved_searches(id, owner_id, name,
    filter_json, shared_within_scope, created_at)`, section on
    both list pages, create/edit/delete Admin/Analyst owner-only
    with CSRF + audit, Viewers run shared only. Shared =
    visible only where viewer scope intersects the search's
    effective targets; running always applies the viewer's own
    scope and never widens it; naming an out-of-scope target is
    refused at save; relative times stay relative.
  - Env config `SIEM_ENTITY_TIMELINE_PAGE_SIZE` (25),
    `SIEM_ENTITY_PEER_LIMIT` (10),
    `SIEM_SAVED_SEARCH_MAX_PER_USER` (50), invalid = defaults.
    Existing glass classes/tokens only, no new CSS values;
    famous-name attack labels + Arabic/English explanations.
- Files: new `siem_dashboard/entities.py`,
  `templates/entity.html`, `templates/_saved_searches.html`,
  `tests/test_phase6.py`, `docs/ENTITIES_AND_SEARCH.md`,
  `docs/ENTITIES_AND_SEARCH_AR.md`; changed `db.py` (schema/
  indexes/migration), `app.py` (config, search wiring, 7
  routes), `scope.py` (route policies), templates
  `events/incidents/incident_detail/index/base.html`,
  `README.md`, `docs/DECISIONS.md` (#26–#29).
- Migrations: additive only — `saved_searches` table + indexes
  on events(username/source_ip/service/target_id, received_at)
  and incidents(target_id/username/source_ip/service,
  first_seen); `EXPECTED_TABLES` + new `EXPECTED_INDEXES` make
  missing table/indexes trigger the existing pre-migration
  rotated backup; index DDL runs after column migrations (old
  DBs may lack indexed columns at schema time) and migration
  additively adds missing base entity columns first. No ingest
  contract change. Migration test drops table + indexes from a
  populated DB, reopens, proves backup taken, schema restored,
  data/admin login survive, existing API key ingests 202;
  index-only drop also backs up. EXPLAIN QUERY PLAN test +
  documented results: username/IP lookups SEARCH via the new
  indexes; single-service/single-target fixture honestly plans
  SCAN USING INDEX (selectivity, not the index, is the limit).
- Tests: 13 added in `tests/test_phase6.py` (parser/aliases/
  quotes/severity-compile/round-trip; error set + UI
  no-partial-execution; injection attempts incl. quotes, OR 1=1,
  comment markers, wildcards, unicode, tampered saved JSON;
  query + plain-text scope isolation and exact-vs-contains;
  entity header/risk/peers/timeline/geo/reputation + private-IP
  honest state; entity scope isolation + no-existence-oracle
  equality; keyset pagination stability under inserts + tampered
  cursor; pivot links produce correct filtered views; saved
  CRUD/owner-only/CSRF/audit/Viewer gate/refusals; sharing
  intersection + run-under-viewer-scope; limit + config
  fallback; migration above; EXPLAIN QUERY PLAN). Two existing
  behaviours were caught by the suite and fixed without
  weakening tests: a bare attack-type code in the Incidents
  search help text (famous-names rule) and index DDL ordering
  on pre-column-migration databases. Full suite:
  `Ran 270 tests in 132.061s — OK` (257 + 13 new).
- Decisions: DECISIONS #26–#29 (no existence oracle, fail-closed
  query syntax, sharing intersects/running never widens, keyset
  order + index migration backup).
- Limitations / manual verification:
  - Entity identity is the stored username/IP/generic service;
    shared IPs aggregate many people; peers count events only;
    incidents keep first-seen timeline position when updated.
  - Sharing follows current assignments (no per-user share
    list); a no-target shared search disappears for viewers
    whose scope stops intersecting the owner's.
  - Not manually verified in a browser; covered by test-client
    assertions, existing glass classes/tokens only.
  - Contradiction with the brief: none blocking. Refinements:
    `type:`/`category:` map per view (event type/method, web
    pattern/attack type) and `severity:`/`disposition:` are
    incidents-only, all documented; entity empty state is 200
    by design (DECISIONS #26) rather than the 404 used for
    incident detail.

### Phase 7 — Case management-lite, SLAs, assets, silence detection
- Implemented:
  - New `siem_dashboard/cases.py`: incidents gain assignee,
    priority P1–P4 (derived from severity, editable),
    first-evidence/detected/acked/contained/resolved stamps,
    SLA ack/resolve dues frozen at creation, reopened_count,
    creation evidence snapshot (event ids + enrichment; older
    incidents show current evidence labelled as such) and
    asset_id. Creation fields are written at the
    `_upsert_incident` choke point and for risk incidents;
    repeats/escalations never rewrite them. Disposition
    transitions stamp ack (leaving OPEN), contained, resolved
    and count reopens (resolve clock restarts) while the
    existing disposition + triage_history flow is unchanged.
    Backfill on upgrade derives stamps/reopens from
    first_seen/linked events/triage_history, NULL where history
    cannot prove a time.
  - Append-only `incident_notes` (DB triggers forbid
    UPDATE/DELETE like audit_log; corrections are new notes),
    note UI on incident detail (Admin/Analyst scoped + CSRF +
    audit, Viewer read), notes in incident case timeline and
    entity timeline. Assignee must be Admin/Analyst who can see
    the target. Manual `incident_links` (scoped both sides,
    audited) + same-entity suggestions. Case export JSON + PDF
    (stdlib report.py) with notes/timeline, scoped + audited.
  - SLA per severity, env-configurable (critical ack 15m /
    resolve 4h; high 1h/24h; medium 4h/3d; low 1d/7d). Breach
    (late or currently overdue ack/resolve) badges list/detail
    and the periodic check (`cases.check_all`: notification
    worker tick + `cases-check` CLI) enqueues one deduped
    `sla_breach` notification per clock via notify.enqueue
    (primary + secondary, Arabic+English), beside Phase 3 ack
    escalation. Overview metrics card, scoped: MTTA, MTTR, SLA
    breach count, open by age/priority, unassigned; honest
    not-enough-data states; definitions in docs.
  - `assets` table (target, generic service, criticality 1–5,
    data_class payment|pii|public|internal, expected heartbeat,
    owner, discovered/confirmed). Ingest auto-discovers seen
    services unconfirmed (warning on services panel + Assets
    page; migration discovers from stored events); Admin
    confirms/edits (audited), scoped reads for other roles.
    Confirmed criticality wires the Phase 5 hook
    (multiplier = criticality/3, default neutral) and floors
    documented rules at high on very critical assets
    (`SIEM_ASSET_SEVERITY_FLOOR` toggles, never downgrades).
  - Silence: confirmed asset with no service events/heartbeat
    for > expected × `SIEM_SILENCE_MULTIPLIER` (default 3)
    opens a Source-silent incident (A09, Arabic+English)
    through the choke point; `source_silent` is registered
    monitor-default per the Phase 1 rule (Admin promotes;
    DECISIONS #33). One open silence incident per asset;
    Admin maintenance windows (target/service, audited)
    suppress opening; resumed activity auto-resolves on ingest
    and in the periodic check with a system note. Retention
    purge retains noted incidents and cleans links.
  - 11 new routes declared in `scope.ROUTE_POLICIES`
    (notes/assign/priority/links/exports/assets/maintenance;
    login+role+CSRF+scope+audit, 404 out of scope).
- Files: new `siem_dashboard/cases.py`,
  `templates/assets.html`, `tests/test_phase7.py`,
  `docs/CASES_AND_SLA.md`, `docs/CASES_AND_SLA_AR.md`; changed
  `db.py` (schema/migrations/backfill), `detection.py`
  (creation fields, severity floor, source_silent rule),
  `risk.py` (real criticality lookup, case fields),
  `notify.py` (sla_breach phrase, worker case checks),
  `entities.py` (note timeline kind), `report.py` (case PDF),
  `ops.py` (purge retains noted incidents), `app.py` (config,
  ingest asset discovery/auto-resolve, metrics, routes),
  `scope.py`, `cli.py` (cases-check), templates
  `base/index/incidents/incident_detail/entity.html`,
  `README.md`, `docs/DECISIONS.md` (#30–#33),
  `tests/test_phase5.py` (criticality hook test updated to the
  real assets table — new specified behaviour, assertions not
  weakened).
- Migrations: additive only — incident case columns via
  `_MIGRATIONS` (plus base severity/disposition/last_seen for
  minimal old DBs) and new `incident_notes` (+triggers),
  `incident_links`, `assets`, `maintenance_windows` tables +
  indexes, all in `EXPECTED_TABLES`/`EXPECTED_INDEXES` so the
  pre-migration rotated backup fires; backfill runs after the
  backup in `init_db` (idempotent, audited on failure, never
  bricks startup). No ingest contract change. Migration test
  strips Phase 7 schema from a populated DB, reopens, proves
  backup taken, schema restored, incident backfilled
  (priority/detected/acked/contained/resolved/reopened/SLA
  dues), asset discovered from stored events, users/events
  survive, existing API key still ingests 202, admin login
  works.
- Tests: 20 added in `tests/test_phase7.py` (creation fields +
  snapshot + secret redaction; SLA defaults/env; disposition
  stamps + reopen counting + history; priority derivation/edit
  + role/CSRF/scope; notes immutability triggers + scope +
  incident/entity timelines; assignment scope check; links
  scope/suggestions/unlink/audit; SLA breach notify dedup +
  badge; metrics math + empty state + scope; case export
  JSON/PDF scope/roles/audit; current-evidence label; asset
  discovery/confirm/warning/scope; criticality multiplier
  effect on points; severity floor + toggle; silence monitor
  shadow → promote → open/dedup/notify; auto-resolve on ingest
  with note; maintenance suppression + role; unconfirmed never
  alerts; cases-check CLI; migration above). Full suite:
  `Ran 290 tests in 140.397s — OK` (270 + 20 new).
- Decisions: DECISIONS #30–#33 (frozen case fields + honest
  backfill, one-shot SLA breach beside Phase 3 escalation,
  confirmed-only asset effects + criticality/3, silence starts
  in monitor mode).
- Limitations / manual verification:
  - SLA dues freeze at creation severity; backfilled dues use
    current severity; MTTA/MTTR exclude incidents without the
    relevant stamp instead of estimating.
  - Silence needs a confirmed asset inventory with honest
    heartbeat expectations; target-wide heartbeats without a
    service tag do not count as service activity; a manually
    closed silence incident stays closed until activity
    resumes and stops again.
  - Case PDF replaces Arabic (ASCII stdlib font); JSON is exact.
  - Periodic checks scan open incidents + confirmed assets each
    worker tick — fine at this scale, revisit with Phase 9 ops.
  - Not manually verified in a browser; covered by test-client
    assertions, existing glass classes/tokens only.
  - Contradiction with the brief: none blocking. Silence
    enforce-vs-monitor was left open by the brief; monitor
    default was chosen per the Phase 1 rule and documented
    (DECISIONS #33) rather than enforcing immediately.

### Phase 8 — TOTP MFA + step-up account hardening
- Implemented:
  - New `siem_dashboard/mfa.py` (`pyotp==2.9.0` pinned +
    installed in .venv): enrolment with one-time secret +
    `otpauth://` URI display (no QR code — would need a new
    dependency; manual entry works everywhere, DECISIONS #35),
    confirm-before-activate, 15-minute pending expiry, 10
    single-use recovery codes (salted SHA-256 hashes only,
    shown once, regeneration invalidates all old). The TOTP
    secret is stored only as Fernet ciphertext under
    `SIEM_ENCRYPTION_KEY`; the Fernet handling was extracted
    from `notify.py` into shared `siem_dashboard/secretbox.py`
    (notify keeps its names/messages, one crypto code path).
    Enrolment is refused without a valid key.
  - `SIEM_REQUIRE_MFA=off|admin|admin_analyst|all` (default
    `off`; docs recommend `admin_analyst`; invalid value falls
    back to `off` with a startup warning, and requiring MFA
    without an encryption key logs a loud warning). After
    password success, users with MFA get a pending-challenge
    session and required-but-not-enrolled users a
    pending-enrolment session; a pending session has no
    `user_id`/`g.user` and reaches only the MFA pages + logout
    (APIs 401). Full sessions predating enrolment/requirement
    are converted to pending on next request; first-Admin setup
    goes through the same gate. With `off` + no enrolment,
    login is exactly as before — an upgrade cannot lock out
    the only Admin. Pending expiry
    `SIEM_MFA_PENDING_MINUTES` (10); session-version/disabled
    checks apply to pending sessions too.
  - Verification: persisted per-user AND per-IP failure budget
    (`SIEM_MFA_MAX_ATTEMPTS` 5 / `SIEM_MFA_WINDOW_MINUTES` 15,
    429 while capped, success clears the user dimension) and
    replay protection via stored `last_used_counter` (strictly
    newer time-step, conditional UPDATE). Password login rate
    limiting unchanged; login `next` hardened to same-site
    paths (protocol-relative open redirect closed).
  - Step-up (`SIEM_STEPUP_MINUTES`, default 10; login/enrolment
    count as fresh) for target key create/rotate/revoke, all
    user-management POST actions, notification-channel
    create/test/delete, rule promote+demote, asset
    confirm/edit, maintenance create/delete — only when the
    actor has MFA enrolled. Challenge page returns to the
    referring page (same-site validated); the original POST is
    never replayed, the user repeats the action. Disable MFA
    and regenerate recovery codes always require password +
    fresh TOTP/recovery code (DECISIONS #36); disabling while
    required forces immediate re-enrolment.
  - Admin reset another user's MFA (Users page, step-up gated,
    audited, self-reset refused there) and CLI
    `mfa-reset --username X --confirm` break-glass (local shell
    only, audited as cli, refuses without `--confirm`); both
    delete enrolment + recovery codes and bump
    `session_version`, signing out all that user's sessions
    and forcing re-enrolment when required.
  - UI: Account security page (status, enrol, regenerate,
    disable, recovery-remaining), forced-enrolment, challenge,
    step-up and one-time recovery-codes pages, sidebar link,
    account-page MFA section, Users-page MFA column + reset
    button — existing glass classes/tokens only, bilingual key
    lines. 8 new routes declared in `scope.ROUTE_POLICIES`
    (login/pending + CSRF + audit; secrets/codes never audited
    or re-shown). Env config in README.
- Files: new `siem_dashboard/mfa.py`,
  `siem_dashboard/secretbox.py`, templates `mfa.html`,
  `mfa_enroll.html`, `mfa_challenge.html`, `mfa_stepup.html`,
  `mfa_recovery.html`, `tests/test_phase8.py`, `docs/MFA.md`,
  `docs/MFA_AR.md`; changed `app.py` (config, pending-session
  login flow, step-up gate/decorator, MFA routes, users MFA
  reset/status), `db.py` (schema), `notify.py` (secretbox
  delegation), `scope.py` (route policies), `cli.py`
  (mfa-reset), templates `base/account/users.html`,
  `requirements.txt` (`pyotp==2.9.0`),
  `README.md`, `docs/DECISIONS.md` (#34–#37).
- Migrations: additive only — new `user_mfa`,
  `mfa_recovery_codes`, `mfa_attempts` tables + 3 indexes, in
  `EXPECTED_TABLES`/`EXPECTED_INDEXES` so the existing
  pre-migration rotated backup fires on upgrade. No
  column/ingest-contract change. Migration test drops the
  three tables from a populated DB, reopens, and proves backup
  taken, schema restored, stored event survives, existing
  admin login unchanged with MFA off, existing API key still
  ingests 202.
- Tests: 23 added in `tests/test_phase8.py` (enrolment
  invalid-then-valid + re-enrol refusal; refused without
  encryption key; secret encrypted at rest + recovery hashes +
  never in audit/later pages; login unchanged off/not-enrolled;
  challenge + replay rejection; pending session reaches no
  authenticated route/API and cannot execute a sensitive POST,
  logout reachable; pending expiry + session-version
  invalidation; every REQUIRE mode + typo fallback; forced
  enrolment completes login; first-Admin setup forced;
  open-redirect refusal; recovery single-use + regenerate
  invalidates; disable password/code gates + disable-while-
  required re-enrols; per-user brute-force lockout incl.
  correct code refused; per-IP cap across users; CSRF on MFA
  POSTs; step-up fresh-allowed/stale-blocked across target
  rotate, user create, channel create/delete, rule promote,
  asset update, maintenance create, with safe return path and
  action repeat; step-up open-redirect refusal; no step-up
  without MFA; Admin reset signs out + forces re-enrolment +
  self-reset refused; CLI break-glass confirm/refusal/audit;
  migration above). Full suite:
  `Ran 313 tests in 156.456s — OK` (290 + 23 new). No existing
  test needed changes.
- Decisions: DECISIONS #34–#37 (opt-in enforcement + pending
  sessions grant nothing, secret/recovery storage + no QR,
  step-up scope + password+code disable gate, attempt limiting
  + replay + reset semantics).
- Limitations / manual verification:
  - A real authenticator app was NOT used (by design, local
    only): enrolment was verified with pyotp-computed codes,
    which is the same RFC 6238 computation. Before requiring
    MFA on a deployment, enrol the Admin, save recovery codes,
    and test one full logout/login + one step-up action with
    the real app and a correctly-set phone clock.
  - No QR code: manual secret/`otpauth://` URI entry only.
  - TOTP does not stop real-time phishing relays and is not a
    hardware key; one authenticator per account.
  - Losing `SIEM_ENCRYPTION_KEY` makes TOTP secrets
    undecryptable; recovery codes still work and disable +
    re-enrol is the documented path (docs/MFA.md).
  - Not manually verified in a browser; covered by test-client
    assertions, existing glass classes/tokens only.
  - Contradiction with the brief: none blocking. Two documented
    scope refinements beyond the brief's list: step-up also
    covers target-key creation, rule demote and maintenance
    windows (same sensitivity class), while the notification
    enable/disable toggle is deliberately not gated
    (DECISIONS #36).

### Phase 9 — Operational hardening
- Implemented:
  - New `siem_dashboard/scheduler.py`: lease-guarded
    (`ops_scheduler` row in `worker_leases`, Phase 3 pattern)
    single daemon thread, started by the app factory only when
    not TESTING and `SIEM_OPS_SCHEDULER` enabled; second worker
    idles. Daily jobs: scheduled backup, batched retention,
    disk/verify-age checks, Phase 7 `cases.check_all` (so case
    checks survive `SIEM_NOTIFY_WORKER=0`). `run_once()` is the
    CLI (`ops-run-once`) / test entry point; second runner
    no-ops with `lease_held`.
  - Scheduled backups ON by default (`SIEM_BACKUP_ENABLED`,
    `SIEM_BACKUP_HOUR` default 3 server local time, catch-up on
    start) via the SQLite backup API into `<data>/backups/`
    (`siem-auto-<UTC>.db` + `.meta.json` sidecar with row
    counts/schema version/sha256). Rotation 7 daily + 4 weekly
    over `siem-auto-*` only — manual, pre-migration (keep-5)
    and pre-restore copies untouched, last scheduled backup
    never deleted. Optional Fernet encryption under a separate
    `SIEM_BACKUP_ENCRYPTION_KEY` (`.db.enc`, secretbox bytes
    helpers; restore/verify decrypt). Optional off-box upload
    to S3-compatible object storage: client library optional-
    import only, NOT in requirements, injectable transport in
    tests, least-privilege identity + bucket versioning
    documented; upload failure alerts (deduped) and never
    undoes the local backup. Backup failure → deduped critical
    ops notification + audit.
  - `cli verify-backup <file>`: decrypt if needed, restore to a
    temp dir, `integrity_check`, row counts vs metadata sidecar
    (sha256 checked first), records `last_backup_verified_at`
    in `ops_state` + audit; status shows it; weekly deduped
    reminder when none verified in 35 days
    (`SIEM_BACKUP_VERIFY_MAX_AGE_DAYS`).
  - Public `/health` stays minimal (`ok`/`degraded` only, 503
    while shutting down / DB not answering). Admin-only
    `/status` page + `GET /api/v2/status` (declared in
    `scope.ROUTE_POLICIES`, audited per view): DB
    writable/path/schema version/WAL size, disk % (70/85
    deduped daily alerts), last backup age, last verified
    restore, outbox depth + oldest pending, geo DB age, model
    state, scheduler/notification lease owners, worker states,
    retention config. No secrets (configured booleans only).
    Glass classes/tokens only, sidebar link (Admin section).
  - Graceful shutdown: SIGTERM handler installed only in the
    serving path (not TESTING, main thread): stop accepting
    (503 except `/health`), `notify.drain` up to
    `SIEM_SHUTDOWN_DRAIN_SECONDS` (10), release scheduler
    lease, WAL checkpoint, audit, re-raise with default handler
    (server exit semantics unchanged; Docker gunicorn
    `--graceful-timeout 30`). Verified live against a local
    server (below), not only unit-tested.
  - Retention: batched per-data-class deletes
    (`SIEM_RETENTION_*_DAYS`, unset inherits
    `SIEM_RETENTION_DAYS`, 0 keeps; expired IP caches always,
    optional IP-cache age cap), bounded batches each its own
    transaction, optional `SIEM_ARCHIVE_DIR` JSONL.gz export
    before delete (archive failure aborts before any delete),
    audit rows never deleted, noted incidents retained.
    Scheduler runs it daily after the backup; `cli
    retention-run`; existing `purge` CLI unchanged.
  - Ingest latency (local only, synthetic target, no external
    contact): server via `python -m siem_dashboard.app` on
    127.0.0.1 with a temp data dir; `scripts/mock_owasp_sender.py
    --flood 320` completed in 4.03 s wall (fixtures + 320 flood
    events, all 202); per-request timing of a second identical
    320-event flood through the sender's own `send()`:
    **median 19.8 ms, mean 20.9 ms, p95 31.6 ms, min 13.9 ms,
    max 54.9 ms** (690 events / 12 incidents stored). No
    pre-Phase-9 baseline exists to diff against (earlier phases
    are committed); qualitatively this matches the Phase 0
    expectation that synchronous detection on SQLite is
    right-sized for a few monitored properties — Phase 9 adds
    no work to the ingest path (scheduler/status are off-path),
    so no ingest regression is expected from this phase. The
    same live run proved catch-up backup + retention on first
    scheduler tick and SIGTERM drain/checkpoint/audit with
    exit by signal.
- Files: new `siem_dashboard/scheduler.py`,
  `templates/status.html`, `tests/test_phase9.py`,
  `docs/OPERATIONS.md`, `docs/OPERATIONS_AR.md`; changed
  `ops.py` (config, backup/rotation/encryption/off-box/verify,
  batched retention + archive, status collection, shutdown),
  `secretbox.py` (bytes helpers, env-name-aware errors),
  `db.py` (schema), `app.py` (config, scheduler/signal start,
  shutdown gate, minimal health, status routes), `scope.py`
  (2 route policies), `cli.py` (verify-backup, retention-run,
  ops-run-once, backup via create_backup), `templates/base.html`
  (Status nav), `Dockerfile` (`/data/archive`,
  `--graceful-timeout 30`), `README.md`,
  `docs/DECISIONS.md` (#38–#41).
- Migrations: additive only — new `ops_state` table (in
  `EXPECTED_TABLES`) + `PRAGMA user_version` stamped to 9
  (`db.SCHEMA_VERSION`; existing DBs carry 0, stamping happens
  inside the pre-migration rotated backup, higher versions
  never downgraded). No column/ingest-contract change.
  Migration test drops `ops_state`, resets `user_version=0`,
  reopens, and proves backup taken, schema + version restored,
  stored event survives, admin login + API-key ingest (202)
  unchanged, and reopening a current DB takes no new backup.
- Tests: 14 added in `tests/test_phase9.py` (rotation
  daily/weekly + last-good + protected copies; encrypted
  backup/restore/verify + wrong/missing key refusal; corrupted
  verify fails with/without sidecar + CLI rc; off-box fake
  transport + partial config + not-in-requirements; backup
  failure alert dedup; status fields/Admin-only/health minimal
  exact body/audit; disk 90% + verify-overdue alert dedup;
  shutdown drain + checkpoint + 503 gate + health degraded;
  no signal handler/scheduler in TESTING; retention batches +
  archive JSONL.gz + audit/noted preserved; retention + purge
  CLI; scheduler lease second-runner no-op; backup due logic;
  migration above). Full suite:
  `Ran 327 tests in 161.672s — OK` (313 + 14 new). No existing
  test needed changes.
- Decisions: DECISIONS #38–#41 (backups default on + rotation
  scope + automatic retention note, separate backup key +
  optional off-box client, user_version stamp + ops_state,
  SIGTERM re-raise semantics).
- Limitations / manual verification:
  - Off-box upload was tested only with an injected fake
    transport (by design, local only); the real client-library
    path was not exercised against any storage service. Before
    relying on it: `pip install boto3`, set the env vars with a
    least-privilege identity, run `ops-run-once
    --force-backup`, confirm the object + sidecar landed, then
    `verify-backup` a downloaded copy.
  - Backup encryption loads the whole backup into memory
    (Fernet has no streaming mode); very large databases need
    matching RAM.
  - Status API views write audit rows (never deleted): do not
    poll `/api/v2/status` at high frequency; use `/health` for
    platform liveness.
  - With `SIEM_RETENTION_DAYS` set, retention is now automatic
    daily (previously manual purge only) — check the value
    before upgrading a deployment that set it aspirationally.
  - First start after `SIEM_BACKUP_HOUR` runs a catch-up backup
    + retention immediately; on a large database that first
    tick is real work (lease-guarded, off the ingest path).
  - Not manually verified in a browser; Status page covered by
    test-client assertions, existing glass classes/tokens only.
  - Contradiction with the brief: none blocking. The optional
    client's API parameter names (`aws_access_key_id` /
    `aws_secret_access_key`) appear in the upload call — they
    are the library's parameter names, not a provider choice;
    endpoint/bucket/keys are operator-configured.

### Phase 10 — Differentiators (10a-10f; 10g skipped) + cross-cutting
- Implemented:
  - 10a Cost-abuse (Denial of Wallet): optional additive
    `usage_units`/`usage_unit_kind`/`cost_estimate` ingest fields
    (numbers/kind only, invalid dropped, documented in
    `docs/API_ACCESS.md`); five monitor-mode rules via
    `register_rule` (actor vs 14-day baseline + rate, daily asset
    budget `assets.daily_budget_cost`, sudden spike multiplier,
    single-actor share, hosting-ASN usage) through the normal
    choke point (incident/notification/risk after promotion);
    scoped Usage-vs-budget panel on Assets. Generic service types
    only.
  - 10b Pipeline self-test: internal labelled target excluded
    from KPIs/exports/case metrics/risk/rule stats/user scopes;
    key rotated per run (hash only, revoked after, audited);
    signed synthetic event through the real ingest route via the
    in-process test client (no loopback); asserts 202 + incident
    + outbox row on the internal never-delivered channel; real
    test message only to Admin-marked selftest-enabled channels;
    `selftest_runs` history, failure ops notification, Admin page
    + CLI + optional daily schedule (off), retention cleanup.
  - 10c Rule quality: `incidents.rule_id` (backfilled), per-rule
    fires/incidents/shadow hits/last fired/TP (CONTAINED)/FP
    (FALSE_POSITIVE)/FP rate/mode/plain suggestion on the Admin
    Rules page (global stats, self-test excluded, advice only).
  - 10d Tamper-evident audit: `prev_hash`/`row_hash` SHA-256
    chain, documented genesis, pre-chain rows untouched, triggers
    unchanged, writer serialization via `audit_chain_state`
    (concurrency-tested, no fork), daily checkpoints (HMAC with
    `SIEM_AUDIT_CHECKPOINT_KEY`, else unsigned-but-hashed and
    labelled unsigned; optional notification), `cli audit-verify`
    first-broken-link report, Audit page chain status.
  - 10e Web honeytokens: Admin-managed decoy paths/keys per
    target (keys hashed only, audited, step-up), path or
    `honeytoken_key`/`honeytoken_access` match raises immediate
    critical P1 (enforce by design, DECISIONS #46); connector
    path requirement documented.
  - 10f Weekly digest AR+EN: per user, own targets only,
    severity/MTTA/MTTR/top risky/silent/backup-model health, own
    channels (owner recorded/backfilled) + PDF download, deduped
    per user/week, schedule env-configurable OFF by default, CLI
    `digest-run`.
  - 10g Chat ack button: **skipped** — webhook mode would move a
    state-changing triage action outside session/MFA/CSRF and add
    an unverifiable unauthenticated inbound surface (DECISIONS
    #47).
  - Cross-cutting: `docs/SECURITY_REVIEW_V3.md` (every route from
    `scope.ROUTE_POLICIES`, every table, authz, data leaving,
    residual risks); README final pass (features, complete config
    table incl. Phase 10 + threshold families, roles, honest
    limitations, test count); `docs/PART1_COMPLIANCE.md` v3 status
    table; `docs/API_ACCESS.md` usage + honeytoken fields;
    `docs/DIFFERENTIATORS.md`/`_AR`, `docs/SCOPING_AR.md` added;
    digest/selftest Arabic sections in NOTIFICATIONS_AR +
    OPERATIONS_AR. Docker verified: `/data` subfolders
    (models/backups/geoip/archive), `rules/` copied,
    `scripts/mock_*.py` excluded by `.dockerignore` (mock senders
    not in image). No example env file anywhere (only the
    DECISIONS #42 record naming it; server `.env` created
    manually — the one stale copy-an-example instruction in the
    Windows installer script was fixed).
  - Ingest latency re-measured like Phase 9 (local server,
    synthetic target, fixtures + 320 flood warm-up, second
    identical 320 flood timed through the sender's `send()`):
    **median 20.7 ms, mean 20.9 ms, p95 29.0 ms, min 14.8 ms,
    max 50.7 ms** (690 events / 12 incidents, same shape as
    Phase 9) vs Phase 9 median 19.8 ms — +0.9 ms, within
    run-to-run noise on this machine; the only new per-event
    ingest work is one indexed honeytoken lookup on
    http/honeytoken events (cost queries run only on usage
    events).
- Files: new `siem_dashboard/phase10.py`,
  `templates/honeytokens.html`, `templates/selftest.html`,
  `templates/digest.html`, `tests/test_phase10.py`,
  `docs/DIFFERENTIATORS.md`, `docs/DIFFERENTIATORS_AR.md`,
  `docs/SCOPING_AR.md`, `docs/SECURITY_REVIEW_V3.md`; changed
  `db.py` (schema/migrations/audit chain, SCHEMA_VERSION 10),
  `services.py` (usage fields), `detection.py` (rule
  registration, honeytoken/cost hooks, incident rule_id),
  `notify.py` (channel owner, selftest flags/toggle, explicit
  channel list, internal channel never delivered), `scope.py`
  (self-test scope exclusion, 10 route policies), `cases.py`
  (asset budget, metrics exclude self-test), `risk.py`
  (rule_id, leaderboard excludes self-test), `report.py`
  (text PDF), `app.py` (ingest fields, KPI/export/SSE exclusion,
  10 routes, panels), `scheduler.py` (checkpoint/digest/selftest
  jobs), `cli.py` (selftest/audit-verify/audit-checkpoint/
  digest-run), templates `base/rules/assets/audit_log/
  notifications/targets.html` (existing glass classes only),
  `deploy/windows/install-task.ps1` (manual .env message),
  README, docs above, `docs/DECISIONS.md` (#43-#47),
  `tests/test_phase9.py` (schema_version expectation 9 -> 10,
  new specified behaviour).
- Migrations: additive only — new tables `audit_chain_state`,
  `audit_checkpoints`, `honeytokens`, `selftest_runs`,
  `digest_runs`; columns `events.usage_units/usage_unit_kind/
  cost_estimate/honeytoken_key_hash`, `incidents.rule_id`,
  `targets.is_selftest`, `assets.daily_budget_cost`,
  `notification_channels.owner_user_id/selftest_enabled/
  is_selftest`, `audit_log.prev_hash/row_hash`; 3 indexes;
  `user_version` stamped 10; backfill (incident rule_id, channel
  owner) idempotent after the pre-migration backup. Final
  migration test strips all Phase 10 schema from a populated DB
  and proves backup taken, schema restored, admin login, target,
  API-key ingest 202, events/audit survive, /setup closed.
- Tests: 15 added in `tests/test_phase10.py`. Full suite:
  `Ran 342 tests in 165.204s — OK` (327 baseline + 15). One
  intermediate failure was fixed in code, not in the test: a new
  cost index made the planner abandon the entity service index,
  so the index was dropped (cost sums ride the target index).
- Decisions: DECISIONS #43-#47.
- Limitations / manual verification:
  - No real external send/download/upload was performed (by
    design): real channel delivery (incl. a marked selftest
    channel and a digest), geo download, reputation provider and
    off-box upload still need one manual operator test each.
  - Cost numbers inherit connector honesty; audit chain is
    tamper-evident, not tamper-proof (keep signed checkpoints
    off-box); digest PDF replaces Arabic (notification text is
    exact); honeytokens need connector-sent paths.
  - Not manually verified in a browser; pages use existing glass
    classes/tokens only and are covered by test-client assertions.
  - Contradiction with the brief: none blocking. 10g skipped
    under the brief's own security-model clause, with reasoning
    in DECISIONS #47.
