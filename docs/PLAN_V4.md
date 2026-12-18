# PLAN V4 — improvement programme progress log

Programme on branch `siem-improvements`, from checkpoint
`pre-v4-checkpoint` (`aadb8b3`). Baseline stated at handover: 342 tests
passing. **Final state: merged to GitHub `main` via PR #1 (merge
commit `6f7717e`), schema v14, 428 tests.** The per-phase sections
below are the progress log as written at the time (including their
then-true "local only / not pushed" status lines); the final section
at the end of this file records the audit, restyle and merge that
supersede those status lines. Deployment/redeploy remains the
owner's decision, with the `/data` volume and unchanged
`SIEM_SECRET_KEY` prerequisites.

## Phase 2 — UI/UX (2026-12-18)

Status: implemented and committed locally (full suite green, below).
Not pushed, uploaded or deployed.

### Commits

- `34eee47` — Phase 2 (v4): English-only application text.
- Final Phase 2 commit — recorded in the handover report (this file is
  part of that commit, so its own hash cannot be listed inside it).

### What changed

1. **Overview performance.** `_soc_stats()` no longer loads all scoped
   events/incidents into Python. Headline counts, 30-bucket series,
   severity trend/donut, MITRE grouping, top IPs/users/targets,
   authentication aggregates (including success-after-failures),
   incident funnel/aging, detector hits, database panel, heatmap,
   ingest health, ticker, event-type bars, recent events, OWASP/web
   patterns, flood rates and monitored-services panels are SQL
   aggregates bounded by the selected window (all-time figures are
   labelled and are single aggregate queries). `cases.metrics()` is
   likewise SQL aggregates (MTTA/MTTR, SLA breaches mirroring
   `sla_state`, open age/priority/unassigned/reopened). Schema v11 is
   additive indexes only — `events(received_at)`,
   `events(event_type, received_at)`, `incidents(first_seen)`,
   `incidents(disposition, severity)` — created through the existing
   pre-migration backup flow. Auto-refresh polls `/api/stats` at
   `SIEM_OVERVIEW_REFRESH_SECONDS` (default 15, clamped 5–300); the
   interval is shown in the live indicator and poll failure is a
   visible paused state.
2. **Grouped navigation, decluttered shell.** Sidebar groups Monitor
   (Overview, Events, Incidents, Weekly digest), Investigate
   (Entities, Cases, Threat Intelligence), Detect (Detection Rules,
   AI Anomaly Detection, MITRE ATT&CK, Honeytokens), Manage (Targets,
   Assets, Users and Roles, Account security), System (Data Sources,
   Enrichment, Notifications, Audit Logs, System Health, Self-test,
   Lab). Existing URLs are unchanged; Admin-only visibility is
   preserved; every nav link has an accessible name for the icon-only
   narrow layout. New scoped landing pages: `/entities` (jump form,
   top risky/active entities), `/cases` (open queue + SLA metrics),
   `/threat-intelligence` (observed techniques/patterns, enrichment
   state; global reputation counters Admin-only), `/mitre` (observed
   tactics/techniques with drill-down), `/data-sources` (connector and
   service health). Per-page hero/banner/footer duplication and
   decorative pills removed; the no-targets notice, flash messages,
   lab-mode pill and required geo attribution remain. Each page owns
   its single H1.
3. **SOC overview.** A priority strip leads with critical active
   incidents, active incidents, total events, ingestion rate, AI
   anomaly alerts, and three separate indicators: incident risk,
   security visibility, detection health. No targets, no telemetry
   ever, or stale telemetry with nothing connected renders an explicit
   **Insufficient Security Visibility** alert stating that risk 0 means
   "not watching", not "safe"; partial connectivity is labelled
   Partial Security Visibility. The decorative flat-zero targets
   sparkline is now real distinct-targets-reporting-per-bucket data.
4. **Drill-downs.** Top IPs/users → entity pages; top targets →
   target-filtered incidents; donut and severity-trend legends →
   severity-filtered incidents; funnel → new validated `disposition`
   filter; MITRE techniques → new validated `mitre` filter
   (`T####[.###]`, whole list-element match, bound parameter);
   detector hits → Detection Rules for Admins, incident search for
   other roles; flood talkers and recent-event IPs/users → entity
   pages. Heatmap timezone is explicit with UTC and browser-local
   (fixed-offset) options; the offset is validated server-side.
5. **Notifications form.** Telegram/webhook/email fields are grouped
   in kind fieldsets; external JS (`notifications.js`, CSP-safe) shows
   only the selected kind and disables hidden fields so irrelevant
   secrets are not submitted. No-JS fallback keeps all sections
   visible with instructions. Server validation is unchanged.
6. **Error/loading/empty states.** `error.html` serves 403/404/500
   pages (API paths still return JSON); out-of-scope incidents still
   404 without confirming existence. Empty states on new pages and the
   overview state honestly whether emptiness means blindness.
   Auto-refresh shows live/paused/poll-failed states.
7. **English-only.** Application text was converted in `34eee47`
   (UI, nav, notifications, incident summaries, detection
   explanations, newly stored reasons, errors, system messages; no
   new `EN:`/`AR:` prefixes; `?lang=ar` removed). This commit deletes
   `docs/*_AR.md` (11 files; git history preserves them), rewrites the
   formerly Arabic-only `docs/ALWAYS_ON.md`, `docs/API_ACCESS.md` and
   `docs/AI_ANOMALY.md` in English preserving commands, endpoints,
   fields and limits, and fixes README/doc links and bilingual claims.
   Historical bilingual stored records are not modified:
   `detection.present_reasons()` drops stored `AR:` entries and strips
   `EN:` prefixes, and `detection.present_text()` removes legacy
   Arabic segments from system-generated text only (analyst notes are
   shown exactly as written). The Arabic-script range in
   `present_text` is built from code points (`chr(0x600)`–`chr(0x6FF)`)
   so no Arabic literal exists in source. Historical logs
   `docs/PLAN_V3.md`, `docs/DECISIONS.md` (superseded by decision #48)
   and `docs/PART1_COMPLIANCE.md` still mention the former bilingual
   behaviour as history; they contain no Arabic script.
8. **Visual system.** Charcoal/near-black Aurora glass per updated
   `DESIGN.md` tokens: subtle transparent surfaces, controlled blur,
   thin borders, cyan/teal accents, red critical, amber warning, green
   healthy; KPI hover lift, icon-tile/chart/donut glow and heavy
   gradients removed; tighter radii and padding.

### Files changed (summary)

- Application: `siem_dashboard/app.py`, `cases.py`, `db.py`,
  `scope.py`, templates (`base`, `index`, `notifications`, relabelled
  `rules`/`training`/`users`/`audit_log`/`status`, new `entities`,
  `cases`, `threat_intelligence`, `mitre`, `data_sources`, `error`),
  static (`style.css`, `dashboard.js`, new `notifications.js`), plus
  the English-only modules/templates in `34eee47`.
- Docs: `DESIGN.md`, `README.md`, `docs/DECISIONS.md` (#48), rewritten
  `ALWAYS_ON.md`/`API_ACCESS.md`/`AI_ANOMALY.md`, claim/link fixes in
  `CASES_AND_SLA.md`, `DIFFERENTIATORS.md`, `ENRICHMENT.md`,
  `ENTITIES_AND_SEARCH.md`, `NOTIFICATIONS.md`, `OPERATIONS.md`,
  `RISK_SCORING.md`, `SECURITY_REVIEW_V3.md`, deleted `docs/*_AR.md`,
  this file.
- Tests: new `tests/test_v4_phase2.py` (11 tests: overview aggregation
  correctness, insufficient/partial/good visibility, heatmap offset,
  disposition/MITRE filters, grouped nav + role visibility, landing
  pages + 404/500, notifications kind fields, English-only grep,
  historical-record presentation, schema v11 indexes); schema-version
  assertions updated in `test_phase9.py`/`test_phase10.py`; bilingual
  assertions updated to English equivalents in `34eee47`;
  `test_phase6.py` query-plan expectations accept the new time
  indexes where SQLite legitimately prefers them for all-rows
  predicates; `test_phase7.py` silence reasons assert English;
  `test_phase1.py` AI baseline fixture is deterministic
  pseudo-random benign data (the old correlated pattern made the
  threshold calendar-dependent and the test flaky at the
  checkpoint too).

### Tests run

- `tests.test_v4_phase2`: 11 tests, OK.
- `tests.test_phase3 tests.test_phase4 tests.test_phase5
  tests.test_ai_anomaly tests.test_part1`: 123 tests, OK.
- Full suite `.venv/bin/python -B -m unittest discover -s tests`:
  **353 tests, OK** (175.3s), run before the final Phase 2 commit.
  Baseline at handover was 342 tests; +11 are the new Phase 2 tests.

### Arabic grep verification

Unicode-range scan (U+0600–U+06FF) over `siem_dashboard/`, `README.md`,
`DESIGN.md`, `SECURITY.md` and `docs/`: **0 files, 0 lines** containing
Arabic script.

### Remaining issues / deferred

- Overview still renders many panels; duplication was reduced (shell,
  priority strip) but no useful panel was deleted. A later phase may
  consolidate further with owner input.
- Heatmap local time is a fixed browser offset, not a named timezone
  database; distinct-day count remains UTC-based and is labelled so.
- `risk.top_risky_entities()` remains windowed (7-day risk window) as
  before; it was not a full-history load.
- Historical docs named above keep English mentions of the former
  bilingual behaviour as an audit trail.
- Nothing pushed/uploaded/deployed; production untouched. The owner
  decides upload/redeploy batches, with the usual `/data` volume and
  same-secret requirements before any redeploy.

## Phase 3 — Detection & Investigation (2026-12-18)

Status: complete locally, not pushed/uploaded/deployed.

### Improvements

- Centralized rule catalog (`siem_dashboard/catalog.py`) for all 73
  registered rules, including the previously unregistered
  `risk_threshold` (registered, locked). Registry/catalog equality
  and DB/web table mirroring are test-enforced. Rules/OWASP/MITRE
  views consume the catalog.
- Three rule states Enabled/Monitor/Disabled (Admin, CSRF,
  step-up, audited); disabled rules do not fire. Insufficient
  Telemetry labelling from actually received event types/fields
  (self-test excluded) on Rules, OWASP, MITRE and detection
  health — a blind rule is never shown as operational.
- Correlation: `received_at` dedup bucket (configurable fixed
  buckets), configurable web burst window, optional additive
  `session_id` (hash only, splits grouping) and `request_id`
  (recorded, does not split), grouping explanation on incident
  detail. Resolved repeats reopen; Closed repeats open a fresh
  generation; silence same-period suppression documented.
- Lifecycle New → Acknowledged → Investigating → Resolved →
  Closed with guards, separate ack timestamp, required
  classification (False Positive / Benign True Positive /
  Confirmed Security Incident) + explanation, reopening with
  reason, SLA preserved, assignee notification via notify outbox,
  per-incident audit history, single merged timeline.
- OWASP suspicious/attempt/confirmed evidence states (never
  confirmed without evidence), telemetry-aware panel, A08
  contradiction fixed, softened descriptions, famous name +
  simple explanation + state on incident list/detail.
- MITRE observed vs rule coverage vs tested coverage vs gaps,
  associated rules + required telemetry, last observed, T1496 /
  T1562.001 tactic fixes, synthetic separated, tested only from
  pipeline self-test evidence (otherwise "no self-test evidence").
- Rule quality: fires = deduped stories both sides, raw shadow
  hits separate, benign counted separately, FP rate minimum
  sample of 5 decided TP/FP incidents.
- Schema v12 additive only through the pre-migration backup.
  Migration mapping: OPEN (no ack) → New; OPEN (acked) →
  Acknowledged; INVESTIGATING → Investigating; CONTAINED →
  Closed + confirmed; FALSE_POSITIVE → Closed + false positive;
  legacy closed_at from resolved_at; no fabricated explanations.
  Decision #49 in `docs/DECISIONS.md`.

### Files changed

New: `siem_dashboard/catalog.py`, `tests/test_v4_phase3.py`.
Modified: `app.py`, `cases.py`, `db.py`, `detection.py`,
`entities.py`, `notify.py`, `phase10.py`, `risk.py`, `scope.py`,
`training.py`; templates `rules/mitre/incidents/incident_detail/
index/cases/entity/threat_intelligence`; docs `DECISIONS.md`,
`OWASP_COVERAGE.md`, `CASES_AND_SLA.md`, `PLAN_V4.md`, `README.md`.
Existing tests updated only for deliberate semantic changes
(schema v12, FP minimum sample, lifecycle shim, synthetic MITRE
separation, softened OWASP wording, Active/status labels) plus a
Phase 5 registry-cleanup fix so synthetic test rules cannot leak
into the catalog test.

### Tests

- New `tests/test_v4_phase3.py`: 14 tests (catalog, disabled,
  state guards/route, telemetry, session/request correlation,
  resolved-reopen/closed-generation, lifecycle, assignment
  notification + audit history, OWASP states, MITRE coverage,
  quality, migration on disposable copy).
- Full suite `.venv/bin/python -B -m unittest discover -s tests`:
  **367 tests, OK** (353 baseline + 14 new), run before commit.
- Arabic-script scan over `siem_dashboard/`, `docs/`, `README.md`,
  `DESIGN.md`, `SECURITY.md`: 0 files.

### Remaining / deferred

- Tested MITRE coverage depends on pipeline self-test evidence;
  techniques without it honestly read "no self-test evidence".
- Per-rule cooldown remains the dedup-window cooldown (documented
  in the catalog); no separate per-rule cooldown timer.
- Thresholds remain env-at-import (documented per rule in the
  catalog); no runtime threshold editor.
- Nothing pushed/uploaded/deployed; production untouched. The
  owner decides upload/redeploy batches, with the usual `/data`
  volume and same-secret requirements before any redeploy.


## Phase 4 — AI, Risk & Analytics (complete, local only)

Status: implemented and committed locally on `siem-improvements`;
not pushed/uploaded/deployed. Schema v13. Decision #50.

### Improvements

- **Lab/production model isolation**: lab training/evaluation use
  isolated lab artifacts only; lab training can never overwrite the
  production artifact (hash regression test). Explicit validated
  promotion (Admin, step-up, confirmation, audited refusals) refuses
  synthetic/incident-tied/below-gate datasets. Unique version per
  training run, origin/validation/contamination/hash metadata
  recorded and shown; legacy production artifacts still load.
- **AI honesty**: `ai_anomaly` defaults to Monitor on fresh
  deployments (existing production models grandfathered once,
  audited); contamination configurable and bounded, shown separately
  from the 98th-percentile threshold basis; artifact hash shown;
  training gates floored at 100 events / 1 day with loud lowered-gate
  warnings in UI, startup log and audit.
- **Drift/staleness/explanations**: model age, training period,
  staleness warning, event-mix shift indicator (unavailable rather
  than invented); structured heuristic explanations with entity,
  deviation, baseline and contributing features; rule / statistical /
  ML / risk detection kinds distinguished in UI.
- **Scores**: Incident Risk, Security Visibility, Detection Health
  and Overall Posture as separate documented formulas with factors
  in UI; insufficient telemetry withholds posture under
  Insufficient Security Visibility. Single-story risk cap of 99
  makes the threshold claim true; weights behind awards rendered.
- **Detection quality dashboard** (`/analytics`, Admin global /
  Analyst assigned-scope): verdict totals, rule activity by
  `rule_id`, latency, duplicates, 14-day trend;
  precision/recall/F1 marked unavailable without ground truth.
- **Data quality dashboard**: additive `ingest_quality_counters`
  (missing fields, parse errors by reason, invalid timestamps,
  duplicates, late/future, dropped 429/413/auth, unknown types,
  per-source health), contract unchanged, historical absence
  labelled, unattributed counters Admin-only.
- **Chart baselines**: previous-period overlay for bounded
  event-rate windows; adaptive flood panel threshold with fixed
  rule thresholds distinguished; detector hits by `rule_id` with
  verdict counts.

### Files changed

New: `siem_dashboard/analytics.py`,
`siem_dashboard/templates/analytics.html`, `docs/ANALYTICS.md`,
`tests/test_v4_phase4.py`.
Modified: `ai_anomaly.py`, `anomaly.py`, `app.py`, `catalog.py`,
`db.py`, `detection.py`, `risk.py`, `scope.py`, `training.py`,
`static/style.css`; templates `base/entity/incident_detail/index/
lab/training`; `rules/risk_weights.json`; docs `AI_ANOMALY.md`,
`DECISIONS.md`, `RISK_SCORING.md`, `PLAN_V4.md`, `README.md`.
Existing tests updated only for deliberate semantic changes (unique
model versions, lab isolation, AI Monitor default, Incident Risk
label, schema v13).

### Tests

- New `tests/test_v4_phase4.py`: 19 tests (gate floor, contamination
  bounds, unique/legacy versions, heuristic explanation, risk cap,
  score formulas/insufficient posture, drift/staleness, flood
  baseline, v13 migration on disposable copy, lab isolation hash
  regression, promotion refusal/success/role gate, data-quality
  counters + scoped analytics, detection quality, overview scores/
  previous period, insufficient visibility, training page warnings,
  grandfathering).
- Full suite `.venv/bin/python -B -m unittest discover -s tests`:
  **386 tests, OK** (367 baseline + 19 new), run before commit.
- Arabic-script scan over `siem_dashboard/`, `docs/`, `README.md`,
  `DESIGN.md`, `SECURITY.md`: 0 files.

### Remaining / deferred

- No holdout or live precision/recall/F1 (no ground truth; marked
  unavailable). No automatic retraining or rule promotion.
- Unkeyed artifact hash + pickle remains: data-directory write
  access is code execution (documented/warned). Keyed signing or
  pickle removal is a later phase decision.
- Flood detection rule keeps fixed env-configurable thresholds;
  the adaptive baseline drives the panel state only.
- Duplicate alerting across rule + statistical + ML + risk on one
  event is not redesigned; each incident states its detection kind.
- Nothing pushed/uploaded/deployed; production untouched. The
  owner decides upload/redeploy batches, with the usual `/data`
  volume and same-secret requirements before any redeploy.


## Phase 5 — Engineering & Security Hardening (complete, local only)

Status: implemented and committed locally on `siem-improvements`;
not pushed/uploaded/deployed. Schema v14. Decision #51.

### Improvements

- **SMTP SSRF fix** (deliberate behaviour change): email hosts
  must be public; private/loopback/link-local/reserved literals,
  localhost, single-label and internal-suffix hostnames refused
  at save and re-validated at send; every resolved IPv4/IPv6
  address must be global, dialled by pinned IP with TLS
  SNI/cert verification against the host name; STARTTLS/implicit
  TLS required, no plaintext fallback. Legitimate internal
  relay only via exact `SIEM_SMTP_ALLOWED_HOSTS` (default
  empty), which may resolve privately and use plaintext.
- **Shared rate limiting**: DB-backed fixed-window counters
  (weighted previous window, hashed buckets, pruned) for ingest
  per-key, login per-(IP, username) plus per-IP spraying cap
  (`SIEM_LOGIN_IP_MAX_ATTEMPTS`, default 20/5min) and setup;
  consistent across workers/restarts. Login timing equalised
  with a dummy scrypt verify; password hashing pins
  `method='scrypt'`. Ingest credential errors unified.
- **DB performance**: pragmas (WAL, synchronous=NORMAL,
  busy_timeout, capped cache), remaining indexes, detection
  `_recent()` SQL-filtered + capped (`SIEM_RECENT_LIMIT`),
  flood counts as exact SQL aggregates, keyset pagination for
  incidents/events (old `?page=N` URLs still work), SSE
  lifetime-capped with cursor-only polling.
- **Ingestion reliability**: durable detection queue — event +
  queue row commit before ack, model scoring outside the writer
  lock, detection in its own transaction marking the queue done
  atomically; failure/crash retries on next ingest/startup
  (bounded). Contract and ordering preserved; full async
  rejected with reasoning in Decision #51.
- **Security defaults**: cookie Secure auto-on with
  `SIEM_DOMAIN`/https public URL (dev override documented),
  HSTS in that shape, Permissions-Policy, `no-store` on
  authenticated/auth pages. `SIEM_REQUIRE_MFA` defaults to
  `admin`, enforced only with `SIEM_ENCRYPTION_KEY` set;
  existing Admins forced through enrolment, never locked out.
- **Rotation/exports/deps**: MultiFernet key rotation
  (`SIEM_ENCRYPTION_KEY_PREVIOUS`, decrypt-only), route-policy
  vs decorator-attribute match test with documented manual
  exceptions, dependencies pinned, `boto3` pinned/shipped for
  off-box backup (mock-tested), exports capped with honest 413
  and CSV streamed in batches.
- **Retention** stays default-off deliberately (no silent
  history deletion on upgrade); documented in SECURITY,
  OPERATIONS and Decision #51. Stale source-IP description,
  README pipeline order/quick-start and Dockerfile doc link
  fixed.

### Files changed

Modified: `app.py`, `db.py`, `detection.py`, `mfa.py`,
`notify.py`, `ops.py`, `phase10.py`, `secretbox.py`, templates
`events/incidents/notifications`, `requirements.txt`,
`Dockerfile`; docs `DECISIONS.md` (#51), `MFA.md`,
`NOTIFICATIONS.md`, `OPERATIONS.md`, `PLAN_V4.md`, `README.md`,
`SECURITY.md`. New: `tests/test_v4_phase5.py` (25 tests).
Existing tests updated only for deliberate changes (schema
v14, MFA-default opt-outs in fixtures, boto3 pinned, query-plan
index choice).

### Tests

- New `tests/test_v4_phase5.py`: 25 tests (SMTP refusal/
  allowlist/rebinding/pinned-IP SNI, DB rate limits + spraying
  + timing + restart persistence, unified auth errors, cookie/
  HSTS/headers, MFA default with/without key, route-policy
  match, MultiFernet rotation, boto3 pin + mock upload,
  retention default, pragmas, v14 migration with backup,
  detection-queue retry, keyset pagination, export cap/stream,
  exact flood aggregate).
- Full suite `.venv/bin/python -B -m unittest discover -s tests`:
  **411 tests, OK** (386 baseline + 25 new), run before commit.
- Arabic-script scan over `siem_dashboard/`, `docs/`, `README.md`,
  `DESIGN.md`, `SECURITY.md`: 0 files.

### Remaining / deferred

- One API key per target with instant rotation kill, no
  scopes/expiry (contract-preserving change needs its own
  design); audit checkpoints still unsigned unless
  `SIEM_AUDIT_CHECKPOINT_KEY` is set; step-up still gates only
  MFA-enrolled users (required users enrol first).
- Detection remains synchronous after durable accept (queue
  retry covers failure); a separate worker process is a later
  scaling decision, not needed at SQLite scale.
- Nothing pushed/uploaded/deployed; production untouched. The
  owner decides upload/redeploy batches, with the usual `/data`
  volume and same-secret requirements before any redeploy.
  Note for redeploy: set `SIEM_ENCRYPTION_KEY` before/at the
  same time only if ready for Admin MFA enrolment, and name
  any internal SMTP relay in `SIEM_SMTP_ALLOWED_HOSTS` or
  email channels to private hosts will stop delivering.

## Phase 6 — Comprehensive Local Testing, Verification & Release Gate

Status: verification complete locally on `siem-improvements`;
not pushed/uploaded/deployed. Schema v14. No code regression was
found, so the only Phase 6 changes are documentation (this log
and the README test-count/coverage correction, 342 → 411).

### Evidence (2026-12-18, local only, synthetic data only)

- **Full suite:** `.venv/bin/python -B -m unittest discover -s
  tests` → **411 tests, OK, 283.9s**, 0 failures, 0 errors, no
  skips reported. Baseline at `pre-v4-checkpoint` was 342; the
  v4 programme added 69 tests (Phase 2: 11, Phase 3: 14,
  Phase 4: 19, Phase 5: 25).
- **Startup smoke (Flask test client, throwaway `/tmp` data
  dir, cleaned up after):** 41/41 checks passed — `/health`,
  first-Admin `/setup` then 404 forever, login, Insufficient
  Security Visibility before telemetry and clearing after
  ingest, all five nav groups (Monitor / Investigate / Detect /
  Manage / System), target creation with one-time key, signed
  ingest 202 creating a SQLi incident, schema v14, all core
  pages 200 (Overview, Events, Incidents + detail, Entities,
  Cases, Threat Intelligence, Rules, MITRE, Targets, Assets,
  Users, Data Sources, Enrichment, Notifications, Audit,
  Status, Analytics), no Arabic script on any rendered page,
  lifecycle NEW → Acknowledged, Disabled rule does not fire,
  `ai_anomaly` in Monitor mode on a fresh deployment, Monitor
  rule records a shadow hit with no new incident.
- **Migration (true pre-v4 database):** a disposable worktree
  at `pre-v4-checkpoint` (schema v10) created an Admin, target
  + API key, 4 events and 1 incident via its own UI/ingest;
  the current code then upgraded that database v10 → v14 with
  a `pre-migration-*.db` safety backup: Admin login works,
  `/setup` returns 404, target/key/events/incident survive
  (incident disposition OPEN mapped to status NEW), and ingest
  with the pre-v4 key returns 202. Throwaway data deleted.
- **Secret / artifact scan:** full diff vs `pre-v4-checkpoint`
  (104 files, +11,170 / −3,317; 16 added, 77 modified, 11
  deleted — the deleted files are the former Arabic docs) and
  the full tracked tree contain no private keys, cloud/GitHub/
  Slack tokens or JWTs; the only credential-shaped additions
  are synthetic test fixtures and `<placeholder>` examples.
  No `.env` / `.env.example`, database, log or bytecode file
  is tracked; working tree clean before this docs commit.
- **Code quality:** `compileall` over `siem_dashboard/`,
  `app.py`, `scripts/`, `tests/` clean; no linter is
  configured in the repo (none added); `pip check` clean;
  core imports resolve in the local venv. `boto3` is pinned in
  `requirements.txt` and therefore shipped in the Docker
  image, but is not installed in the local venv (off-box
  backup upload is mock-tested) — installing requirements in
  the image is what provides it. Arabic-script scan over
  tracked text in `siem_dashboard/`, `docs/`, `README.md`,
  `DESIGN.md`, `SECURITY.md`: 0 files (binary font/bytecode
  files excluded). Generic-names spot-check of added lines:
  only functional names (MITRE, OWASP, SMTP, Telegram channel
  kind, boto3/S3-compatible storage, Flask/SQLite/Docker,
  the `metadata.google.internal` SSRF pattern); no company,
  client or platform names added.
- **Docs consistency:** README, DESIGN, SECURITY and
  `docs/PLAN_V4.md` checked against the implemented behaviour
  — `/data` persistent volume, same `SIEM_SECRET_KEY` across
  updates, `SIEM_ENCRYPTION_KEY` enabling forced Admin MFA
  enrolment (`SIEM_REQUIRE_MFA` default `admin`, unenforced
  with a loud warning until the key is set),
  `SIEM_SMTP_ALLOWED_HOSTS` exception for internal relays,
  `boto3` shipped, retention default off, Secure-cookie/HSTS
  auto-on with domain/https. Unimplemented or unmeasurable
  items stay labelled unavailable (e.g. precision/recall/F1
  without ground truth). One stale claim fixed: README test
  count/coverage now reads 411 including the v4 programme.

### Release gate (evaluation only — nothing pushed)

| Gate | Verdict | Evidence |
|---|---|---|
| Tests pass | PASS | 411 tests OK (342 baseline + 69 new), 0 failed/skipped |
| No known critical/high regressions | PASS | Full suite + smoke + migration green; no regression found in Phase 6 |
| Ingest compatibility | PASS | Signed ingest 202 in smoke; pre-v4 key still ingests 202 after v10 → v14 upgrade |
| Data protection | PASS | Pre-migration backup taken; Admin/target/key/events/incidents survive; retention default off; no secrets in diff/tree |
| Migrations tested | PASS | True v10 database upgraded to v14; per-phase v11–v14 migration tests in suite |
| App starts | PASS | Fresh throwaway data dir: setup, login, health, all core pages 200 |
| Core workflows | PASS | Target + key, ingest → incident, lifecycle transition, Disabled/Monitor rule behaviour, visibility state |
| AI isolation verified | PASS | Phase 4 lab/production isolation + promotion tests in suite; `ai_anomaly` Monitor by default in smoke |
| SMTP SSRF verified | PASS | Phase 5 SMTP guard tests in suite (refusal, allowlist, rebinding, pinned-IP SNI) |
| No secrets / artifacts | PASS | Diff + tracked-tree scan clean; no `.env`/DB/log/bytecode tracked |
| Docs accurate | PASS | Consistency check above; stale README count fixed in this phase |
| Files reviewed | PASS | 104 files vs checkpoint inventoried (16 A / 77 M / 11 D) |

### Remaining limitations / operator notes

- Release is **not** performed here: the owner decides
  upload/redeploy. Before redeploy: attach the persistent
  volume at `/data`, keep the same `SIEM_SECRET_KEY`, set
  `SIEM_ENCRYPTION_KEY` only when ready for forced Admin MFA
  enrolment, and name any internal SMTP relay in
  `SIEM_SMTP_ALLOWED_HOSTS` or private-host email channels
  stop delivering (public SMTP now requires TLS).
- Known deferred items from Phases 3–5 stand: no
  precision/recall/F1 without ground truth, unkeyed model
  artifact hash + pickle (data-directory write access is code
  execution), one API key per target with instant rotation
  kill and no scopes/expiry, unsigned audit checkpoints
  unless `SIEM_AUDIT_CHECKPOINT_KEY` is set, synchronous
  detection after durable accept, retention default off by
  design.
- `boto3` is provided by the pinned requirements at image
  build; it is not present in the local development venv, so
  off-box backup upload was verified by mock tests only, not
  against a real bucket (no external service was contacted).

## Pre-push audit fixes (2026-12-18, local only)

Status: implemented locally on `siem-improvements` as one commit
("Pre-push audit fixes"). Not pushed, uploaded or deployed. No new
features or architecture; ingest contract, `/data` persistence,
`SIEM_SECRET_KEY` compatibility, generic names and English-only
text preserved; `.env.example` remains deleted. Regression tests:
`tests/test_audit_fixes.py` (17 tests). Full suite result is
recorded in the handover report for this commit (baseline before
the audit fixes: 411 tests).

### Fixes applied

1. **Lifecycle optimistic locking** (`cases.apply_transition`):
   the row is re-read and its effective status must still match
   the caller's snapshot, and the UPDATE is conditional on the
   expected raw status+disposition. A stale transition is
   rejected with a conflict message; classification, explanation
   and `resolved_at` are never silently overwritten.
2. **AI artifact authenticity** (`ai_anomaly.py`): artifacts are
   HMAC-SHA256 signed with a key derived from `SIEM_SECRET_KEY`
   (else `SIEM_ENCRYPTION_KEY`). With a signing key configured, a
   valid HMAC is required and legacy sha-only artifacts are
   refused (scoring fails open to the other detectors; the
   refusal is audited by the existing caller path). With no key
   configured, legacy sha-only behaviour applies with a logged
   warning. The module docstring now states plainly that the
   SHA-256 alone is a corruption check, not authenticity.
   Temporary save files are unique per process/call. Rotating
   the signing secret invalidates existing artifacts: retrain or
   re-promote after rotation.
3. **Overview performance** (`catalog.telemetry_availability`):
   30-second TTL cache keyed by (database file, scope), and the
   stats path passes its computed availability into
   `detection.list_rules` instead of scanning twice. Documented
   trade-off: a brand-new event type can take up to 30 s to flip
   a rule from insufficient-telemetry to available on display
   pages; ingest/detection never read the cache.
4. **SSE caps** (`/api/stream`): per-user cap
   (`SIEM_SSE_MAX_PER_USER`, default 3) and global cap
   (`SIEM_SSE_MAX_TOTAL`, default 32), 503 with a poll-fallback
   message when exceeded. The session is revalidated every poll
   (disabled user / `session_version` change ends the stream).
   Caps are per process, so with two workers the effective cap
   is at most twice the configured value.
5. **Detection queue visibility + drain**: lease-guarded
   background drain every `SIEM_DETECTION_DRAIN_SECONDS`
   (default 30, scheduler lease pattern, one worker only), and
   pending/failed/done counts plus oldest-pending age on
   `/status` and `/api/v2/status` (failed rows degrade status).
   Deliberately no ingest backpressure/429: durably accepting
   and queueing telemetry is safer than refusing it.
6. **MFA config fail-closed**: an unrecognised
   `SIEM_REQUIRE_MFA` value is a startup/config error, never a
   silent off. The encryption-key-missing downgrade is kept (so
   deployments without the key are not locked out) and is now
   documented prominently in `SECURITY.md`.
7. **Step-up gaps**: production training routes
   (`/training/ai`, `/training/statistical`) require step-up;
   voluntary MFA enrolment requires current-password re-entry
   (forced enrolment after login is unchanged); account
   username/password change no longer refreshes `mfa_stepup_at`.
8. **Unauthenticated ingest DB writes**: in-memory per-IP
   failure bucket checked before the data-quality counter write
   (first 20 failures/IP/minute recorded, the rest coalesced
   away), including the 413 handler. Responses unchanged;
   legitimate signed ingest unaffected. Per process; a restart
   only re-allows the bounded number of counter writes.
9. **Off-box backup guards** (`ops.upload_offbox`): https
   endpoint required (refuse http unless
   `SIEM_BACKUP_ALLOW_HTTP=1`) and backup encryption required
   (refuse plaintext unless
   `SIEM_BACKUP_ALLOW_PLAINTEXT_OFFBOX=1`). Documented in
   `docs/OPERATIONS.md`. Existing deployments uploading
   plaintext backups will now get a refused-upload alert until
   they set the encryption key or the explicit waiver; the
   local backup still stands.
10. **Connector client** (`scripts/api_client.py`): the URL host
    is parsed properly and the http exception applies only to
    exact `127.0.0.1`/`localhost`/`::1`; redirects are never
    followed with the API key attached.
11. **Migration guard** (`db.init_db`): a database with
    `user_version` newer than `SCHEMA_VERSION` is refused with a
    clear error instead of running against an unknown schema.
12. **Docs**: README persistence/hosting-panel volume steps
    (first redeploy after attaching starts empty, verify by
    login across a redeploy, no-volume fallback, legacy root DB
    note); `docs/ALWAYS_ON.md` + README first-run (server prep,
    SSH key-only, Docker install, DNS/backup ownership, first
    Admin password policy, `/setup` one-time + CSRF + rate
    limit, initial-password handover, connector `dead_letter=0`
    + spool permissions + tokens/cookies forbidden,
    owner-approval go-live gate); `docs/PART1_COMPLIANCE.md`
    scoping pointer fixed to DECISIONS #12-14;
    `docs/OPERATIONS.md` schema version 9 -> 14; README `boto3`
    wording (pinned/shipped, feature optional); heatmap tooltip
    `soc.heat_t` -> `soc.heat_tz`.
13. **Channel ownership** (`_manageable_channel`): compares
    `owner_user_id` when present, falling back to the creator
    username only for legacy rows without an owner id.

No fix was skipped as unsafe/complex. Two existing tests were
updated for intentionally changed behaviour: voluntary MFA
enrolment posts now include the current password and an invalid
`SIEM_REQUIRE_MFA` asserts the startup error
(`tests/test_phase8.py`), and the off-box fake-transport test
sets the plaintext waiver (`tests/test_phase9.py`).

### Remaining risks (not attempted here)

- `event_id` uniqueness is still global, not per-target; fixing
  it needs a table rebuild and a contract decision.
- Login race redesign (concurrent session/version races beyond
  the current checks) not attempted.
- PostgreSQL migration not attempted; SQLite remains the store.
- Screenshot recapture not attempted; existing images may lag
  the current UI.
- The statistical-baseline artifact still uses the plain
  SHA-256 only (no pickle payload, unlike the AI artifact);
  signing it the same way is a small follow-up.
- SSE caps, the ingest failure bucket and the telemetry cache
  are per process; multi-worker deployments get per-worker
  bounds, as documented above.

## Final state — audit, restyle, merge to main (2026-12-18)

- **Pre-push audit: PASS WITH WARNINGS.** The two High findings were
  fixed in `37cb82b` ("Pre-push audit fixes", detailed above):
  (1) incident-lifecycle optimistic locking — a stale transition is
  rejected instead of silently overwriting classification,
  explanation or `resolved_at`; (2) AI model artifacts are
  HMAC-SHA256 signed (key derived from `SIEM_SECRET_KEY`, else
  `SIEM_ENCRYPTION_KEY`), and unsigned legacy artifacts are refused
  when a signing key is configured. The remaining warnings are the
  documented limitations below, accepted for this release.
- **Exact-design restyle** (owner-directed, design only — no
  behaviour change): `3e6d4cf` restored the v3 card design in v4
  colours, `e1489c9` gave stat cards the old KPI card shape in v4
  colours, and `9d9b2b0` restored the exact v3 design and icons in
  v4 charcoal/cyan colours with organised text. Grouped navigation,
  English-only text and all v4 pages/functionality are unchanged;
  see the final sections of `DESIGN.md` and decision #52.
- **Merged to `main` via PR #1, merge commit `6f7717e`.** Final
  numbers: **428 tests**, schema **v14**, 73-rule catalog
  (Enabled/Monitor/Disabled), grouped nav
  Monitor/Investigate/Detect/Manage/System, lifecycle
  New → Acknowledged → Investigating → Resolved → Closed with
  classification + required explanation, OWASP
  suspicious/attempt/confirmed, MITRE coverage page,
  analytics/data-quality, AI Monitor-by-default with HMAC-signed
  artifacts and lab isolation, and Incident Risk / Security
  Visibility / Detection Health / Overall Posture as separate
  scores with Insufficient Security Visibility honesty.
- **Redeploy prerequisites (unchanged):** persistent volume at
  exactly `/data` before redeploying, `SIEM_SECRET_KEY` unchanged,
  `SIEM_ENCRYPTION_KEY` set only when ready for forced Admin MFA
  enrolment, internal SMTP relays named in
  `SIEM_SMTP_ALLOWED_HOSTS`. Behaviour changes on upgrade (S3
  backup https+encryption required, MFA enrolment asks password,
  invalid `SIEM_REQUIRE_MFA` fails startup, unsigned legacy model
  refused when a signing key is configured) are listed in the
  README "Behaviour changes in v4" section.
- **Honest limitations carried into v4:** no precision/recall/F1
  without ground truth; one API key per target (instant rotation
  kill, no scopes/expiry); `event_id` uniqueness is global, not
  per-target; AI artifact still contains a pickle (HMAC-signed;
  data-directory write access is code execution) and the
  statistical artifact is SHA-256 only; audit checkpoints unsigned
  unless `SIEM_AUDIT_CHECKPOINT_KEY` is set; SQLite, one instance
  per database, detection synchronous after durable accept; SSE
  caps / ingest failure bucket / telemetry display cache are per
  process; retention default off by design; thresholds are
  env-at-import with no runtime editor; tested MITRE coverage only
  from pipeline self-test evidence.
