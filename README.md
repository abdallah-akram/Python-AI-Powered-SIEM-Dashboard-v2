# Python AI-Powered SIEM — Dashboard v2

A self-hosted SIEM dashboard that receives signed security events from the
websites and services you own, detects attacks with explained rules and an
Isolation Forest anomaly model, and turns them into incidents an analyst
triages. **Nothing is blocked automatically — the analyst decides.**

This is a fresh implementation of the dashboard + SIEM-side ingest contract
(Part A) for the Python AI-Powered SIEM project; the original
`Python-AI-Powered-SIEM` repository is untouched. Stack: Python, Flask,
SQLite (WAL), scikit-learn, gunicorn/waitress, Docker. English guides live in
`docs/` (API access, operations, always-on hosting). The application
and user-facing documentation are English-only.

> Only monitor sites you own or have written permission to monitor.

## Screenshots

All screenshots use synthetic demo data (labelled `synthetic fixture` in the
UI); live data and lab data are always kept separate.

**Overview** — KPIs, critical open incidents, target connection health.

![Overview](docs/images/overview.png)

**Incidents** — search/filter by user, source IP, severity, attack type,
service and target; CSV/PDF export.

![Incidents](docs/images/incidents.png)

**Incident detail** — what happened, explained risk score, MITRE label,
plain-English explanation, event timeline, triage with history.

![Incident detail](docs/images/incident-detail.png)

**Events** — every received event with its actor source IP, redacted
evidence, and filters.

![Events](docs/images/events.png)

**Targets** — register a site, get its API key once, rotate or revoke it.

![Targets](docs/images/targets.png)

**Sign in** — every page requires a signed-in session; there is no default
account or password.

![Sign in](docs/images/login.png)

## How it works

```
your website / service
  └─ connector (scripts/website_connector.py template, or your own code)
       └─ POST /api/v2/ingest   (API key + HMAC signature + timestamp)
            └─ dashboard: authenticate → redact secrets → classify
               web/service patterns → store event durably (with a
               detection-queue row) → run detection in its own
               transaction → create/update incident → analyst
               triages in the UI
```

1. An Admin registers a **target** (a site/service) and gets an API key,
   shown once and stored only as a salted hash.
2. The site's **connector** sends structured events (login success/failure,
   HTTP requests, data exports, database and service events) signed with
   that key. A persistent-spool connector template with retry and heartbeat
   is in `scripts/website_connector.py`; `scripts/api_client.py` is the
   minimal signing client.
3. The dashboard verifies the signature, **redacts secrets before storage**
   (JSON secrets, JWTs, Bearer/Basic, URL credentials, cookies, session
   IDs; raw SQL and raw query values are never stored), classifies
   web-attack and service patterns, and stores the event.
4. **Detection** runs after the event is durably stored (the
   accept transaction commits the event plus a detection-queue
   row; detection then runs in its own transaction, model
   scoring outside the writer lock, and a crash in between is
   retried from the queue instead of losing the incident):
   explained rules, login-story correlation, OWASP/flood
   patterns, a statistical baseline detector and an Isolation
   Forest AI anomaly model. Matches become incidents with a risk
   score, MITRE label and a plain English explanation.
5. An **analyst triages** each incident (open / investigating / contained /
   false positive) with notes and history. Every action lands in an
   append-only audit log.

### Actor IP (`source_ip`) vs ingest IP

Each event records two addresses:

- **`source_ip`** — the real client IP that performed the action (for
  example, who logged in), reported by the authenticated connector in the
  event body. Because the connector is already authenticated by API key +
  HMAC signature, the dashboard accepts this value after validating it is a
  syntactically valid IPv4/IPv6 address, for **any** event type — logins,
  HTTP requests, exports, service events. Missing or invalid values fall
  back to the connection address. The connector should extract the client
  IP at request time from a trusted proxy header only
  (a CDN client-IP header behind a CDN, otherwise `x-forwarded-for` /
  `x-real-ip` from a known proxy) — never from client-supplied input.
- **`ingest_ip`** — the address the ingest connection itself came from,
  kept separately for audit. `X-Forwarded-For` on the ingest connection is
  honoured only when the connection comes from a proxy listed in
  `SIEM_TRUSTED_PROXIES`.

If every event shows the same proxy/egress address, the connector is not
sending `source_ip` yet — that is a connector-side fix, not a dashboard
setting. Payload `target_id` is never trusted; the target always comes
from the authenticated key. Passwords are never sent or stored.

## Features

- **Authentication & roles** — login required for every page/API/SSE stream
  (only `POST /api/v2/ingest` with an API key and a minimal `/health` are
  public). Roles **Admin / Analyst / Viewer**, enforced server-side.
  Hashed passwords, secure session cookies, CSRF protection, login rate
  limiting, one-time first-Admin setup (no default account or password
  anywhere), optional first-Admin bootstrap from environment variables,
  account settings (change own username/password, other sessions signed
  out), Admin user management (create/disable/reset), security headers,
  default bind `127.0.0.1`.
- **Two-factor authentication (TOTP MFA) + step-up** — every user can
  enrol an authenticator secret (shown once, stored only as Fernet
  ciphertext under `SIEM_ENCRYPTION_KEY`, confirmed with a code before
  it activates) with 10 single-use recovery codes (salted hashes,
  shown once). `SIEM_REQUIRE_MFA=off|admin|admin_analyst|all`
  (default `admin` since v4 Phase 5, enforced only when
  `SIEM_ENCRYPTION_KEY` is set, with forced enrolment so an
  existing Admin is never locked out;
  `admin_analyst` recommended) forces required users to enrol after
  password success — the pending state reaches only enrolment/logout —
  and users with MFA must pass the code challenge to complete login.
  Codes are replay-proof and rate-limited per user and per IP.
  Sensitive actions (API-key create/rotate/revoke, user management,
  notification-channel create/test/delete, rule promote/demote, asset
  confirm/edit, maintenance windows) need a fresh code within
  `SIEM_STEPUP_MINUTES` (default 10) when the actor has MFA; disabling
  MFA or regenerating recovery codes always needs password + fresh
  code. Admin MFA reset (Users page) and a local-shell break-glass
  `mfa-reset` CLI cover lockouts. No QR code (manual secret /
  `otpauth://` URI instead, no extra dependency). See `docs/MFA.md`.
- **Operational hardening** — scheduled daily backups (on by
  default, `SIEM_BACKUP_HOUR` server local time, catch-up on
  start) via the SQLite backup API with metadata sidecars and
  7-daily + 4-weekly rotation that never touches manual or
  pre-migration/pre-restore copies; optional Fernet backup
  encryption under a separate `SIEM_BACKUP_ENCRYPTION_KEY`
  (`.db.enc`) and optional off-box upload to S3-compatible
  object storage (client library optional, not a core
  requirement; separate least-privilege identity + bucket
  versioning documented). `verify-backup` CLI restore drill
  (integrity + row-count comparison, last-verified recorded,
  weekly reminder after 35 days), Admin-only Status page +
  `GET /api/v2/status` (DB/writable/schema version/WAL, disk %
  with 70/85 alerts, backup/verify age, outbox depth, geo age,
  model + lease/worker states) while public `/health` stays
  minimal ok/degraded, SIGTERM graceful shutdown (stop
  accepting, drain outbox, checkpoint WAL), and daily batched
  per-data-class retention with optional JSONL.gz archive export
  (audit rows and noted incidents never deleted). See
  `docs/OPERATIONS.md`.
- **Per-user target scoping** — Admins see every target. Analyst and
  Viewer users see **only the targets an Admin assigns to them** on
  the Users page: events, incidents, statistics/KPIs, search and
  filter dropdowns, exports and the live stream are all restricted
  to assigned targets, and an out-of-scope incident returns 404.
  A user with no assignment sees an explicit empty state, never
  other targets' data. Global ingest counters (dropped/parse
  errors) cannot be split per target, so they are Admin-only.
- **Targets** — Admin-only creation, per-target API key shown once and
  stored as a salted hash, rotate/revoke, last-used time, per-key rate
  limit, connection health (Connected / LOST / NO_LOG_SOURCE), ingest lag
  and clock-skew warning. There is deliberately **no log-path field and no
  trust flags**.
- **Ingest contract v2 / v2.1** — `POST /api/v2/ingest` with `X-API-Key`,
  `X-Timestamp`, and `X-Signature` = HMAC-SHA256(api_key,
  timestamp + "." + body). Anti-replay window (5 min), `event_id`
  idempotency, 64 KB body cap (413), field-length limits (400),
  `dropped_events` / `parse_errors` counters. Event types include
  `login_success`, `login_failed`, `http_request`, `page_view`,
  `privilege_change`, `data_export`, database events
  (`db_login_failed`, `db_grant`, `db_revoke`, `db_drop`, `db_alter`,
  `db_bulk_export`, `db_query`, `db_injection_pattern`),
  `honeytoken_access`, `connector_heartbeat`, and service events.
  Optional v2.1 web fields (`http_method`, `path`/`url`,
  `query_params`/`query_string`, `user_agent`, `referer`, `bytes_out`) are
  classified transiently for web-attack patterns and then dropped — only
  parameter names, path template, hashes and the matched category/pattern
  are stored, never raw values.
- **Redactor** — secrets are removed before storage (see above). Database
  events carry fingerprint/table/rows/duration only.
- **Detection (rules + statistical + AI anomaly)** — failed-login burst
  (an earlier success does not suppress it), login-story correlation
  (failed burst → success → privilege change / data export) into one
  incident; database rules (failed DB login, GRANT/REVOKE, DROP/ALTER,
  bulk export, injection pattern, honeytoken access). Explained risk
  score, MITRE labels, detection-method label, deterministic plain-English
  explanation with a severity-floor guardrail (`llm_guardrails.py`:
  untrusted-telemetry delimiting, sanitisation, output validation; **no
  external LLM is called**). An OWASP + flood pack (`webdetect.py`,
  `docs/OWASP_COVERAGE.md`) classifies SQLi/XSS/command-injection/XXE/
  traversal/SSRF patterns, IDOR + admin-probing + scanner bursts,
  credential stuffing / password spraying, and volumetric/error floods
  with documented env-overridable thresholds. Categories that cannot be
  detected from logs (Cryptographic Failures, Vulnerable and Outdated
  Components, Software and Data Integrity Failures) are explicitly not
  claimed. **AI anomaly detection** (`ai_anomaly.py`,
  `docs/AI_ANOMALY.md`): a real scikit-learn **Isolation Forest** trained
  on a clean live baseline from the Admin **Training** page or
  `python -m siem_dashboard.cli train-ai --confirm-baseline` — no lab
  mode needed. Production training (`training.py`) requires the
  baseline-poisoning confirmation, at least `SIEM_TRAIN_MIN_EVENTS`
  (default 2000) usable live events spanning at least
  `SIEM_TRAIN_MIN_SPAN_DAYS` (default 7) days in the chosen window
  (default 14 days, optional single target), excludes synthetic events
  and events tied to open/contained incidents, and records who/when/
  window/counts/threshold in `training_runs` plus the audit log. No
  label column, label-leaking fields excluded, SHA-256-verified artifact
  (tamper = refused and audited), threshold at the 98th percentile of
  baseline scores, contamination `SIEM_AI_CONTAMINATION` (default
  0.02, bounded 0.001-0.25) shown separately. Training gates have an
  absolute floor (100 events / 1 day) that no environment value can go
  below, with loud warnings when lowered. Each run gets a unique model
  version; validation metadata, drift/staleness and heuristic
  explanations are shown in the UI. Lab training uses isolated lab
  artifacts only and can never overwrite production; promotion is
  explicit and validated. The `ai_anomaly` rule defaults to Monitor
  on a fresh deployment (existing production models grandfathered
  once) until an Admin promotes it. A stdlib statistical baseline
  detector (`anomaly.py`) trains the same way (`train-statistical`)
  and also starts in monitor mode. The **Analytics** page (Admin
  global, Analyst assigned-scope) shows detection quality by rule and
  data quality from ingest counters; precision/recall/F1 are marked
  unavailable without ground truth (`docs/ANALYTICS.md`).
  If a model is not trained the dashboard says so — AI results are
  never faked.
- **Rule states + catalog** — every one of the 73 rules is
  **Enabled** (creates incidents), **Monitor** (records a shadow
  `rule_hits` row with the explanation it would have raised; no
  incident, no notification), or **Disabled** (does not fire at
  all). The Rules page shows the full catalog entry per rule
  (description, severity, OWASP/MITRE, required telemetry,
  thresholds, window, correlation, false-positive notes) and
  labels a rule **Insufficient Telemetry** when its required event
  types/fields have never been received — blind, not safe. New
  rules start in Monitor for `SIEM_RULE_MONITOR_DAYS` (default 7);
  state changes are Admin-only, step-up confirmed, audited, and
  never automatic. Incidents follow New → Acknowledged →
  Investigating → Resolved → Closed with a required resolution
  classification (False Positive / Benign True Positive /
  Confirmed Security Incident) and explanation.
- **Notifications + escalation** — `telegram` / `webhook` / `email`
  (SMTP) channels receive a short English summary + deep link
  when an incident is created, its severity escalates, or a
  critical/high incident stays unacknowledged past its ack SLA
  (default 15/60 min; secondary escalation-only channels are then
  contacted too). Messages never carry evidence, usernames, IPs or
  secrets. Per-channel minimum severity, quiet hours (critical
  always passes), hourly digest for low severity, target-scoped or
  Admin-managed global channels. Channel secrets are Fernet-encrypted
  under `SIEM_ENCRYPTION_KEY` (required only when channels are used;
  saving is refused without it) and shown masked only. Delivery is a
  transactional outbox written in the same transaction as the
  incident, sent by one lease-guarded worker with retry/backoff,
  dedup and rate caps; a broken channel never blocks ingest, and
  every attempt lands in the delivery log. Webhook URLs must be
  https and resolve only to public addresses, re-checked at send
  time (SSRF guard). See `docs/NOTIFICATIONS.md`.
- **Geo/ASN enrichment + IP reputation** — optional local MMDB
  database files under `<data dir>/geoip/` (refreshed by the
  `geoip-update` CLI, credentials from the environment only,
  stale-file flag + ops notification after
  `SIEM_GEOIP_MAX_AGE_DAYS`, default 14) add country / ASN /
  hosting flag to events; coordinates are stored only with
  `SIEM_GEO_PRECISION=city` (default `country` stores none).
  Absent files degrade cleanly to "enrichment unavailable" and
  private/reserved IPs are never looked up. Five new geo login
  rules (impossible travel, new country, new network/ASN, login
  from a hosting/cloud network, many countries in an hour) start
  in monitor mode like every new rule, with an Admin allowlist
  (reason + expiry, audited) for known travel/VPN exits.
  Reputation is local-first: downloaded blocklist/Tor-exit lists
  (`reputation-update` CLI, SSRF-guarded fetch) checked in SQLite,
  plus an **opt-in** external provider
  (`SIEM_REPUTATION_EXTERNAL`, default off) consulted only on
  incident creation or analyst refresh — only the actor IP is
  sent, timeout capped at 3s, hard daily budget (default 900),
  fail-open so ingest never blocks. See `docs/ENRICHMENT.md`.
- **Entity risk scoring (Risk-Based Alerting)** — every detection
  adds risk points to its user, IP and service entities
  (`points = round(risk_score × rule weight × severity multiplier ×
  entity factor)`; weights in the versioned
  `rules/risk_weights.json`, fail-safe to documented defaults).
  Monitor-mode hits write **shadow points** that are shown
  separately and never alert. Scores decay exponentially
  (half-life `SIEM_RISK_HALF_LIFE_HOURS`, default 12; window
  `SIEM_RISK_WINDOW_DAYS`, default 7); crossing
  `SIEM_RISK_THRESHOLD` (default 100) or showing
  `SIEM_RISK_TECHNIQUES_24H` (default 3) distinct MITRE techniques
  in 24h for one user/IP opens one `risk_threshold` incident per
  entity + target (reopens after CONTAINED/FALSE_POSITIVE),
  notifying through the same outbox. The Overview **Top risky
  entities** leaderboard and each risk incident's **Why this
  score** contributor list show exactly which signals produced the
  number, scoped to assigned targets. Nothing is blocked
  automatically. See `docs/RISK_SCORING.md`.
- **Entity pages, pivoting, saved searches** — one page per
  user/IP/service entity (`/entities/user/...`, `/entities/ip/...`,
  `/entities/service/...`) with first/last seen, decayed risk +
  contributors, open incidents, geo/reputation for IPs (honest
  unavailable states, read-only), peers and a unified
  events+incidents+risk timeline with keyset paging. Every field
  value pivots into a pre-filtered Events/Incidents view. An
  entity with no data in your scope looks exactly like a
  nonexistent one (no existence oracle across scopes). The search
  boxes accept plain text or a mini query syntax
  (`user:alice severity:>=high after:-24h`; unknown fields are a
  clear error and nothing runs; values are always bound SQL
  parameters). Saved searches (owner-only edit/delete, audited)
  can be shared within scope: visible only where scopes
  intersect, and always run under the viewer's own scope, so
  sharing never widens access. See
  `docs/ENTITIES_AND_SEARCH.md`.
- **Cases, SLA, assets, silence detection** — every incident is
  also a case: priority P1–P4 derived from severity (editable),
  assignee (must be able to see the target), lifecycle stamps
  (first evidence / detected / acknowledged / contained /
  resolved), SLA ack/resolve dues frozen at creation
  (critical 15m/4h, high 1h/24h, medium 4h/3d, low 1d/7d, all
  env-configurable), reopen counting, an evidence snapshot
  captured at creation (older incidents show current evidence,
  labelled), append-only notes (DB triggers, like the audit
  log) on the incident and entity timelines, manual incident
  links with same-entity suggestions, and scoped audited case
  export (JSON + PDF). SLA breaches badge the case and notify
  once per breached clock; the Overview shows scoped MTTA/MTTR,
  breach count and open-by-age/priority with honest
  not-enough-data states. Generic services seen in ingest are
  auto-discovered as **unconfirmed assets** (warning on the
  services panel); an Admin confirms criticality 1–5, data
  class, expected heartbeat and owner on the Assets page. Only
  confirmed assets scale entity-risk points (criticality/3),
  raise the documented severity floor for specified rules
  (`SIEM_ASSET_SEVERITY_FLOOR`), and get **silence detection**:
  no events/heartbeat for longer than the expected interval ×
  `SIEM_SILENCE_MULTIPLIER` (default 3) opens a Source-silent
  incident — a new rule, so it starts in monitor mode until an
  Admin promotes it — auto-resolving with a note when activity
  resumes, suppressed by Admin maintenance windows. Periodic
  checks run in the notification worker and via
  `python -m siem_dashboard.cli cases-check`. Nothing is
  blocked automatically. See `docs/CASES_AND_SLA.md`.
- **Differentiators: cost-abuse, self-test, rule quality, audit
  chain, honeytokens, weekly digest** — optional usage fields
  (`usage_units`/`usage_unit_kind`/`cost_estimate`, numbers only,
  never user content) feed five monitor-mode **Denial of Wallet**
  rules (actor vs 14-day baseline, daily asset budget, sudden
  spike, single-actor share, hosting-network usage) with a scoped
  usage-vs-budget panel on Assets. An Admin **pipeline self-test**
  sends a signed synthetic event through the real ingest path
  (internal labelled target, key rotated per run and stored only
  as a hash, excluded from KPIs/exports/user scopes) and asserts
  incident + notification outbox row; a real test message goes
  only to Admin-marked channels. The Rules page shows per-rule
  **quality** (fires, TP/FP from dispositions, FP rate, advice
  only). Audit rows are **hash-chained** with daily checkpoints
  (HMAC-signed when `SIEM_AUDIT_CHECKPOINT_KEY` is set, honestly
  unsigned otherwise) and a `cli audit-verify` first-broken-link
  report. Admin-managed **web honeytokens** (decoy paths/keys,
  keys hashed only) raise an immediate critical P1 on touch —
  zero false positives by construction. A scoped **weekly
  digest** (English, own targets only, own channels, PDF
  download; schedule off by default) summarises severity, MTTA/
  MTTR, top risky entities, silent sources and backup/model
  health. Each item is env-toggleable; nothing blocks
  automatically. See `docs/DIFFERENTIATORS.md`.
- **Dashboard** — dark glass SOC identity, Live overview with KPIs and
  per-target connection health, unified incidents with server-side
  search/filter + pagination, incident timeline + redacted evidence +
  triage with history, events search/filter, Admin target management,
  analyst audit log (append-only, enforced by DB triggers),
  formula-injection-safe CSV export and stdlib PDF export, authenticated
  SSE live stream with visible disconnect state, honest empty states,
  mobile-usable.
- **Persistence that survives updates** — one data directory
  (`SIEM_DATA_DIR`, `/data` in Docker) holds the database, models and
  backups; attach a persistent volume there and redeploys keep the admin
  account, targets, API keys and events. Automatic rotated safety backup
  before every schema migration, one-command backup, safe restore.
  See [Persistence & backups](#persistence--backups).
- **LAB_MODE** (env flag, default **OFF**) — Historical Academic Lab tab
  and batch/retrain/evaluate/test actions exist only in LAB_MODE and only
  for Admin; when OFF their routes return 404 and nothing renders.
  Historical metrics are always labelled synthetic-sample results. There
  is no Flask lab/demo site in this repo, and the `mock_*.py` synthetic
  senders are excluded from the Docker image.

## Part B — service adapters

SIEM-side adapters (`siem_dashboard/services.py`,
`docs/PARTB_INTEGRATION.md`) normalize and detect for common production
service types — web frontend, GraphQL API, database, object storage,
payment gateway, text-to-speech API and speech-to-text GPU service —
with a Services panel that honestly shows `NO_LOG_SOURCE` until a
connector sends data. GraphQL variables, API keys, card data and webhook
secrets are never stored; payment-gateway HMAC verification stays in the
payment backend and the SIEM receives only the verdict. Enabling each
source (least-privilege read-only access, staging first, ground-truth
verification) is an operator decision; nothing connects to production
by itself.

## Quick start

### Docker (recommended)

```bash
docker compose up -d --build
```

Compose mounts the named volume `siem-data` at `/data`, so the database,
models and backups survive rebuilds and redeploys. Set `SIEM_SECRET_KEY`
(and your domain/HTTPS settings) in the environment or a local `.env` you
create yourself — there is no committed `.env` example with real values,
and no default secret. On first start with zero users the dashboard
redirects to `/setup` so you create the first Admin yourself.

### Local Python

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
SIEM_SECRET_KEY=<set-in-shell> .venv/bin/python scripts/run_dashboard.py
```

`run_dashboard.py` serves via waitress (never the Flask dev server). On
Linux you can also run gunicorn: `gunicorn --bind 127.0.0.1:5000
siem_dashboard.wsgi:app`. For always-on hosting (Docker on a small
VPS/cloud VM, Windows Scheduled Task, or systemd), see `docs/ALWAYS_ON.md`.
Keep port 5000 off the public network and put HTTPS in front.
With `SIEM_DOMAIN` (or an https `SIEM_PUBLIC_URL`) set, the
session cookie is Secure and HSTS is sent automatically;
`SIEM_COOKIE_SECURE=0` is the explicit plain-http dev override
and `=1` forces Secure on anywhere. Development (localhost,
plain http, no domain) and production (domain + HTTPS) are
separated by those variables alone — never reuse a production
`SIEM_SECRET_KEY` or encryption key in development.

### First run checklist

Server preparation (before the first start, see also
`docs/ALWAYS_ON.md`): update the OS packages, use SSH key-only login
(disable password SSH), install Docker (or Python + a process
manager), and decide who owns DNS and backups — a named person, not
"the team". Keep port 5000 off the public network; publish only
80/443 through the HTTPS proxy once the domain is ready.

1. Open the dashboard and create the first Admin at `/setup`
   (or bootstrap once from `SIEM_ADMIN_USERNAME` / `SIEM_ADMIN_PASSWORD`,
   only while no users exist; or via CLI:
   `SIEM_NEW_USER_PASSWORD=<set-in-shell> .venv/bin/python -m
   siem_dashboard.cli create-user --username <name> --role Admin`).
   `/setup` is one-time: it exists only while zero users exist, is
   CSRF-protected and rate-limited, and returns 404 forever after the
   first account. Complete it immediately over HTTPS or an SSH
   tunnel — whoever reaches it first owns the dashboard. The first
   Admin password must be at least 12 characters using at least
   three of lowercase/uppercase/numbers/symbols. If someone else
   creates the account for you, hand the initial password over
   through a secure channel (never chat/email in plaintext) and
   change it at first login under Account settings.
2. As Admin, register a target under **Targets** and copy its API key —
   it is shown once.
3. Put the key in your connector's secret store (never in code or chat)
   and point the connector at `POST /api/v2/ingest`. Full contract and
   examples: `docs/API_ACCESS.md`; always-on hosting:
   `docs/ALWAYS_ON.md`. Connector checks before go-live: its
   `dead_letter` count is 0, the spool directory is writable only by
   the connector's own user (it holds queued events), and no event
   ever carries tokens, cookies, passwords or other secrets — send
   only the documented fields.
4. Send one test login and confirm the event and its actor `source_ip`
   appear under **Events**.
5. **Owner-approval go-live gate:** production monitoring starts only
   after the owner explicitly approves the deployment (host, domain,
   volume attached and verified by login, `SIEM_SECRET_KEY` and
   `SIEM_ENCRYPTION_KEY` set, backup + restore drill done). Until
   that approval, keep it on staging/synthetic data.

### Try it with synthetic data

After creating a target, the bundled synthetic senders exercise the whole
pipeline (login story, OWASP patterns, service fixtures):

```bash
SIEM_API_KEY=<from-secret-manager> .venv/bin/python scripts/mock_sender.py
SIEM_API_KEY=<from-secret-manager> .venv/bin/python scripts/mock_owasp_sender.py --flood 320
SIEM_API_KEY=<from-secret-manager> .venv/bin/python scripts/mock_services_sender.py
```

## Persistence & backups

All state lives in **one data directory**: `SIEM_DATA_DIR` (`/data` in
Docker, `./data` locally; `SIEM_DB_PATH` overrides the database path
explicitly). It contains `siem_dashboard.db`, `models/` and `backups/`.

- **Attach a persistent volume at `/data`** on your hosting platform
  *before* redeploying. Without a volume the database lives in the
  container filesystem and every redeploy starts empty — admin, targets,
  API keys and events are wiped and the connector must be re-linked.
  With the volume attached, updates keep everything; the startup log
  prints the exact database path (`SIEM database: /data/...`) so you can
  verify the volume is really mounted.
  Hosting-panel steps (generic; names vary by panel): open the
  service/app settings, find **Volumes / Storage / Persistent disk**,
  create a volume (1 GB is plenty to start) and mount it at exactly
  `/data`, then redeploy/restart once so the mount takes effect.
  **The first redeploy after attaching starts empty** if the data was
  previously in the container filesystem: the volume begins blank, so
  the dashboard comes up with zero users and `/setup` appears again —
  that is expected, not data loss on the volume. Recreate the Admin
  (or restore a backup into the volume) and re-link the connector
  once; every later redeploy keeps the data. **Verify by login:**
  after that first redeploy, sign in, redeploy once more, and sign in
  again with the same account — if the second login works and your
  target/events are still there, persistence is proven. If the panel
  offers no volume at all (no-volume fallback), treat every redeploy
  as a wipe: download a backup before redeploying and restore it
  after, or move to a host with volumes — do not run production
  monitoring on ephemeral storage. Note for older installs: a legacy
  database file left in the project/container root is **not** read
  once `SIEM_DATA_DIR=/data` is in effect; the startup log line shows
  the exact path in use, and the old file can be restored from via
  the CLI if it holds the real history.
- The app refuses to start loudly if the data directory is not writable,
  instead of silently creating an empty database somewhere else.
- Before any schema migration on startup it takes a safety backup via the
  SQLite backup API into `<data dir>/backups/` (rotated, last 5 kept);
  if the backup fails, the migration aborts.
- Keep `SIEM_SECRET_KEY` the same across updates, or sessions reset
  (data is unaffected).

Scheduled backups run daily by default into
`<data dir>/backups/` (`siem-auto-<stamp>.db` + metadata
sidecar, 7 daily + 4 weekly rotation; manual, pre-migration and
pre-restore copies are never rotated). Optional encryption
(`SIEM_BACKUP_ENCRYPTION_KEY`, separate key stored off-server)
and off-box upload are documented in `docs/OPERATIONS.md`.

```bash
.venv/bin/python -m siem_dashboard.cli backup    # -> <data dir>/backups/siem-<timestamp>.db
.venv/bin/python -m siem_dashboard.cli verify-backup <backup file>   # restore drill
.venv/bin/python -m siem_dashboard.cli restore --from <backup file>
.venv/bin/python -m siem_dashboard.cli retention-run   # batched per-class retention
.venv/bin/python -m siem_dashboard.cli purge --retention-days 90
```

Restore verifies integrity and refuses to overwrite a database that holds
data unless `--overwrite` is given (a safety copy is taken first; stop the
app before restoring). Restoring into an empty post-redeploy database
needs no flag and brings back admin, targets, API keys and events, so the
connector needs no re-linking. Retention deletes old events/incidents,
never audit-log rows; with `SIEM_RETENTION_DAYS` set it now runs
automatically once a day after the backup (per-class overrides
`SIEM_RETENTION_*_DAYS`, optional `SIEM_ARCHIVE_DIR` JSONL.gz
export). Full guide: `docs/OPERATIONS.md`.

## Configuration

| Variable | Meaning |
|---|---|
| `SIEM_SECRET_KEY` | Session signing secret. Required; set a long random value, keep it stable across updates. |
| `SIEM_DATA_DIR` | Single persistent data directory (database, models, backups). `/data` in Docker, `./data` locally. |
| `SIEM_DB_PATH` | Explicit database path; overrides `SIEM_DATA_DIR`. |
| `SIEM_HOST` / `SIEM_PORT` | Bind address/port. Default `127.0.0.1:5000`; anything else logs a loud warning. |
| `SIEM_COOKIE_SECURE` | Secure session cookie. Auto-on when `SIEM_DOMAIN`/https `SIEM_PUBLIC_URL` is set; `0` = dev override, `1` = force on. |
| `SIEM_DOMAIN` | Public hostname when deployed behind a domain. |
| `SIEM_TRUSTED_PROXIES` | Comma-separated proxy IPs whose `X-Forwarded-For` on the ingest connection is honoured. |
| `SIEM_INGEST_RATE_PER_MIN` | Per-API-key ingest rate limit. |
| `SIEM_RETENTION_DAYS` | Retention inherited by every data class (`0` = keep everything). With this set, retention runs automatically daily after the backup. |
| `SIEM_RETENTION_EVENTS_DAYS` / `_INCIDENTS_DAYS` / `_RULE_HITS_DAYS` / `_RISK_EVENTS_DAYS` / `_NOTIFICATION_LOG_DAYS` | Per-data-class retention override; unset inherits `SIEM_RETENTION_DAYS`. Audit rows are never deleted. |
| `SIEM_RETENTION_IP_CACHE_DAYS` / `SIEM_RETENTION_BATCH_SIZE` | Optional age cap for IP caches (expired rows always go) / delete batch size. Defaults `0` (off) / `500`. |
| `SIEM_ARCHIVE_DIR` | Export retention-deleted rows to JSONL.gz here before deletion. Unset = no archive. |
| `SIEM_BACKUP_ENABLED` / `SIEM_BACKUP_HOUR` | Scheduled daily backup. Defaults `1` (on) / `3` (server local time, catch-up on start). |
| `SIEM_BACKUP_DIR` / `SIEM_BACKUP_DAILY_KEEP` / `SIEM_BACKUP_WEEKLY_KEEP` | Backup directory (default `<data dir>/backups`) and rotation. Defaults `7` daily + `4` weekly. |
| `SIEM_BACKUP_ENCRYPTION_KEY` | Separate Fernet key encrypting backups (`.db.enc`). Store off-server; losing it loses encrypted backups. |
| `SIEM_BACKUP_S3_ENDPOINT` / `_BUCKET` / `_ACCESS_KEY` / `_SECRET_KEY` / `_REGION` / `_PREFIX` | Optional off-box upload to S3-compatible object storage. The feature is optional (off unless configured), but its client library `boto3` is pinned in requirements and shipped in the image, so enabling it never needs a rebuild; use a separate least-privilege write-only identity + bucket versioning. Endpoint must be https and the backup encrypted unless explicitly waived (see `docs/OPERATIONS.md`). |
| `SIEM_BACKUP_VERIFY_MAX_AGE_DAYS` | Verified-restore reminder age. Default `35`. |
| `SIEM_OPS_SCHEDULER` / `SIEM_OPS_POLL_SECONDS` | Ops scheduler thread (backup/retention/checks). Defaults `1` / `60`; `0` = use `ops-run-once` CLI from cron. |
| `SIEM_SHUTDOWN_DRAIN_SECONDS` | Outbox drain budget on SIGTERM. Default `10`. |
| `SIEM_DISK_WARN_PCT` / `SIEM_DISK_CRIT_PCT` | Disk-usage alert thresholds. Defaults `70` / `85`. |
| `SIEM_MODEL_PATH` / `SIEM_AI_MODEL_PATH` | Statistical / Isolation Forest model artifact paths (default under the data directory). |
| `SIEM_TRAIN_MIN_EVENTS` | Minimum usable live events for production model training. Default `2000`; absolute floor `100` — lower values are raised to the floor and warned about. |
| `SIEM_TRAIN_MIN_SPAN_DAYS` | Minimum time span (days) the training events must cover. Default `7`; absolute floor `1`. |
| `SIEM_AI_CONTAMINATION` | Isolation Forest contamination (training parameter). Default `0.02`, bounded `0.001`-`0.25`; out-of-bounds falls back to `0.02`. |
| `SIEM_LAB_MODEL_PATH` / `SIEM_LAB_AI_MODEL_PATH` | Isolated lab artifact paths. Default: `lab/` sibling of the production artifact. Lab training never writes production paths. |
| `SIEM_MODEL_STALE_DAYS` | Model age (days) after which a staleness warning shows. Default `30`. |
| `SIEM_RULE_MONITOR_DAYS` | Days a new detection rule stays in monitor (shadow) mode before an Admin may promote it to enforce. Default `7`; promotion is always an explicit Admin action, never automatic. |
| `SIEM_ENCRYPTION_KEY` | Fernet key encrypting notification-channel secrets and MFA (TOTP) secrets. Required only when channels or MFA enrolment are used; saving/enrolment is refused without it. Generate: `python -m siem_dashboard.cli notify-keygen`. Keep stable across updates. |
| `SIEM_PUBLIC_URL` | Public base URL for notification deep links. Falls back to `https://$SIEM_DOMAIN`, then to relative paths. |
| `SIEM_NOTIFY_WORKER` | Delivery worker thread in the app process. Default `1`; `0` disables (use the `notify-run-once` CLI from cron). |
| `SIEM_NOTIFY_MAX_ATTEMPTS` / `SIEM_NOTIFY_BACKOFF_BASE_SECONDS` / `SIEM_NOTIFY_BACKOFF_CAP_SECONDS` | Notification retry policy. Defaults `6` / `30` / `3600` (exponential backoff). |
| `SIEM_NOTIFY_GLOBAL_PER_MIN` / `SIEM_NOTIFY_CHANNEL_PER_MIN` | Notification send caps. Defaults `60` / `20`. |
| `SIEM_NOTIFY_ACK_SLA_CRITICAL_MINUTES` / `SIEM_NOTIFY_ACK_SLA_HIGH_MINUTES` | Unacknowledged-incident escalation intervals. Defaults `15` / `60`. |
| `SIEM_NOTIFY_DIGEST_WINDOW_SECONDS` | Low-severity digest window. Default `3600`. |
| `SIEM_NOTIFY_POLL_SECONDS` / `SIEM_NOTIFY_TIMEOUT_SECONDS` | Worker poll interval / per-send timeout. Defaults `5` / `10`. |
| `SIEM_NOTIFY_TIMEZONE` | Timezone channel quiet hours are read in. Default `UTC`. |
| `SIEM_GEOIP_CITY_DB` / `SIEM_GEOIP_ASN_DB` | Local MMDB geo/ASN database paths. Default `<data dir>/geoip/city.mmdb` / `asn.mmdb`; absent files mean enrichment is unavailable and nothing else changes. |
| `SIEM_GEO_PRECISION` | `country` (default, no coordinates stored) or `city` (rounded lat/lon stored, enables distance/speed impossible travel). |
| `SIEM_GEOIP_MAX_AGE_DAYS` | Geo database age flagged stale with an ops notification. Default `14`. |
| `SIEM_MAXMIND_ACCOUNT_ID` / `SIEM_MAXMIND_LICENSE_KEY` | Credentials for the `geoip-update` CLI only; environment only, never stored or logged. |
| `SIEM_REPUTATION_LIST_URLS` | Comma-separated https blocklist/Tor-exit list URLs, optionally `label=url`; refreshed by the `reputation-update` CLI. |
| `SIEM_REPUTATION_EXTERNAL` / `SIEM_ABUSEIPDB_KEY` | Opt-in external IP-reputation provider (default off) and its key (environment only). Only the actor IP is sent, only on incident creation / analyst refresh. |
| `SIEM_REPUTATION_DAILY_BUDGET` | Hard daily cap on external reputation lookups. Default `900`. |
| `SIEM_RISK_THRESHOLD` | Decayed entity-risk score that opens a `risk_threshold` incident. Default `100`. |
| `SIEM_RISK_TECHNIQUES_24H` | Distinct MITRE techniques in 24h for one user/IP that open a risk incident. Default `3`; `0` disables. |
| `SIEM_RISK_HALF_LIFE_HOURS` / `SIEM_RISK_WINDOW_DAYS` | Risk-points decay half-life / rolling scoring window. Defaults `12` / `7`. |
| `SIEM_RISK_WEIGHTS_PATH` | Entity-risk weights JSON. Default `rules/risk_weights.json` (shipped in the Docker image); missing/invalid falls back to documented defaults with a log warning. |
| `SIEM_ENTITY_TIMELINE_PAGE_SIZE` | Entity timeline rows per page. Default `25` (1–100). |
| `SIEM_ENTITY_PEER_LIMIT` | Peer rows per entity peer list. Default `10` (1–50). |
| `SIEM_SAVED_SEARCH_MAX_PER_USER` | Saved searches per user. Default `50`. |
| `SIEM_SLA_CRITICAL_ACK_MINUTES` / `SIEM_SLA_CRITICAL_RESOLVE_MINUTES` | Critical SLA ack/resolve targets. Defaults `15` / `240`. |
| `SIEM_SLA_HIGH_ACK_MINUTES` / `SIEM_SLA_HIGH_RESOLVE_MINUTES` | High SLA targets. Defaults `60` / `1440`. |
| `SIEM_SLA_MEDIUM_ACK_MINUTES` / `SIEM_SLA_MEDIUM_RESOLVE_MINUTES` | Medium SLA targets. Defaults `240` / `4320`. |
| `SIEM_SLA_LOW_ACK_MINUTES` / `SIEM_SLA_LOW_RESOLVE_MINUTES` | Low SLA targets. Defaults `1440` / `10080`. |
| `SIEM_SILENCE_MULTIPLIER` | Silence threshold = expected heartbeat × this. Default `3`. |
| `SIEM_ASSET_SEVERITY_FLOOR` | Severity floor for specified rules on very critical confirmed assets. Default `1`; `0` disables. |
| `SIEM_ASSET_DEFAULT_HEARTBEAT_SECONDS` | Expected heartbeat for auto-discovered assets. Default `3600`. |
| `SIEM_REQUIRE_MFA` | Who must enrol in TOTP MFA: `admin` (default), `off`, `admin_analyst` (recommended), `all`. Enforced only when `SIEM_ENCRYPTION_KEY` is set (forced enrolment, never lockout). Invalid values fall back to `off` with a startup warning. |
| `SIEM_ENCRYPTION_KEY_PREVIOUS` | Comma-separated retired encryption keys, decrypt-only, for rotation. |
| `SIEM_SMTP_ALLOWED_HOSTS` | Exact SMTP hosts allowed to be internal/plaintext (deliberate relay exception). Default empty: SMTP must be public + TLS. |
| `SIEM_LOGIN_IP_MAX_ATTEMPTS` | Per-IP login cap across usernames (spraying). Default `20` per 5 minutes. |
| `SIEM_EXPORT_MAX_ROWS` | Incident CSV/PDF export row cap. Default `10000`; larger exports return 413. |
| `SIEM_SSE_MAX_SECONDS` / `SIEM_SSE_POLL_SECONDS` | Live-stream lifetime cap / poll interval. Defaults `300` / `5`; clients reconnect. |
| `SIEM_STEPUP_MINUTES` | Freshness window for the second-factor proof on sensitive actions. Default `10`. |
| `SIEM_MFA_MAX_ATTEMPTS` / `SIEM_MFA_WINDOW_MINUTES` | Failed MFA code budget per user and per IP. Defaults `5` / `15`. |
| `SIEM_MFA_PENDING_MINUTES` | Pending-login (password ok, code pending) lifetime. Default `10`. |
| `SIEM_MFA_ISSUER` | Label shown in the authenticator app. Default `SIEM Dashboard`. |
| `SIEM_ADMIN_USERNAME` / `SIEM_ADMIN_PASSWORD` | Optional first-Admin bootstrap, only while no users exist. |
| `SIEM_COST_ABUSE_ENABLED` | Cost-abuse (Denial of Wallet) rules. Default `1` (monitor mode); `0` disables evaluation. |
| `SIEM_COST_ACTOR_DAILY_MIN` / `SIEM_COST_BASELINE_MULTIPLIER` | Actor-baseline rule floor / multiplier vs 14-day average. Defaults `25` / `3`. |
| `SIEM_COST_SPIKE_MIN_HOURLY` / `SIEM_COST_SPIKE_MULTIPLIER` | Spike rule hourly floor / multiplier vs 14-day hourly average. Defaults `10` / `5`. |
| `SIEM_COST_ACTOR_SHARE` / `SIEM_COST_ACTOR_SHARE_MIN_TOTAL` | Single-actor share threshold / minimum daily total. Defaults `0.8` / `25`. |
| `SIEM_COST_HOSTING_MIN` | Minimum estimated cost for the hosting-network usage rule. Default `1`. |
| `SIEM_SELFTEST_ENABLED` / `SIEM_SELFTEST_SCHEDULE_ENABLED` / `SIEM_SELFTEST_HOUR` | Pipeline self-test feature / daily schedule (default off) / schedule hour. Defaults `1` / `0` / `6`. |
| `SIEM_SELFTEST_RETENTION_DAYS` | Self-test data retention. Default `30`; audit rows never deleted. |
| `SIEM_RULE_STATS_ENABLED` | Rule-quality section on the Rules page. Default `1`. |
| `SIEM_AUDIT_CHAIN_ENABLED` | Tamper-evident audit hash chain. Default `1`; disabling leaves a verifiable gap. |
| `SIEM_AUDIT_CHECKPOINT_KEY` | HMAC key signing daily audit checkpoints. Unset = checkpoints stored unsigned-but-hashed and labelled unsigned. Environment only. |
| `SIEM_AUDIT_CHECKPOINT_NOTIFY` | Notify on each daily audit checkpoint. Default `0`. |
| `SIEM_HONEYTOKENS_ENABLED` | Web honeytoken matching. Default `1`. |
| `SIEM_DIGEST_ENABLED` / `SIEM_DIGEST_SCHEDULE_ENABLED` | Weekly digest feature / schedule. Defaults `1` / `0` (off). |
| `SIEM_DIGEST_WEEKDAY` / `SIEM_DIGEST_HOUR` | Digest schedule day (0=Monday) / hour. Defaults `0` / `8`. |
| `SIEM_LOGIN_MAX_ATTEMPTS` / `SIEM_SETUP_MAX_ATTEMPTS` | Login / first-Admin setup attempt budgets. Default `5` each. |
| `SIEM_AI_MAX_INCIDENTS` | Cap on AI/statistical incidents per evaluation run. Default `20`. |
| Detection thresholds (`SIEM_BRUTE_FORCE_*`, `SIEM_FLOOD_*`, `SIEM_GRAPHQL_*`, `SIEM_PAYMENT_*`, `SIEM_STORAGE_*`, `SIEM_TTS_*`, `SIEM_STT_*`, geo `SIEM_GEO_*`, reputation TTLs) | Per-rule tuning; defaults and meanings in `docs/OWASP_COVERAGE.md`, `docs/PARTB_INTEGRATION.md` and `docs/ENRICHMENT.md`. |
| `LAB_MODE` | University lab mode. Default **OFF**; leave off in production. Detection and model training do not need it. |

## Roles

| Capability | Admin | Analyst | Viewer |
|---|---|---|---|
| View live/incidents/events | all targets | assigned targets only | assigned targets only |
| Triage, CSV/PDF export | all targets | assigned targets only | no |
| Targets page | all + API-key management | assigned only, no keys | assigned only, no keys |
| Assign targets to users, audit log | yes | no | no |
| Global ingest counters | yes | no | no |
| Model training, rule monitor/promote | yes | no | no |
| Notification channels | all + global channels | assigned targets, own channels | read-only, assigned targets |
| Enrichment status + geo allowlist | yes | no (geo/reputation on assigned incidents, refresh allowed) | read-only on assigned incidents |
| Entity pages + query syntax | all targets | assigned targets only | assigned targets only |
| Saved searches | own + shared | own + shared within scope | run shared only |
| Case notes/assign/priority/links/export | all targets | assigned targets only | read notes/links, no export |
| Assets + maintenance windows | confirm/edit + windows | read assigned targets | read assigned targets |
| Lab actions (LAB_MODE only) | yes | no | no |
| MFA enrolment / recovery codes | own account + reset others | own account | own account |
| Status page / `/api/v2/status` (ops data) | yes | no | no |
| Honeytokens + pipeline self-test | yes | no | no |
| Weekly digest | own targets/channels | own targets/channels | own targets/channels |

New Analyst/Viewer accounts start with **no targets assigned** and
see no target data until an Admin assigns targets on the Users
page. Unassigning takes effect immediately, including on an open
live stream.

## Honest limitations

- Ingest and detection are synchronous and storage is SQLite: right-sized
  for a few monitored properties on one instance, not a multi-node
  cluster. Run exactly one dashboard instance per database.
- The AI anomaly model must be trained on a clean live baseline (Admin
  Training page or `train-ai` CLI) before it flags anything; until then
  the dashboard says so. Training refuses on too little data rather
  than learning from a thin or poisoned baseline. No external LLM is
  called anywhere.
- No automatic blocking, by design: detection informs, the analyst
  decides.
- Geo/ASN data is only as good as the local database files:
  country/network attribution is approximate, the hosting flag is
  a heuristic, and coordinates (city precision only) are network
  locations, not a person's location. Without database files the
  geo rules simply do not fire. External reputation is off unless
  the operator opts in and reviews the provider's terms.
- The dashboard only sees what connectors send. If a connector sends
  login outcomes only, that is all that can be detected or attributed.
- Entity risk scores are a triage ranking, not a probability of
  compromise: they inherit connector identity quality (shared IPs
  aggregate many people) and the shipped weights/thresholds should
  be tuned against your own shadow data.
- Entity pages inherit the same identity limits (stored username /
  source IP / generic service string); peers are counted from
  events only, and the timeline orders incidents by first seen.
  Saved-search sharing follows current target assignments; there
  is no per-user share list.
- Backups protect against redeploy/disk loss only as far as they
  are copied: local rotation keeps 7 daily + 4 weekly on the same
  volume, so enable the off-box upload (or copy backups away)
  for real disaster recovery, and run the `verify-backup` drill
  — an unverified backup is a hope. Backup encryption loads the
  whole file into memory. Exactly one instance per database;
  the lease-guarded scheduler assumes that topology.
- Cost-abuse numbers are only as honest as the connector's
  `cost_estimate`; the dashboard never prices usage itself, and
  the rules start in monitor mode, so they do not alert until an
  Admin promotes them. The audit hash chain is tamper-evident,
  not tamper-proof: keep signed checkpoints off-box. Honeytokens
  need the connector to send request paths. The weekly digest
  PDF replaces non-ASCII text (stdlib ASCII font); notification text
  is English. There is no chat ack button by design —
  acknowledgement happens in the dashboard with full auth.
- MFA is TOTP only: one authenticator per account, no QR code
  (manual secret/`otpauth://` URI), no hardware-key support, and
  it does not stop a real-time phishing proxy relaying codes.
  Losing `SIEM_ENCRYPTION_KEY` makes stored TOTP secrets
  undecryptable (recovery codes still work; see `docs/MFA.md`).

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

411 tests cover ingest authentication/replay/idempotency, actor
`source_ip` validation and fallback, persistence across a simulated
redeploy (admin, target, API key and events survive; `/setup` stays
closed), backup/restore safety, detection rules, OWASP patterns, service
adapters, AI anomaly behaviour, production training guardrails,
shadow/monitor rule mode, per-user target scoping (isolation across
pages, aggregates, exports and the live stream; route-policy
registry coverage; pre-scoping database migration), notifications
(delivery to a local fake server, retry/backoff, dedup, quiet hours,
digest, ack-SLA escalation, SSRF rejection, secret encryption/
masking, scope isolation, broken channel never blocks ingest,
pre-notifications database migration), geo/ASN enrichment and IP
reputation (generated MMDB fixtures read through the real reader,
impossible-travel math, cache/budget/TTL behaviour, fail-open
missing/corrupt files and provider timeout, allowlist suppression,
monitor-mode geo hits, SSRF-guarded list fetch, pre-enrichment
database migration; no real download or external lookup in tests),
entity risk scoring (decay math, threshold + technique-diversity
triggers, one-open-incident dedup, reopen after close, shadow
points capped/visible/never alerting, dedup no-double-count and
escalation delta, weights override + invalid-file fallback, scope
isolation, outbox notification, pre-risk database migration),
entity pages/search (query-syntax parsing and error/no-partial-
execution, SQL-injection and wildcard attempts, entity/peer/
timeline/saved-search scope isolation with no existence oracle,
keyset pagination stability under inserts, pivot links, shared
search visibility and run-under-viewer-scope, index
`EXPLAIN QUERY PLAN` checks, pre-entity database migration with
indexes + saved searches), case management/SLA/assets/silence
(append-only notes, breach notifications, confirmed-only asset
effects, monitor-mode silence, pre-cases database migration),
TOTP MFA + step-up (enrolment confirm/invalid, secret encrypted
at rest and never re-shown, login challenge + replay rejection,
pending session reaches no authenticated route, every
`SIEM_REQUIRE_MFA` mode, forced enrolment incl. first-Admin
setup, recovery-code single-use/regeneration, disable gates,
per-user/per-IP brute-force lockout, step-up gating with safe
return path, Admin/CLI reset with session invalidation,
pre-MFA database migration with login + ingest surviving),
operational hardening (backup rotation/encryption/off-box fake
transport, verify-backup drill + corruption, Admin-only status +
minimal health, shutdown drain/checkpoint, batched retention +
archive + audit preserved, scheduler lease, disk/verify alert
dedup, user_version/ops_state migration),
differentiators (cost-abuse monitor/promote/budget/hosting/
toggle + scoped usage panel, self-test pass/fail/marked-channel/
KPI-export-scope exclusion/cleanup, rule-quality TP/FP math,
audit chain genesis/tamper/concurrent-writer no-fork + signed/
unsigned checkpoints + CLI, honeytoken path/key P1 + disabled +
hash-only storage, scoped digest send/dedup/PDF/CLI, scheduler
checkpoint + digest-off-by-default, final populated-DB migration
with backup/login/key-ingest/setup-closed),
the v4 programme (English-only UI, grouped navigation, SQL overview
aggregates, Insufficient Security Visibility, detection catalog and
rule Enabled/Monitor/Disabled states, incident lifecycle, OWASP/MITRE
honesty states, lab/production AI isolation and validated promotion,
score formulas, Analytics/data-quality counters, SMTP SSRF guard,
DB-backed rate limiting, durable detection queue, security-default
cookies/MFA, key rotation, keyset pagination, export caps, and
schema v11–v14 migrations on disposable copies),
RBAC/CSRF and the audit log.

## Documentation

- `docs/API_ACCESS.md` — connector contract: target key, signed ingest,
  `source_ip`, `scripts/api_client.py`, website connector template.
- `docs/ALWAYS_ON.md` — Docker/VPS, Windows Scheduled Task, systemd.
- `docs/NOTIFICATIONS.md` — notification
  channels, encryption key, escalation, SSRF guard.
- `docs/ENRICHMENT.md` — geo/ASN
  enrichment, geo login rules + allowlist, IP reputation, licence
  and privacy notes.
- `docs/RISK_SCORING.md` — entity risk
  scoring (RBA-lite): points, decay, thresholds, shadow points,
  weights tuning.
- `docs/ENTITIES_AND_SEARCH.md` —
  entity pages, pivoting, mini query syntax, saved searches and
  sharing rules, indexes.
- `docs/CASES_AND_SLA.md` — case
  fields, notes/links/export, SLA windows and breaches, assets,
  severity floor, silence detection and maintenance windows
 .
- `docs/OPERATIONS.md` — scheduled
  backups + rotation, encryption, off-box upload, verify-backup
  restore drill, Status page/API, graceful shutdown, retention
  + archive.
- `docs/MFA.md` — TOTP enrolment, recovery-code
  safekeeping, `SIEM_REQUIRE_MFA` rollout, step-up actions,
  Admin/CLI break-glass reset.
- `docs/DIFFERENTIATORS.md` —
  cost-abuse, pipeline self-test, rule quality, tamper-evident
  audit chain + checkpoints, web honeytokens, weekly digest
 .
- `docs/PLAN_V4.md` — v4 improvement programme progress log.
- `docs/SECURITY_REVIEW_V3.md` — every v3 route/table, authz
  policy, data leaving the system, residual risks.
- `docs/OWASP_COVERAGE.md` — OWASP Top 10 mapping and exact thresholds.
- `docs/AI_ANOMALY.md` — Isolation Forest detector design and limits.
- `docs/ANALYTICS.md` — detection quality, data-quality counters,
  scores and chart baselines.
- `docs/PARTB_INTEGRATION.md` — service adapters, per-service enablement
  and hardening checklists.
- `docs/PART1_COMPLIANCE.md` — phase-by-phase Part 1 audit
  (Done/Partial/Missing with evidence).
- `docs/IMPLEMENTATION_REPORT.md` — original build report.
