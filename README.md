# Python AI-Powered SIEM — Dashboard v2

A self-hosted SIEM dashboard that receives signed security events from the
websites and services you own, detects attacks with explained rules and an
Isolation Forest anomaly model, and turns them into incidents an analyst
triages. **Nothing is blocked automatically — the analyst decides.**

This is a fresh implementation of the dashboard + SIEM-side ingest contract
(Part A) for the Python AI-Powered SIEM project; the original
`Python-AI-Powered-SIEM` repository is untouched. Stack: Python, Flask,
SQLite (WAL), scikit-learn, gunicorn/waitress, Docker. Arabic guides live in
`docs/` (deployment checklist, API access, persistence, always-on hosting).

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
Arabic/English explanation, event timeline, triage with history.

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
               web/service patterns → store event → run detection
               → create/update incident → analyst triages in the UI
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
4. **Detection** runs synchronously: explained rules, login-story
   correlation, OWASP/flood patterns, a statistical baseline detector and
   an Isolation Forest AI anomaly model. Matches become incidents with a
   risk score, MITRE label and a plain Arabic/English explanation.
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
  (`cf-connecting-ip` behind Cloudflare, otherwise `x-forwarded-for` /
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
  score, MITRE labels, detection-method label, Arabic/English deterministic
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
  in Lab mode on a clean baseline (poisoning confirmation required, no
  label column, label-leaking fields excluded), SHA-256-verified artifact
  (tamper = refused), threshold at the 98th percentile of baseline scores,
  deduped `ai_anomaly` incidents capped per run with plain Arabic/English
  reasons. A stdlib statistical baseline detector (`anomaly.py`) is the
  fallback. If the model is not trained the dashboard says so — AI results
  are never faked.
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
Keep port 5000 off the public network; put HTTPS in front and set
`SIEM_COOKIE_SECURE=1`.

### First run checklist

1. Open the dashboard and create the first Admin at `/setup`
   (or bootstrap once from `SIEM_ADMIN_USERNAME` / `SIEM_ADMIN_PASSWORD`,
   only while no users exist; or via CLI:
   `SIEM_NEW_USER_PASSWORD=<set-in-shell> .venv/bin/python -m
   siem_dashboard.cli create-user --username <name> --role Admin`).
2. As Admin, register a target under **Targets** and copy its API key —
   it is shown once.
3. Put the key in your connector's secret store (never in code or chat)
   and point the connector at `POST /api/v2/ingest`. Full contract and
   examples: `docs/API_ACCESS.md`; full server-to-website sequence in
   Arabic: `docs/DEPLOYMENT_CHECKLIST_AR.md`.
4. Send one test login and confirm the event and its actor `source_ip`
   appear under **Events**.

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
- The app refuses to start loudly if the data directory is not writable,
  instead of silently creating an empty database somewhere else.
- Before any schema migration on startup it takes a safety backup via the
  SQLite backup API into `<data dir>/backups/` (rotated, last 5 kept);
  if the backup fails, the migration aborts.
- Keep `SIEM_SECRET_KEY` the same across updates, or sessions reset
  (data is unaffected).

```bash
.venv/bin/python -m siem_dashboard.cli backup    # -> <data dir>/backups/siem-<timestamp>.db
.venv/bin/python -m siem_dashboard.cli restore --from <backup file>
.venv/bin/python -m siem_dashboard.cli purge --retention-days 90
```

Restore verifies integrity and refuses to overwrite a database that holds
data unless `--overwrite` is given (a safety copy is taken first; stop the
app before restoring). Restoring into an empty post-redeploy database
needs no flag and brings back admin, targets, API keys and events, so the
connector needs no re-linking. Retention deletes old events/incidents,
never audit-log rows. Full Arabic guide: `docs/PERSISTENCE_AR.md`.

## Configuration

| Variable | Meaning |
|---|---|
| `SIEM_SECRET_KEY` | Session signing secret. Required; set a long random value, keep it stable across updates. |
| `SIEM_DATA_DIR` | Single persistent data directory (database, models, backups). `/data` in Docker, `./data` locally. |
| `SIEM_DB_PATH` | Explicit database path; overrides `SIEM_DATA_DIR`. |
| `SIEM_HOST` / `SIEM_PORT` | Bind address/port. Default `127.0.0.1:5000`; anything else logs a loud warning. |
| `SIEM_COOKIE_SECURE=1` | Secure session cookie; set behind HTTPS. |
| `SIEM_DOMAIN` | Public hostname when deployed behind a domain. |
| `SIEM_TRUSTED_PROXIES` | Comma-separated proxy IPs whose `X-Forwarded-For` on the ingest connection is honoured. |
| `SIEM_INGEST_RATE_PER_MIN` | Per-API-key ingest rate limit. |
| `SIEM_RETENTION_DAYS` | Event/incident retention for purge (`0` = keep everything). |
| `SIEM_MODEL_PATH` / `SIEM_AI_MODEL_PATH` | Statistical / Isolation Forest model artifact paths (default under the data directory). |
| `SIEM_ADMIN_USERNAME` / `SIEM_ADMIN_PASSWORD` | Optional first-Admin bootstrap, only while no users exist. |
| `LAB_MODE` | University lab mode. Default **OFF**; leave off in production. |

## Roles

| Capability | Admin | Analyst | Viewer |
|---|---|---|---|
| View live/incidents | yes | yes | yes |
| Triage, CSV export | yes | yes | no |
| Targets, audit log | yes | no | no |
| Lab actions (LAB_MODE only) | yes | no | no |

## Honest limitations

- Ingest and detection are synchronous and storage is SQLite: right-sized
  for a few monitored properties on one instance, not a multi-node
  cluster. Run exactly one dashboard instance per database.
- The AI anomaly model must be trained in Lab mode on a clean baseline;
  until then the dashboard says so and the statistical detector is the
  fallback. No external LLM is called anywhere.
- No automatic blocking, by design: detection informs, the analyst
  decides.
- The dashboard only sees what connectors send. If a connector sends
  login outcomes only, that is all that can be detected or attributed.

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

160 tests cover ingest authentication/replay/idempotency, actor
`source_ip` validation and fallback, persistence across a simulated
redeploy (admin, target, API key and events survive; `/setup` stays
closed), backup/restore safety, detection rules, OWASP patterns, service
adapters, AI anomaly behaviour, RBAC/CSRF and the audit log.

## Documentation

- `docs/API_ACCESS.md` — connector contract: target key, signed ingest,
  `source_ip`, `scripts/api_client.py`, website connector template.
- `docs/DEPLOYMENT_CHECKLIST_AR.md` — full server-to-real-website sequence
  in Arabic.
- `docs/PERSISTENCE_AR.md` — data directory, volumes, backup/restore, why
  redeploys used to wipe data (Arabic).
- `docs/ALWAYS_ON.md` — Docker/VPS, Windows Scheduled Task, systemd.
- `docs/OWASP_COVERAGE.md` — OWASP Top 10 mapping and exact thresholds.
- `docs/AI_ANOMALY.md` — Isolation Forest detector design and limits.
- `docs/PARTB_INTEGRATION.md` — service adapters, per-service enablement
  and hardening checklists.
- `docs/PART1_COMPLIANCE.md` — phase-by-phase Part 1 audit
  (Done/Partial/Missing with evidence).
- `docs/IMPLEMENTATION_REPORT.md` — original build report.
