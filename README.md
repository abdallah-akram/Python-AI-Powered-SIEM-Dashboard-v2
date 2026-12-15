# Python AI-Powered SIEM — Dashboard v2

A brand-new, separate repository containing the **new dashboard work** for the
Python AI-Powered SIEM project. The original repository
(`Python-AI-Powered-SIEM`) is untouched; this repo is a fresh implementation
of the dashboard + SIEM-side ingest contract (Part A), written so it can be
reviewed on its own. Keep this repository **private**.

## What is built

- **Authentication & roles** — login required for every page/API/SSE stream
  (only `POST /api/v2/ingest` with an API key and a minimal `/health` are
  public). Roles **Admin / Analyst / Viewer**, enforced server-side.
  Hashed passwords, secure session cookies, CSRF protection, login rate
  limiting, password change, security headers, default bind `127.0.0.1`.
  No default password anywhere.
- **LAB_MODE** (env flag, default **OFF**) — Historical Academic Lab tab and
  batch/retrain/evaluate/test actions exist only in LAB_MODE and only for
  Admin; when OFF their routes return 404 and nothing renders. Historical
  metrics are always labelled synthetic-sample results.
- **Targets** — Admin-only creation, per-target API key shown once and stored
  as a salted hash, rotate/revoke, last-used time, per-key rate limit.
  There is deliberately **no log-path field and no trust flags**.
- **Ingest contract v2** — `POST /api/v2/ingest` with `X-API-Key`,
  `X-Timestamp`, and `X-Signature` = HMAC-SHA256(api_key, timestamp + "." + body).
  Anti-replay window (5 min), `event_id` idempotency, 64 KB body cap (413),
  field-length limits (400), payload `target_id`/`source_ip` never trusted,
  `X-Forwarded-For` honoured only from `SIEM_TRUSTED_PROXIES`,
  `dropped_events` / `parse_errors` counters.
- **Redactor** — JSON secrets, JWTs, Bearer/Basic, URL credentials, cookies
  and session IDs are redacted before storage. Raw SQL is never stored;
  database events carry fingerprint/table/rows/duration only.
- **Detection (deterministic, rule-based)** — failed-login burst, and
  login-story correlation (failed burst → success → privilege change / data
  export) into one incident; database fixture rules (failed DB login,
  GRANT/REVOKE, DROP/ALTER, bulk export, injection pattern, honeytoken
  access). Explained risk score, MITRE labels, detection-method label,
  Arabic/English deterministic explanation with severity-floor guardrail.
  **No automatic blocking — the analyst decides.**
- **Dashboard** — dark SOC identity, Live view with KPIs and per-target
  connection health (Connected / LOST / NO_LOG_SOURCE, last event,
  dropped/parse counters), Unified Live Incidents with server-side
  search/filter + pagination, incident timeline + redacted evidence +
  triage with history, Admin target management, analyst audit log,
  formula-injection-safe CSV export, honest empty states, mobile-usable.

## Part B — deferred (not in this repo)

Waiting on the real website's owner to confirm site type and access:

- Real-website connector / log shipper / plugin (VPS vs WordPress/shared
  hosting vs custom code is still unknown — do not guess).
- Real database audit-log connection (pgaudit / MySQL / MongoDB). Database
  incidents here run on **synthetic fixtures only**, labelled as such.
- Hosting, domain, DNS, HTTPS termination, deployment.
- Ground-truth verification against the real site's own logs.

## Run it

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# create the first Admin (password from the environment, never in code)
SIEM_NEW_USER_PASSWORD='choose-a-long-password' \
  .venv/bin/python -m siem_dashboard.cli create-user --username admin --role Admin

# production mode (LAB_MODE off), binds 127.0.0.1:5000
SIEM_SECRET_KEY='a-long-random-secret' .venv/bin/python app.py

# university demo mode
LAB_MODE=1 SIEM_SECRET_KEY='a-long-random-secret' .venv/bin/python app.py
```

Alternatively bootstrap the first Admin from `SIEM_ADMIN_USERNAME` /
`SIEM_ADMIN_PASSWORD` environment variables on first start (only when no
users exist yet).

Useful env vars: `SIEM_DB_PATH`, `SIEM_HOST` (default `127.0.0.1`; anything
else logs a loud warning), `SIEM_PORT`, `SIEM_COOKIE_SECURE=1` behind HTTPS,
`SIEM_TRUSTED_PROXIES` (comma-separated), `SIEM_INGEST_RATE_PER_MIN`.

Try the ingest contract with synthetic fixtures (after creating a target in
the dashboard as Admin):

```bash
SIEM_API_KEY='keyid.secret' .venv/bin/python scripts/mock_sender.py
```

## Roles

| Capability | Admin | Analyst | Viewer |
|---|---|---|---|
| View live/incidents | yes | yes | yes |
| Triage, CSV export | yes | yes | no |
| Targets, audit log | yes | no | no |
| Lab actions (LAB_MODE only) | yes | no | no |

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

See `docs/IMPLEMENTATION_REPORT.md` for what was built, exact test results,
and what was not done.
