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
  limiting, one-time first-Admin setup (no default account), account
  settings (change own username/password, other sessions signed out),
  Admin user management (create/disable/reset), security headers, default bind `127.0.0.1`.
  No default password anywhere.
- **LAB_MODE** (env flag, default **OFF**) — Historical Academic Lab tab and
  batch/retrain/evaluate/test actions exist only in LAB_MODE and only for
  Admin; when OFF their routes return 404 and nothing renders. Historical
  metrics are always labelled synthetic-sample results.
- **Targets** — Admin-only creation, per-target API key shown once and stored
  as a salted hash, rotate/revoke, last-used time, per-key rate limit.
  There is deliberately **no log-path field and no trust flags**.
- **Ingest contract v2 / v2.1** — `POST /api/v2/ingest` with `X-API-Key`,
  `X-Timestamp`, and `X-Signature` = HMAC-SHA256(api_key, timestamp + "." + body).
  Anti-replay window (5 min), `event_id` idempotency, 64 KB body cap (413),
  field-length limits (400), payload `target_id`/`source_ip` never trusted,
  `X-Forwarded-For` honoured only from `SIEM_TRUSTED_PROXIES`,
  `dropped_events` / `parse_errors` counters. **v2.1 web fields**
  (optional, backward compatible): `http_method`, `path`/`url`,
  `query_params`/`query_string`, `user_agent`, `referer`, `bytes_out`.
  Parameter values are classified transiently for web-attack patterns
  and then dropped — only parameter names, path template, hashes and
  the matched category/pattern are stored, never raw values.
- **Redactor** — JSON secrets, JWTs, Bearer/Basic, URL credentials, cookies
  and session IDs are redacted before storage. Raw SQL is never stored;
  database events carry fingerprint/table/rows/duration only.
- **Detection (rules + statistical + AI anomaly)** — failed-login burst, and
  login-story correlation (failed burst → success → privilege change / data
  export) into one incident; database fixture rules (failed DB login,
  GRANT/REVOKE, DROP/ALTER, bulk export, injection pattern, honeytoken
  access). Explained risk score, MITRE labels, detection-method label,
  Arabic/English deterministic explanation with severity-floor guardrail
  (`llm_guardrails.py`: untrusted-telemetry delimiting, sanitisation,
  output validation; no external LLM is called). Lab mode adds a stdlib
  **OWASP + flood pack** (`webdetect.py`, `docs/OWASP_COVERAGE.md`):
  server-side SQLi/XSS/command-injection/XXE/traversal/SSRF pattern
  classification, IDOR + admin-probing + scanner bursts, credential
  stuffing / password spraying, and volumetric/error flood detection
  with documented env-overridable thresholds. Cryptographic Failures, Vulnerable and Outdated Components,
  and Software and Data Integrity Failures are explicitly not detectable from
  logs and are not claimed. Lab mode
  adds a stdlib statistical baseline detector (`anomaly.py`): retrain with an explicit
  baseline-poisoning confirmation, SHA-256-verified model artifact
  (tamper = refused), evaluate flags rare events as method
  `statistical`. **AI anomaly detection** (`ai_anomaly.py`,
  `docs/AI_ANOMALY.md`): a real scikit-learn **Isolation Forest**
  trained in Lab mode on a clean baseline (poisoning confirmation
  required, no label column, label-leaking fields excluded),
  SHA-256-verified artifact (tamper = refused), threshold at the
  98th percentile of baseline scores, deduped `ai_anomaly` incidents
  capped per run with plain Arabic/English reasons. If the model is
  not trained the dashboard says so and the statistical detector
  remains the fallback — AI results are never faked.
  **No automatic blocking — the analyst decides.**
- **Dashboard** — dark SOC identity, Live view with KPIs and per-target
  connection health (Connected / LOST / NO_LOG_SOURCE, last event,
  dropped/parse counters), Unified Live Incidents with server-side
  search/filter + pagination, incident timeline + redacted evidence +
  triage with history, Admin target management, analyst audit log,
  formula-injection-safe CSV export and stdlib PDF export, events
  search/filter page, authenticated SSE live stream with visible
  disconnect state, per-target ingest lag + clock-skew warning,
  append-only audit log (DB triggers), honest empty states,
  mobile-usable.

## Part B — service adapters built, production not connected

Owner confirmed the stack 2026-12-16: Next.js frontend, Hasura
GraphQL + PostgreSQL, Studio product, AWS S3, Paymob, ElevenLabs TTS,
RunPod GPU STT — all production, monitoring + security wanted on all.
SIEM-side adapters now exist (`siem_dashboard/services.py`,
`docs/PARTB_INTEGRATION.md`): normalize -> detect for Hasura,
PostgreSQL, Paymob, S3, ElevenLabs and RunPod, with a Services panel
that honestly shows `NO_LOG_SOURCE` until a connector sends data.
GraphQL variables, API keys, card data and webhook secrets are never
stored; Paymob HMAC verification stays in their backend and the SIEM
receives only the verdict. **Nothing is connected to production yet**:
enabling each source, least-privilege read-only access, hosting/domain
and ground-truth verification wait for the owner, staging first.

## Run it

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# production: Docker/gunicorn (see docs/DEPLOYMENT_CHECKLIST_AR.md).
# On first start with zero users the dashboard redirects to /setup so
# you create the first Admin yourself; there is no default password.
# CLI alternative (password from the environment, never in code):
#   SIEM_NEW_USER_PASSWORD=<set-in-shell> \
#     .venv/bin/python -m siem_dashboard.cli create-user \
#       --username <name> --role Admin
# Local always-on launcher (waitress, never the Flask dev server):
SIEM_SECRET_KEY=<set-in-shell> .venv/bin/python scripts/run_dashboard.py
```

Alternatively bootstrap the first Admin from `SIEM_ADMIN_USERNAME` /
`SIEM_ADMIN_PASSWORD` environment variables on first start (only when no
users exist yet).

Useful env vars: `SIEM_DB_PATH`, `SIEM_HOST` (default `127.0.0.1`; anything
else logs a loud warning), `SIEM_PORT`, `SIEM_COOKIE_SECURE=1` behind HTTPS,
`SIEM_TRUSTED_PROXIES` (comma-separated), `SIEM_INGEST_RATE_PER_MIN`,
`SIEM_MODEL_PATH`, `SIEM_AI_MODEL_PATH`, `SIEM_RETENTION_DAYS` (0 = keep everything).

Operations (SIEM side only):

```bash
.venv/bin/python -m siem_dashboard.cli purge --retention-days 90
.venv/bin/python -m siem_dashboard.cli backup --to backups/siem.db
.venv/bin/python -m siem_dashboard.cli restore --from backups/siem.db --overwrite
```

Retention deletes old events/incidents, never audit-log rows. Restore
verifies integrity and refuses to overwrite unless `--overwrite` is given
(stop the app first).

Try the ingest contract with synthetic fixtures (after creating a target in
the dashboard as Admin):

```bash
SIEM_API_KEY=<from-secret-manager> .venv/bin/python scripts/mock_sender.py
SIEM_API_KEY=<from-secret-manager> .venv/bin/python scripts/mock_owasp_sender.py --flood 320
SIEM_API_KEY=<from-secret-manager> .venv/bin/python scripts/mock_services_sender.py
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

To keep the dashboard running always (Docker on a small VPS/EC2,
Windows Scheduled Task, or systemd — gunicorn/waitress, never the Flask
dev server, port 5000 never public), see `docs/ALWAYS_ON.md`.

For API access from the monitored website/connector (target key,
signed ingest, `scripts/api_client.py`, persistent-spool template
`scripts/website_connector.py`), see `docs/API_ACCESS.md`. For the full
server-to-real-website sequence in Arabic, see
`docs/DEPLOYMENT_CHECKLIST_AR.md`. There is no Flask lab/demo site in
this repo; `LAB_MODE` is a dashboard-only university mode, OFF by
default, and `mock_*.py` synthetic senders are excluded from Docker.
See `docs/AI_ANOMALY.md` for the Isolation Forest AI detector,
`docs/PARTB_INTEGRATION.md` for the Part B service adapters,
per-service owner enablement and hardening checklists,
`docs/OWASP_COVERAGE.md` for the OWASP Top 10 mapping and exact
thresholds, `docs/PART1_COMPLIANCE.md` for the phase-by-phase Part 1 audit
(Done/Partial/Missing with evidence) and `docs/IMPLEMENTATION_REPORT.md`
for the original build report. Note: the Arabic project guide is not in
this repo, so it is not updated here.
