# Implementation report — Dashboard v2 (Part A)

> **Historical document — superseded by v4.** Kept as an audit
> trail; counts, page lists and behaviour described here are as of
> the version named in the title, not current. For current state
> see `README.md`, `docs/PLAN_V4.md` and `docs/DECISIONS.md`.

Built 2026-12-16 as a brand-new repository, separate from the original
`Python-AI-Powered-SIEM` (which was not modified). Fresh code written for
this repo; the original dashboard's structure (Live Real-Time SOC, Unified
Live Incidents, Historical Academic Lab, AI Story & Triage, + Add Website)
was used as a reference for shape only. Another agent will review this work;
claims below are limited to what the tests actually prove.

## Built

| Area | What exists |
|---|---|
| Auth | Login required for all pages/APIs/SSE; only API-key ingest + `/health` public. Admin/Analyst/Viewer enforced server-side. Werkzeug password hashing, HttpOnly/SameSite session cookies (Secure via env), 8h session, CSRF on state-changing requests, login rate limit (5 / 5 min per IP+username → 429), password change, security headers (CSP, nosniff, frame deny, referrer). First Admin via CLI/env, no default password. Default bind `127.0.0.1`, loud warning otherwise. |
| LAB_MODE | Env flag, default OFF. `/lab` and `/api/lab/<action>` return 404 when OFF, Admin-only when ON, lab tab hidden when OFF. Historical metrics labelled synthetic-sample. Lab actions are stubs that audit-log and warn about baseline poisoning; they do not run batch/ML pipelines. |
| Targets | Admin-only create/rotate/revoke. API key `keyid.secret` shown once, stored salted-SHA256 hash, last-used tracked, per-key rate limit. No log-path field, no trust flags anywhere in the new code. |
| Ingest | `POST /api/v2/ingest`: X-API-Key + X-Timestamp + HMAC-SHA256 signature, 5-minute anti-replay, `event_id` idempotency (duplicate → 200 `duplicate`), 64 KB cap → 413, field limits → 400, unknown event types rejected, payload `target_id`/`source_ip` ignored, X-Forwarded-For only from configured trusted proxies, `dropped_events`/`parse_errors`/`ingested_events` counters. |
| Redactor | JSON/kv secrets, JWT, Bearer/Basic (incl. `Authorization: Bearer …`), URL credentials, Cookie header, session IDs. Secret-bearing payload keys redacted recursively; `raw_sql`/`sql` keys never stored as-is. |
| Storage | SQLite (WAL), parameterized SQL only: users, targets, events, incidents, incident_events, triage_history, audit_log (append-only by design), counters. |
| Detection | Rule-based: brute-force burst (≥5 failed, no success), login-story correlation (≥3 failed + success + privilege change/data export → one critical incident linking all events), DB fixture rules (failed DB login, GRANT, REVOKE, DROP, ALTER, bulk export ≥1000 rows, injection pattern, honeytoken table/event). Explained risk (reasons list), MITRE labels, method label, dedup per target/user/day. Deterministic EN/AR explanation with severity-floor guardrail text. No automatic blocking. |
| Dashboard UI | Dark SOC identity, login page, Live KPIs + per-target health (Connected/LOST/NO_LOG_SOURCE, last event, events/min, dropped/parse), live events table, Unified Incidents with user/IP/severity/target filters + server-side pagination, incident detail (timeline, redacted evidence, AI Story EN/AR, triage + history), Admin targets page, Admin audit log, CSV export with formula-injection neutralisation, honest empty states, responsive CSS. |
| Docs | README (run prod vs LAB_MODE, first Admin, roles, ingest contract, Part B deferred), SECURITY.md, this report, `scripts/mock_sender.py` (synthetic fixtures). |

## Tests — exact command and result

```
.venv/bin/python -m unittest discover -s tests -v
Ran 14 tests in ~9.8s — OK (14 passed, 0 failed)
```

Covered: unauthenticated page/API/SSE rejected (302/401, `/health` 200);
Viewer cannot triage/create targets/export; Analyst cannot manage
targets/audit log; login rate limit → 429; CSRF required; LAB_MODE off →
404, on → Admin-only; ingest no-key 401, wrong HMAC 401, stale timestamp
400, duplicate event_id idempotent, payload target_id/source_ip ignored,
spoofed X-Forwarded-For ignored, oversized body 413; login-story fixture →
one incident labelled synthetic; honeytoken DB fixture → incident; triage
save + CSV formula neutralisation (`'=cmd|calc`); redactor catches JSON,
kv, JWT, Bearer, URL-credential, Cookie, and session-id synthetic secrets.

Smoke run (real server, synthetic DB): `GET /health` → `{"status":"ok"}`,
unauthenticated `GET /` → 302 to login, `GET /login` → 200, bound to
127.0.0.1. Flask dev server warning noted — production needs a WSGI server
behind HTTPS (Part B / deployment, deferred).

Environment: Python 3.12.3, Flask 3.1.3 in repo-local `.venv`
(gitignored). Only dependency is Flask; storage/crypto are stdlib
(sqlite3/hashlib/hmac) + Werkzeug hashing.

## Not done / trimmed (honest list)

- **Part B entirely deferred**: no real-website connector/shipper/plugin,
  no real DB audit connection (fixtures only), no hosting/domain/HTTPS,
  no ground-truth verification on a real site.
- No ML/Isolation Forest, Sigma engine, DDoS detector, GeoIP, or LLM call
  in this repo — detection here is deterministic rules + correlation, and
  the explanation is a deterministic template with guardrail wording.
  Porting the original ML/Sigma/DDoS layers is future work, not claimed.
- Lab batch/retrain/evaluate/test actions are audited stubs, not pipelines.
- SSE stream sends a snapshot + heartbeat; it is not a full live push feed.
- Retention is documented in SECURITY.md, not enforced by a job yet.
- No PDF export (CSV only). No user-management UI (CLI/env creation only).
- Not production-deployed and not load-tested; do not expose beyond
  localhost without HTTPS + WSGI server + firewall.

## Part 1 completion update (2026-12-16, local, not yet uploaded)

The earlier "not done" items above were closed on the SIEM side:
statistical baseline detector with hash-verified artifact and real
retrain/evaluate (lab, Admin-only, poison warning, audited), LLM
guardrails module (no external call), authenticated SSE live stream,
events search/filter page, per-target ingest lag + clock-skew warning,
PDF export, append-only audit log triggers, enforced retention purge,
and tested backup/restore CLI. Full phase-by-phase evidence:
`docs/PART1_COMPLIANCE.md`. Still not claimed: ML/Isolation Forest,
Sigma, DDoS, GeoIP, async ingest queue, production deployment (Part B).
