# Part 1 compliance — dashboard + SIEM side only

> Historical audit record (Part 1 through v3), kept for evidence.
> Test counts and behaviour below are as of the phase named; the
> current release is v4 (428 tests, schema v14 — see `README.md`
> and `docs/PLAN_V4.md`). Rows that stated now-wrong current
> instructions have been corrected in place and marked.

Scope honoured throughout: **no Flask lab site, no real-website
connector/shipper/plugin, no real database audit connection, no
hosting/domain/deployment, no automatic blocking.** Part B stays
deferred until the website owner confirms site type and access; nothing
here guesses it. The Flask/lab-site part will be adapted to the other
website later, with the owner.

Status key: **Done** = implemented and tested · **Partial** = present
with an honest limit · **Missing** = not present.

## Phase 0 — audit

| Requirement | Status | Evidence |
|---|---|---|
| Routes reachable without login listed | Done | Only `GET /health` (data-free) and `POST /api/v2/ingest` (API key + HMAC). Everything else: `login_required`/`role_required` in `siem_dashboard/app.py`; test `test_unauthenticated_rejected`, `test_sse_auth_and_snapshot`, `test_stats_endpoint_auth_and_shape` |
| Bind address / `auth_enabled` | Done | Default `127.0.0.1`; non-localhost bind logs a loud warning (`main()`). There is no auth-disable flag at all in this repo, so auth cannot be switched off by config |
| Dangerous UI actions | Done | Target create/rotate/revoke, audit log, lab actions are Admin-only server-side; triage/export Admin+Analyst; no `log_path`, no trust flags anywhere in the target form or handler |
| Ingest routes / payload trust | Done | Single ingest route, no legacy route; payload `target_id` ignored (target comes from the key); actor `source_ip` accepted only after IPv4/IPv6 validation from the HMAC-authenticated connector, with the ingest connection address kept separately as `ingest_ip` (corrected in v4 docs — the original row said `source_ip` was ignored); XFF on the ingest connection honoured only from `SIEM_TRUSTED_PROXIES` (test) |
| Redactor gaps | Done | `redactor.py` + `test_redactor_formats` (JSON, kv, JWT, Bearer/Basic, URL credentials, cookies, session ids) |
| Size limits, CSV injection, model integrity, .gitignore | Done | 64 KB cap → 413 (test); CSV formula neutralisation (test); model artifact integrity verified, tamper refused (test; since the v4 pre-push audit the AI artifact is HMAC-SHA256 signed and unsigned legacy artifacts are refused when a signing key is configured); `.gitignore` covers `.env`, logs, DBs, models, backups, exports |

## Phase 1 — authentication and roles

| Requirement | Status | Evidence |
|---|---|---|
| Login on every page/API/SSE | Done | Decorators on all routes; SSE test |
| Admin/Analyst/Viewer server-side | Done | `role_required`; role tests incl. Viewer triage/export 403, Analyst targets/audit 403 |
| Hashed passwords, secure cookies, timeout, CSRF, rate limit | Done | Werkzeug hashing, HttpOnly + SameSite=Lax (+Secure via `SIEM_COOKIE_SECURE`), 8 h session, CSRF on state-changing POSTs (test), login rate limit → 429 (test) |
| First Admin via CLI/env, no default password | Done | `cli create-user` (password from env), optional `SIEM_ADMIN_*` bootstrap only when zero users; password change flow |
| Bind 127.0.0.1 default | Done | `main()` + warning |
| Security headers, no secrets in JS | Done | CSP `default-src 'self'`, nosniff, referrer, frame denial in `_headers`; `dashboard.js` holds no keys |

## Phase 2 — lab mode separation

| Requirement | Status | Evidence |
|---|---|---|
| LAB_MODE default OFF, lab routes 404, Admin-only when ON | Done | `lab_only`; tests both ways |
| Historical metrics labelled synthetic | Done | Lab page warning (recall 72.90% / ROC-AUC 0.9331 labelled synthetic-sample, never live) |
| Retrain real, poison warning, who/when/window recorded | Done | `anomaly.py` stdlib statistical baseline (user/IP/type/hour counts); retrain requires explicit poison-warning confirmation (400 without it, test); audit + `lab_runs` record actor, time, window, event count, hash prefix |
| Evaluate real, honest method label | Done | Flags rare-feature events with reasons, method `statistical`, stored + shown on lab page (test) |

## Phase 3 — targets and ingest hardening

| Requirement | Status | Evidence |
|---|---|---|
| Admin-only targets, no log_path/trust flags | Done | Handler ignores/never accepts them; no such fields |
| Per-target key shown once, salted hash, rotate/revoke, last-used, rate limit | Done | `_new_key`, targets page, `INGEST_RATE_PER_MIN` |
| No legacy ingest; key = identity; source IP from connection | Done | Tests for payload spoofing and XFF |
| Contract v2: HMAC, anti-replay, idempotent event_id, size/field limits, counters, mock sender | Done | Ingest handler + `scripts/mock_sender.py`; tests for wrong HMAC, stale timestamp, duplicate, 413. Bounded queue: **Partial** — synchronous ingest with per-key rate limit and dropped/parse counters instead of an async queue; acceptable at this scale, revisit before production volume |
| Redactor + no raw SQL | Done | Secret keys stripped incl. `raw_sql`/`sql`/`query_text`; DB events store fingerprint/table/rows/duration only |

## Phase 4 — analyst dashboard

| Requirement | Status | Evidence |
|---|---|---|
| Per-target health: last event, lag, events/min, counters, skew warning, Connected/LOST/NO_LOG_SOURCE | Done | `_target_health` computes ingest lag (received − event time) and clock-skew warning > 300 s (test); honest NO_LOG_SOURCE state |
| Search/filter events + incidents, server-side, paginated | Done | `/incidents` (user/IP/severity/target/q) and `/events` (user/IP/type/target/since/until), both paginated (test) |
| Incident detail timeline/evidence/method/MITRE/explained risk/AR-EN story/triage history | Done | `incident_detail.html`; explanation via `llm_guardrails.explain` |
| DB incident readiness on synthetic fixtures | Done | Schema fields + rules: failed DB login, GRANT/REVOKE, DROP/ALTER, bulk export, injection pattern, honeytoken; login-to-database story correlation; fixtures labelled synthetic |
| Analyst audit log, Admin-only, append-only | Done | Audit entries for login/logout/password/targets/triage/export/lab/retention; SQLite triggers block UPDATE/DELETE (test) |
| CSV + PDF export, formula-safe, redacted | Done | CSV neutralisation test; stdlib PDF export, role-gated (test) |
| Honest empty states, SSE disconnect state, mobile | Done | Empty-state copy throughout; SSE snapshot/update/heartbeat with visible "stream disconnected · polling fallback" in `dashboard.js`; responsive CSS |

## Phase 5 — model, LLM, data safety

| Requirement | Status | Evidence |
|---|---|---|
| Model integrity, fail closed, version/window/features recorded | Done | JSON artifact + SHA-256 over canonical payload; tamper → `ModelIntegrityError`, evaluate 409 (tests); metadata on lab page. No joblib/sklearn dependency |
| LLM guardrails, no external call | Done | `llm_guardrails.py`: UNTRUSTED TELEMETRY delimiting, sanitisation, injection-phrase removal, severity floor from facts, output validation, deterministic AR/EN offline fallback (injection fixture test). No external LLM API is called; no secrets/raw logs leave the process |
| .gitignore, secrets in history | Done / Partial | `.gitignore` audited and extended. This fresh repo's history contains only synthetic test passwords (labelled as such); no real secret found. History was not rewritten |
| Retention enforced + backup/restore tested | Done | `ops.purge_expired` + `cli purge` (audit log never purged); `cli backup/restore` via SQLite online backup with integrity check, tested on synthetic DB |
| Input limits, parameterized SQL, no subprocess/eval | Done | Field limits + body cap; parameterized queries throughout; no subprocess/eval in the package |

## Phase 6 — tests and documentation

| Requirement | Status | Evidence |
|---|---|---|
| Existing tests green + new coverage | Done | Full suite: see README test count (342 after Phase 10 at the time; 428 in v4); `tests/test_part1.py` adds anomaly/tamper, guardrails/injection, SSE auth, events search, lab retrain/evaluate, PDF + role gate, append-only audit, lag/skew, retention, backup/restore |
| README + Part B deferred section | Done | README updated; Part B section retained |
| Arabic guide update | Superseded | Historical row: the application and documentation are English-only since v4 Phase 2 and the former Arabic guides were deleted (git history preserves them). No Arabic guide is maintained. |
| No production claim beyond tested | Done | This document; Flask dev server, synchronous ingest, SQLite, and no load test remain explicit limits |

## Remaining honest gaps

- Synchronous ingest (no async bounded queue); Python-side statistics
  over fetched rows. Fine at lab/demo scale, needs SQL aggregation,
  indexes and a queue before production volume.
- Statistical detector is a rarity baseline, not Isolation Forest/ML;
  Sigma engine and GeoIP from the original project are not ported and
  not claimed. (Update: an OWASP + flood detection pack was added
  after Part 1 — see `docs/OWASP_COVERAGE.md`; it detects attacks
  from logs, it is not vulnerability scanning.)
- No external LLM call by design in Part 1; guardrails are ready for one.
- No user-management UI (CLI/env only), no MTTR (no closed-at timestamp),
  auto-refresh updates headline numbers; charts refresh on reload.
- Deployment (WSGI, HTTPS, firewall, hosting) is Part B, deferred.

## v3 Phases 1-10 — status update

The Part 1 gaps listed below were closed by the v3 build; this
section supersedes the "Remaining honest gaps" where they
conflict. Evidence: `docs/PLAN_V3.md` progress log per phase,
`docs/DECISIONS.md`, `docs/SECURITY_REVIEW_V3.md`, full test
suite (342 tests at the time; 428 in v4).

| Capability | Status | Evidence |
|---|---|---|
| Production AI/statistical training + monitor-mode rules | Done | Phase 1; training guardrails, shadow hits, Admin promotion |
| Per-user target scoping | Done | Phase 2; `scope.py`, route-policy registry test, `docs/DECISIONS.md` #12-14 |
| Notifications + escalation + outbox | Done | Phase 3; encrypted secrets, SSRF guard, ack-SLA |
| Geo/ASN enrichment, impossible travel, reputation | Done (opt-in external) | Phase 4; local-first fail-open, budget-capped provider |
| Entity risk scoring (RBA-lite) | Done | Phase 5; decayed points, shadow points, leaderboard |
| Entity pages, pivoting, saved searches, query syntax | Done | Phase 6; no existence oracle, allowlisted syntax |
| Cases/SLA/assets/silence | Done | Phase 7; append-only notes, breach notify, maintenance |
| TOTP MFA + step-up | Done | Phase 8; recovery codes, replay guard, break-glass CLI |
| Scheduled backups/verify/status/retention/shutdown | Done | Phase 9; rotation, encryption, off-box fake-transport tested |
| Cost-abuse, self-test, rule quality, audit chain, honeytokens, digest | Done | Phase 10; `docs/DIFFERENTIATORS.md` |
| Chat ack button (10g) | Missing by design | Skipped: would move triage outside session/MFA/CSRF (DECISIONS #47) |
| Sigma engine / external LLM / automatic blocking | Missing by design | Not claimed; deterministic rules + local model only |
| Multi-node / async queue | Partial | Synchronous ingest + SQLite, one instance per database (documented limit) |
| Real external service verification | Partial | Fake transports/fixtures only in this build; operator manual test per service still required |
