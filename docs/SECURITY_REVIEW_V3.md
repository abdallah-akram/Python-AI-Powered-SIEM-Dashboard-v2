# Security review — v3 (Phases 1-10)

> **Historical document — superseded by v4.** Kept as an audit
> trail; counts, page lists and behaviour described here are as of
> the version named in the title, not current. For current state
> see `README.md`, `docs/PLAN_V4.md` and `docs/DECISIONS.md`.

Review of every route and table added or changed by the v3
build, the authorization policy on each, what data can leave
the system, and the residual risks an operator still owns.
Generated route/table inventories below are taken from
`scope.ROUTE_POLICIES` and `db.EXPECTED_TABLES` so they cannot
drift silently; a test fails when a route ships undeclared.

## Route inventory and authorization policy

Policy key: **roles** allowed; **scope** = `scoped` (data
filtered by assigned targets, 404 out of scope), `admin`
(Admin only, all targets), `self` (own account/session),
`public` (no target data), `api-key` (target API key + HMAC);
**CSRF** = token required on the state-changing request.
Sensitive Admin actions additionally need a fresh MFA
step-up when the actor has MFA enrolled (Phase 8).

| Endpoint | Roles | Scope | CSRF |
|---|---|---|---|
| `health` | public | public | no |
| `setup` | public | public | yes |
| `login` | public | public | yes |
| `logout` | Admin/Analyst/Viewer | self | yes |
| `account` | Admin/Analyst/Viewer | self | yes |
| `change_password` | Admin/Analyst/Viewer | self | no |
| `users` | Admin | admin | yes |
| `ingest` | api-key | api-key | no |
| `index` | Admin/Analyst/Viewer | scoped | no |
| `api_stats` | Admin/Analyst/Viewer | scoped | no |
| `incidents` | Admin/Analyst/Viewer | scoped | no |
| `events` | Admin/Analyst/Viewer | scoped | no |
| `incident_detail` | Admin/Analyst/Viewer | scoped | no |
| `triage` | Admin/Analyst | scoped | yes |
| `export_csv` | Admin/Analyst | scoped | no |
| `export_pdf` | Admin/Analyst | scoped | no |
| `targets` | Admin/Analyst/Viewer | scoped | no |
| `create_target` | Admin | admin | yes |
| `rotate_target` | Admin | admin | yes |
| `revoke_target` | Admin | admin | yes |
| `audit_log` | Admin | admin | no |
| `health_detail` | Admin/Analyst/Viewer | scoped | no |
| `stream` | Admin/Analyst/Viewer | scoped | no |
| `training_page` | Admin | admin | no |
| `training_ai` | Admin | admin | yes |
| `training_statistical` | Admin | admin | yes |
| `rules_page` | Admin | admin | no |
| `rule_promote` | Admin | admin | yes |
| `rule_demote` | Admin | admin | yes |
| `notifications_page` | Admin/Analyst/Viewer | scoped | no |
| `notification_channel_create` | Admin/Analyst | scoped | yes |
| `notification_channel_test` | Admin/Analyst | scoped | yes |
| `notification_channel_toggle` | Admin/Analyst | scoped | yes |
| `notification_channel_delete` | Admin/Analyst | scoped | yes |
| `enrichment_page` | Admin | admin | no |
| `enrichment_allowlist_create` | Admin | admin | yes |
| `enrichment_allowlist_delete` | Admin | admin | yes |
| `incident_reputation_refresh` | Admin/Analyst | scoped | yes |
| `entity_user` | Admin/Analyst/Viewer | scoped | no |
| `entity_ip` | Admin/Analyst/Viewer | scoped | no |
| `entity_service` | Admin/Analyst/Viewer | scoped | no |
| `saved_search_create` | Admin/Analyst | scoped | yes |
| `saved_search_edit` | Admin/Analyst | scoped | yes |
| `saved_search_delete` | Admin/Analyst | scoped | yes |
| `saved_search_run` | Admin/Analyst/Viewer | scoped | no |
| `incident_note_create` | Admin/Analyst | scoped | yes |
| `incident_assign` | Admin/Analyst | scoped | yes |
| `incident_priority` | Admin/Analyst | scoped | yes |
| `incident_link_create` | Admin/Analyst | scoped | yes |
| `incident_link_delete` | Admin/Analyst | scoped | yes |
| `incident_export_json` | Admin/Analyst | scoped | no |
| `incident_export_pdf` | Admin/Analyst | scoped | no |
| `assets_page` | Admin/Analyst/Viewer | scoped | no |
| `asset_update` | Admin | admin | yes |
| `maintenance_create` | Admin | admin | yes |
| `maintenance_delete` | Admin | admin | yes |
| `mfa_page` | Admin/Analyst/Viewer | self | no |
| `mfa_enroll_page` | public | self | no |
| `mfa_enroll_start` | Admin/Analyst/Viewer | self | yes |
| `mfa_enroll_confirm` | Admin/Analyst/Viewer | self | yes |
| `mfa_challenge` | public | self | yes |
| `mfa_stepup` | Admin/Analyst/Viewer | self | yes |
| `mfa_disable` | Admin/Analyst/Viewer | self | yes |
| `mfa_recovery_regenerate` | Admin/Analyst/Viewer | self | yes |
| `status_page` | Admin | admin | no |
| `api_status` | Admin | admin | no |
| `honeytokens_page` | Admin | admin | no |
| `honeytoken_create` | Admin | admin | yes |
| `honeytoken_toggle` | Admin | admin | yes |
| `honeytoken_delete` | Admin | admin | yes |
| `selftest_page` | Admin | admin | no |
| `selftest_run` | Admin | admin | yes |
| `notification_channel_selftest` | Admin | admin | yes |
| `digest_page` | Admin/Analyst/Viewer | scoped | no |
| `digest_pdf` | Admin/Analyst/Viewer | scoped | no |
| `digest_send` | Admin/Analyst/Viewer | scoped | yes |
| `lab` | Admin | admin | no |
| `lab_page_action` | Admin | admin | yes |
| `lab_action` | Admin | admin | yes |

Only two routes are reachable without a dashboard session:
`GET /health` (minimal ok/degraded, no data) and
`POST /api/v2/ingest` (per-target API key, HMAC signature,
anti-replay window, per-key rate limit, 64 KB cap). The MFA
pending pages require a password-proven pending session and
grant no authenticated access. Setup closes once a user
exists. There is no chat/webhook ack route (Phase 10g
skipped, DECISIONS #47) and no automatic blocking anywhere.

## Table inventory (v3 additions and sensitive columns)

All migrations are additive (new tables/columns/indexes/
triggers) inside the pre-migration rotated backup; existing
users, targets, API keys, events, incidents and audit rows
survive (migration tests per phase + a final populated-DB
test in Phase 10).

| Table | Contents / sensitivity |
|---|---|
| `assets` | confirmed/unconfirmed services, criticality, daily budget |
| `audit_chain_state` | single-row chain head; serializes audit writers |
| `audit_checkpoints` | daily head hash + HMAC signature or unsigned hash |
| `audit_log` | append-only; prev_hash/row_hash hash chain (Phase 10) |
| `counters` | global ingest counters (Admin-only visibility) |
| `digest_runs` | weekly digest per user/week dedup record |
| `events` | redacted telemetry; usage numbers/kind; hashed decoy key; geo fields |
| `geo_allowlist` | Admin geo-rule suppressions with expiry |
| `honeytokens` | decoy paths; decoy keys as SHA-256 hashes only |
| `incident_events` | incident-evidence links |
| `incident_links` | manual incident links |
| `incident_notes` | append-only case notes (triggers) |
| `incidents` | case fields, evidence snapshot, creating rule_id |
| `ip_enrichment` | local geo/ASN cache (public IPs only) |
| `ip_reputation` | reputation verdict cache |
| `lab_runs` | lab action metadata (synthetic) |
| `maintenance_windows` | silence suppression windows |
| `mfa_attempts` | MFA failure budget (no code material) |
| `mfa_recovery_codes` | salted hashes of single-use recovery codes |
| `notification_channels` | Fernet-encrypted channel secrets; owner; selftest flags |
| `notification_log` | delivery attempts, secret-free reasons |
| `notification_outbox` | transactional outbox; summary+link payloads only |
| `ops_state` | operational timestamps/labels (no secrets) |
| `reputation_budget` | external lookup daily budget counter |
| `reputation_list_entries` | downloaded blocklist ranges |
| `reputation_sources` | list refresh bookkeeping (URL hash only) |
| `risk_events` | entity risk points ledger (real + shadow) |
| `rule_hits` | shadow hits (what monitor rules would have raised) |
| `rule_modes` | monitor/enforce mode + promotion record |
| `saved_searches` | validated filter JSON; sharing within scope |
| `selftest_runs` | pipeline self-test history (synthetic) |
| `targets` | API key salt+hash only; is_selftest marks the internal target |
| `training_runs` | model training metadata (window/counts/threshold) |
| `triage_history` | disposition history |
| `user_mfa` | Fernet-encrypted TOTP secret; replay counter |
| `user_targets` | per-user target assignments (scoping) |
| `users` | password hashes, role, disabled, session_version |
| `worker_leases` | single-worker leases |

## Data leaving the system

- **Notifications** (opt-in channels): short English summary +
  deep link only — severity, target name, title, risk, MITRE.
  Never evidence, usernames, IPs, entity keys or secrets. Weekly
  digest text follows the same rule (entity keys only in the
  authenticated PDF). Webhook delivery is SSRF-guarded (https,
  public addresses pinned at send time, redirects re-validated);
  the chat kind talks only to its fixed Bot API host; SMTP is the
  operator's own relay. Channel secrets are Fernet-encrypted at
  rest, masked in UI, scrubbed from errors/logs/audit.
- **External IP reputation** (opt-in, default off): only the actor
  IP, only after an incident-creating ingest commits or on analyst
  refresh, never private/reserved IPs, timeout capped at 3s, hard
  daily budget. Local blocklists and local geo databases send
  nothing per event.
- **Geo database / list downloads** (operator-run CLI): credentials
  from environment only, never stored or logged; only a hash of
  each list URL is stored.
- **Off-box backup upload** (opt-in): the backup file (optionally
  Fernet-encrypted under a separate key) to operator-configured
  S3-compatible storage with a least-privilege identity.
- **Exports** (CSV/PDF/JSON, scoped + audited): redacted,
  formula-injection-safe; self-test data excluded.
- Nothing else phones home: no external LLM, no telemetry, no
  automatic blocking/containment, no chat ack webhook.

## Secrets handling

Target API keys and the self-test key: salted hashes only,
plaintext shown once (target) or never (self-test rotation).
Decoy honeytoken keys: SHA-256 hashes only. Channel secrets and
TOTP secrets: Fernet ciphertext under `SIEM_ENCRYPTION_KEY`,
saving/enrolment refused without it. Recovery codes: salted
hashes, shown once. Backup encryption: separate key, off-server.
Audit checkpoint signing: `SIEM_AUDIT_CHECKPOINT_KEY` from the
environment only. The server `.env` is created manually by the
operator; no example env file is committed. Secrets never appear
in audit details, notification payloads, logs or exports (error
paths scrub them; tests assert masking).

## Residual risks (operator-owned)

- **Single instance / SQLite**: exactly one dashboard per
  database; synchronous ingest is right-sized for a few monitored
  properties, not a cluster. A flood beyond the per-key rate
  limit drops with counters, it does not queue.
- **Connector trust**: `source_ip`, usage/cost numbers and event
  content are only as honest as the HMAC-authenticated connector.
  A leaked target key can forge events (including cost numbers
  and decoy touches) until rotated; honeytokens detect leaked
  *decoy* material, not a leaked real key.
- **Audit chain limits**: tamper-evidence, not tamper-proofing.
  Rewriting the whole DB and recomputing the chain is detectable
  only against signed checkpoints kept off-box. Unsigned
  checkpoints (no key set) prove much less. Pre-chain rows are
  unverifiable by construction.
- **Identity quality**: shared IPs/NAT aggregate many people in
  risk scores, entity pages and cost-actor rules; geo/hosting
  flags are approximate heuristics, not location proof.
- **MFA**: TOTP only, no hardware keys, no QR; a real-time
  phishing relay can still pass codes. Losing
  `SIEM_ENCRYPTION_KEY` strands channel/TOTP secrets (recovery
  codes still work).
- **Backups**: local rotation is on the same volume; disaster
  recovery needs the off-box copy plus a verified restore drill.
  Encrypted backups load fully into memory.
- **Monitor-mode window**: new rules (geo, silence, cost) do not
  alert until an Admin promotes them after reviewing shadow
  hits; forgetting promotion is a coverage gap the Rules page
  makes visible. The web honeytoken is the documented exception
  (enforce by design, zero false positives).
- **Digest/self-test schedules** are off by default; enabling
  them sends real messages to configured channels.
- **Not verified against live external services** in this build:
  real channel delivery, geo database download, reputation
  provider and off-box upload each need one manual operator test
  with real credentials on the deployment (fake transports only
  in tests, by design).
