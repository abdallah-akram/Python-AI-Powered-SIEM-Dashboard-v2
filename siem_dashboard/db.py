"""SQLite storage. Parameterized SQL only; no string-built queries.

Persistence model: everything stateful (database, models, backups)
lives under ONE data directory so a single persistent volume mount
survives redeploys. Resolution order for the database location:

  1. explicit config DB_PATH / DATA_DIR (tests, embedding)
  2. SIEM_DB_PATH environment variable (backwards compatible)
  3. SIEM_DATA_DIR environment variable (database inside it)
  4. ./data/siem_dashboard.db for local runs (a legacy
     ./siem_dashboard.db from before the data directory existed is
     still used if present, so existing local installs keep working)

In Docker the data directory is /data; the hosting platform must
attach a persistent volume there or every redeploy starts empty.
See docs/OPERATIONS.md.
"""
import hashlib
import os
import time as _time
import sqlite3
from datetime import datetime, timezone

DB_FILENAME = 'siem_dashboard.db'
EXPECTED_TABLES = {
    'users', 'targets', 'events', 'incidents', 'incident_events',
    'triage_history', 'audit_log', 'counters', 'lab_runs',
    # v3 Phase 1: shadow/monitor rule mode + production training.
    'rule_modes', 'rule_hits', 'training_runs',
    # v3 Phase 2: per-user target assignments (scoping).
    'user_targets',
    # v3 Phase 3: notification channels/outbox/log + worker lease.
    'notification_channels', 'notification_outbox',
    'notification_log', 'worker_leases',
    # v3 Phase 4: geo/ASN enrichment cache, reputation, allowlist.
    'ip_enrichment', 'ip_reputation', 'reputation_list_entries',
    'reputation_sources', 'reputation_budget', 'geo_allowlist',
    # v3 Phase 5: entity risk scoring points ledger.
    'risk_events',
    # v3 Phase 6: saved searches (entity pages/search).
    'saved_searches',
    # v3 Phase 7: case notes/links, assets, maintenance windows.
    'incident_notes', 'incident_links', 'assets',
    'maintenance_windows',
    # v3 Phase 8: TOTP MFA enrolment, recovery codes, attempts.
    'user_mfa', 'mfa_recovery_codes', 'mfa_attempts',
    # v3 Phase 9: operational state (last backup/verify/retention).
    'ops_state',
    # v3 Phase 10: audit chain state/checkpoints, web honeytokens,
    # pipeline self-test history, weekly digest history.
    'audit_chain_state', 'audit_checkpoints', 'honeytokens',
    'selftest_runs', 'digest_runs',
    # v4 Phase 4: per-reason ingest data-quality counters.
    'ingest_quality_counters',
    # v4 Phase 5: shared rate limits + durable detection queue.
    'rate_limit_counters', 'detection_queue',
}
# Schema version stamped into PRAGMA user_version by init_db
# (Phase 9). Existing databases carry 0 (never stamped); stamping
# one is a migration and happens inside the pre-migration backup.
# A database stamped higher (newer release) is never downgraded.
SCHEMA_VERSION = 14
# Secondary indexes added by later phases. A database missing any
# of these counts as needing migration, so index creation happens
# inside the same pre-migration rotated backup as table/column
# changes (Phase 6 requirement).
EXPECTED_INDEXES = {
    'idx_events_username_received', 'idx_events_source_ip_received',
    'idx_events_service_received', 'idx_events_target_received',
    'idx_incidents_target_first', 'idx_incidents_username_first',
    'idx_incidents_source_ip_first', 'idx_incidents_service_first',
    'idx_saved_searches_owner', 'idx_saved_searches_shared',
    # v3 Phase 7 case/asset indexes.
    'idx_incident_notes_incident', 'idx_assets_target',
    'idx_maintenance_target', 'idx_incidents_assignee',
    'idx_incidents_asset',
    # v3 Phase 8 MFA indexes.
    'idx_mfa_recovery_user', 'idx_mfa_attempts_user',
    'idx_mfa_attempts_ip',
    # v3 Phase 10 indexes.
    'idx_honeytokens_target', 'idx_selftest_runs_created',
    'idx_digest_runs_user',
    # v4 Phase 2 overview aggregation indexes: time-window scans
    # and disposition/severity counts must not full-scan.
    'idx_events_received_at', 'idx_events_type_received',
    'idx_incidents_first_seen',
    'idx_incidents_disposition_severity',
    # v4 Phase 3: lifecycle status counts + session/request
    # correlation lookups.
    'idx_incidents_status_severity', 'idx_events_session_received',
    'idx_events_request_received',
    # v4 Phase 4: data-quality counter lookups by kind/target.
    'idx_ingest_quality_kind', 'idx_ingest_quality_target',
    # v4 Phase 5: rate-limit pruning, detection queue, keyset
    # pagination and remaining hot lookups.
    'idx_rate_limit_window', 'idx_detection_queue_status',
    'idx_events_received_id', 'idx_incidents_id_desc',
    'idx_events_target_type_received',
    'idx_events_target_ip_received',
    'idx_events_target_user_received',
    'idx_events_target_service_received',
    'idx_audit_log_created',
}
AUTO_BACKUP_PREFIX = 'pre-migration-'
AUTO_BACKUP_KEEP = 5

# Phase 10 columns inside the tables below (kept comment-free
# inside CREATE TABLE so SQLite DROP COLUMN in migration tests
# can rewrite the schema): targets.is_selftest (internal
# self-test target), events.usage_units/usage_unit_kind/
# cost_estimate/honeytoken_key_hash, incidents.rule_id,
# audit_log.prev_hash/row_hash, notification_channels.
# owner_user_id/selftest_enabled/is_selftest,
# assets.daily_budget_cost.
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, role TEXT NOT NULL
    CHECK(role IN ('Admin','Analyst','Viewer')),
  created_at TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0,
  session_version INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS targets(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, url TEXT DEFAULT '',
  key_id TEXT UNIQUE NOT NULL, key_salt TEXT NOT NULL, key_hash TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
  last_used_at TEXT,
  is_selftest INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, event_id TEXT UNIQUE NOT NULL,
  target_id INTEGER NOT NULL REFERENCES targets(id),
  ts TEXT NOT NULL, received_at TEXT NOT NULL,
  username TEXT DEFAULT '', source_ip TEXT DEFAULT '',
  ingest_ip TEXT DEFAULT '',
  event_type TEXT NOT NULL, outcome TEXT DEFAULT '', http_status INTEGER,
  db_user TEXT DEFAULT '', table_name TEXT DEFAULT '',
  rows_returned INTEGER, query_fingerprint TEXT DEFAULT '',
  duration_ms INTEGER, synthetic INTEGER NOT NULL DEFAULT 0,
  evidence TEXT DEFAULT '',
  http_method TEXT DEFAULT '', path TEXT DEFAULT '',
  path_template TEXT DEFAULT '', param_names TEXT DEFAULT '',
  ua_family TEXT DEFAULT '', referer_host TEXT DEFAULT '',
  bytes_out INTEGER, request_fingerprint TEXT DEFAULT '',
  web_category TEXT DEFAULT '', web_pattern TEXT DEFAULT '',
  web_confidence TEXT DEFAULT '', object_ref_hash TEXT DEFAULT '',
  service TEXT DEFAULT '', service_operation TEXT DEFAULT '',
  operation_type TEXT DEFAULT '', resource_name TEXT DEFAULT '',
  resource_hash TEXT DEFAULT '', metric_name TEXT DEFAULT '',
  metric_value REAL, amount_bucket TEXT DEFAULT '',
  operation_fingerprint TEXT DEFAULT '',
  geo_country TEXT DEFAULT '', geo_asn INTEGER,
  geo_asn_org TEXT DEFAULT '', geo_is_hosting INTEGER,
  geo_lat REAL, geo_lon REAL,
  usage_units REAL, usage_unit_kind TEXT DEFAULT '',
  cost_estimate REAL, honeytoken_key_hash TEXT DEFAULT '',
  session_id_hash TEXT DEFAULT '', request_id TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY, dedup_key TEXT UNIQUE NOT NULL,
  target_id INTEGER REFERENCES targets(id), title TEXT NOT NULL,
  severity TEXT NOT NULL, risk_score INTEGER NOT NULL, reasons TEXT NOT NULL,
  mitre TEXT DEFAULT '', method TEXT NOT NULL DEFAULT 'rule-based',
  username TEXT DEFAULT '', source_ip TEXT DEFAULT '',
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  disposition TEXT NOT NULL DEFAULT 'OPEN'
    CHECK(disposition IN ('OPEN','INVESTIGATING','CONTAINED','FALSE_POSITIVE')),
  synthetic INTEGER NOT NULL DEFAULT 0, category TEXT DEFAULT '',
  service TEXT DEFAULT '',
  -- v3 Phase 7 case fields (additive; see cases.py). Priority is
  -- derived from severity at creation and editable afterwards;
  -- SLA dues are frozen at creation.
  assignee_id INTEGER REFERENCES users(id),
  priority TEXT NOT NULL DEFAULT 'P3'
    CHECK(priority IN ('P1','P2','P3','P4')),
  first_evidence_at TEXT, detected_at TEXT, acked_at TEXT,
  contained_at TEXT, resolved_at TEXT,
  sla_ack_due TEXT, sla_resolve_due TEXT,
  reopened_count INTEGER NOT NULL DEFAULT 0,
  evidence_snapshot TEXT, asset_id INTEGER,
  rule_id TEXT DEFAULT '',
  -- v4 Phase 3 lifecycle (additive). status is authoritative;
  -- disposition above is a legacy mirror kept in sync for old
  -- filters/exports. resolution_* record the analyst verdict;
  -- closed_at is distinct from resolved_at.
  status TEXT NOT NULL DEFAULT 'NEW'
    CHECK(status IN ('NEW','ACKNOWLEDGED','INVESTIGATING',
                     'RESOLVED','CLOSED')),
  resolution_classification TEXT NOT NULL DEFAULT '',
  resolution_explanation TEXT NOT NULL DEFAULT '',
  closed_at TEXT, grouping_explanation TEXT NOT NULL DEFAULT '',
  owasp_state TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS incident_events(
  incident_id INTEGER NOT NULL REFERENCES incidents(id),
  event_id INTEGER NOT NULL REFERENCES events(id),
  PRIMARY KEY(incident_id, event_id));
CREATE TABLE IF NOT EXISTS triage_history(
  id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id),
  analyst TEXT NOT NULL, disposition TEXT NOT NULL, notes TEXT DEFAULT '',
  created_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT '',
  classification TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL,
  detail TEXT DEFAULT '', created_at TEXT NOT NULL,
  prev_hash TEXT, row_hash TEXT);
CREATE TABLE IF NOT EXISTS counters(
  name TEXT PRIMARY KEY, value INTEGER NOT NULL DEFAULT 0);
INSERT OR IGNORE INTO counters(name,value) VALUES
  ('dropped_events',0),('parse_errors',0),('ingested_events',0);
CREATE TABLE IF NOT EXISTS lab_runs(
  id INTEGER PRIMARY KEY, action TEXT NOT NULL, actor TEXT NOT NULL,
  detail TEXT DEFAULT '', created_at TEXT NOT NULL);
-- v3 Phase 1 (additive): shadow/monitor rule mode. A rule with no row
-- here uses its registered default (existing rules: enforce; rules
-- added later: monitor until an Admin promotes them).
CREATE TABLE IF NOT EXISTS rule_modes(
  rule_id TEXT PRIMARY KEY,
  mode TEXT NOT NULL CHECK(mode IN ('enforce','monitor')),
  since TEXT NOT NULL, promoted_by TEXT, promoted_at TEXT,
  disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1)),
  state_changed_by TEXT, state_changed_at TEXT);
-- What a monitor-mode rule would have raised: one row per deduped
-- story, hit_count/last_seen updated on repeats. No incident and no
-- notification is created from these rows.
CREATE TABLE IF NOT EXISTS rule_hits(
  id INTEGER PRIMARY KEY, rule_id TEXT NOT NULL,
  dedup_key TEXT UNIQUE NOT NULL,
  target_id INTEGER REFERENCES targets(id),
  entity TEXT DEFAULT '', event_id INTEGER REFERENCES events(id),
  explanation TEXT DEFAULT '',
  hit_count INTEGER NOT NULL DEFAULT 1,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_rule_hits_rule_last
  ON rule_hits(rule_id, last_seen);
-- v3 Phase 1 (additive): production model training metadata, one row
-- per successful training run (who/when/window/counts/threshold).
CREATE TABLE IF NOT EXISTS training_runs(
  id INTEGER PRIMARY KEY, method TEXT NOT NULL, actor TEXT NOT NULL,
  trained_at TEXT NOT NULL, window_days INTEGER NOT NULL,
  window_start TEXT, window_end TEXT,
  target_id INTEGER REFERENCES targets(id),
  events_considered INTEGER NOT NULL,
  events_excluded INTEGER NOT NULL,
  events_used INTEGER NOT NULL,
  features TEXT NOT NULL, threshold REAL,
  model_version TEXT DEFAULT '', artifact_sha256 TEXT DEFAULT '',
  origin TEXT NOT NULL DEFAULT 'production',
  contamination REAL, validation_json TEXT NOT NULL DEFAULT '{}');
-- v3 Phase 2 (additive): per-user target assignments. Admins see
-- every target implicitly and need no rows here; Analyst/Viewer
-- users see only assigned targets (none assigned = see nothing).
CREATE TABLE IF NOT EXISTS user_targets(
  user_id INTEGER NOT NULL REFERENCES users(id),
  target_id INTEGER NOT NULL REFERENCES targets(id),
  granted_by TEXT NOT NULL, granted_at TEXT NOT NULL,
  PRIMARY KEY(user_id, target_id));
CREATE INDEX IF NOT EXISTS idx_user_targets_target
  ON user_targets(target_id);
-- v3 Phase 3 (additive): notifications + escalation. Channel secrets
-- (bot token, webhook URL, mail password) live only inside
-- config_enc, Fernet-encrypted with SIEM_ENCRYPTION_KEY; they are
-- never stored, logged or returned in plain text. target_id NULL
-- means a global channel (Admin-managed, receives every target).
-- user_scope is 'global'/'target', optionally suffixed ':secondary'
-- for escalation-only channels, so routing never needs decryption.
CREATE TABLE IF NOT EXISTS notification_channels(
  id INTEGER PRIMARY KEY,
  target_id INTEGER REFERENCES targets(id),
  user_scope TEXT NOT NULL DEFAULT 'target',
  kind TEXT NOT NULL CHECK(kind IN ('telegram','webhook','email')),
  config_enc TEXT NOT NULL,
  min_severity TEXT NOT NULL DEFAULT 'high'
    CHECK(min_severity IN ('low','medium','high','critical')),
  quiet_hours TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL, created_at TEXT NOT NULL,
  owner_user_id INTEGER REFERENCES users(id),
  selftest_enabled INTEGER NOT NULL DEFAULT 0,
  is_selftest INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_notification_channels_target
  ON notification_channels(target_id, enabled);
-- Transactional outbox: a row is written in the SAME transaction as
-- the incident that triggered it, then delivered by the single
-- lease-guarded worker with retry/backoff. payload_json carries a
-- short summary + link only: never evidence, usernames, IPs or
-- secrets. dedup_key (incident+severity+kind+channel) is unique.
CREATE TABLE IF NOT EXISTS notification_outbox(
  id INTEGER PRIMARY KEY,
  channel_id INTEGER NOT NULL
    REFERENCES notification_channels(id) ON DELETE CASCADE,
  event_kind TEXT NOT NULL,
  dedup_key TEXT UNIQUE NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('pending','sent','dead','digest','digested')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT NOT NULL,
  last_error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL, sent_at TEXT);
CREATE INDEX IF NOT EXISTS idx_notification_outbox_due
  ON notification_outbox(status, next_attempt_at);
-- One row per delivery attempt (success or failure), no secrets.
-- channel_id is SET NULL on channel deletion so the delivery
-- history survives; kind is snapshotted for the same reason.
CREATE TABLE IF NOT EXISTS notification_log(
  id INTEGER PRIMARY KEY,
  outbox_id INTEGER REFERENCES notification_outbox(id)
    ON DELETE SET NULL,
  channel_id INTEGER REFERENCES notification_channels(id)
    ON DELETE SET NULL,
  kind TEXT NOT NULL DEFAULT '',
  event_kind TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL CHECK(status IN ('sent','failed','dead')),
  detail TEXT NOT NULL DEFAULT '',
  attempt INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_notification_log_channel
  ON notification_log(channel_id, created_at);
-- Lease for background workers: exactly one holder at a time, with
-- expiry, so a second server worker cannot double-run delivery.
CREATE TABLE IF NOT EXISTS worker_leases(
  name TEXT PRIMARY KEY, owner TEXT NOT NULL,
  expires_at TEXT NOT NULL, heartbeat_at TEXT NOT NULL);
-- v3 Phase 4 (additive): GeoIP/ASN enrichment + IP reputation.
-- ip_enrichment caches local MMDB lookups per public IP (private/
-- reserved addresses are never cached or looked up). latitude/
-- longitude are populated only in city precision
-- (SIEM_GEO_PRECISION=city); the default stores country only.
CREATE TABLE IF NOT EXISTS ip_enrichment(
  ip TEXT PRIMARY KEY, country_code TEXT NOT NULL DEFAULT '',
  asn INTEGER, asn_org TEXT NOT NULL DEFAULT '',
  is_hosting INTEGER, latitude REAL, longitude REAL,
  precision TEXT NOT NULL DEFAULT 'country',
  fetched_at TEXT NOT NULL, expires_at TEXT NOT NULL);
-- Reputation verdicts per IP + source ('local-list:<label>' or
-- 'external'). Positive verdicts live longer than negative ones.
CREATE TABLE IF NOT EXISTS ip_reputation(
  ip TEXT NOT NULL, source TEXT NOT NULL, score INTEGER,
  categories TEXT NOT NULL DEFAULT '[]',
  fetched_at TEXT NOT NULL, expires_at TEXT NOT NULL,
  PRIMARY KEY(ip, source));
-- Downloaded blocklist / Tor-exit networks (range-indexed by the
-- packed start/end addresses) + per-source refresh bookkeeping.
-- Only a hash of each list URL is stored, never the URL itself.
CREATE TABLE IF NOT EXISTS reputation_list_entries(
  id INTEGER PRIMARY KEY, source TEXT NOT NULL,
  network TEXT NOT NULL, family INTEGER NOT NULL,
  start BLOB NOT NULL, end BLOB NOT NULL,
  fetched_at TEXT NOT NULL, UNIQUE(source, network));
CREATE INDEX IF NOT EXISTS idx_reputation_list_range
  ON reputation_list_entries(family, start, end);
CREATE TABLE IF NOT EXISTS reputation_sources(
  source TEXT PRIMARY KEY, url_hash TEXT NOT NULL DEFAULT '',
  entry_count INTEGER NOT NULL DEFAULT 0,
  fetched_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT '');
-- Hard daily budget counter for the opt-in external provider.
CREATE TABLE IF NOT EXISTS reputation_budget(
  day TEXT PRIMARY KEY, used INTEGER NOT NULL DEFAULT 0);
-- Admin-managed geo-rule allowlist (per user or per IP, optionally
-- per rule and per target), always with reason + expiry, audited.
CREATE TABLE IF NOT EXISTS geo_allowlist(
  id INTEGER PRIMARY KEY,
  target_id INTEGER REFERENCES targets(id),
  kind TEXT NOT NULL CHECK(kind IN ('user','ip')),
  value TEXT NOT NULL, rule_id TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL, expires_at TEXT NOT NULL,
  created_by TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_geo_allowlist_expiry
  ON geo_allowlist(expires_at);
-- v3 Phase 5 (additive): entity risk scoring (RBA-lite) points
-- ledger. Every detection writes points per entity (user/ip/
-- service): enforce incidents write shadow=0 rows, monitor-mode
-- hits write shadow=1 rows that are shown separately and never
-- count toward alerting. incident_id is NULL for shadow points.
-- dedup_key ties shadow repeats to their story for the repeat cap.
-- The decayed sum over the rolling window is the entity score;
-- see docs/RISK_SCORING.md.
CREATE TABLE IF NOT EXISTS risk_events(
  id INTEGER PRIMARY KEY,
  target_id INTEGER REFERENCES targets(id),
  entity_type TEXT NOT NULL
    CHECK(entity_type IN ('user','ip','service')),
  entity_key TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  points INTEGER NOT NULL,
  mitre TEXT NOT NULL DEFAULT '',
  ts TEXT NOT NULL,
  incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
  explanation_json TEXT NOT NULL DEFAULT '{}',
  shadow INTEGER NOT NULL DEFAULT 0 CHECK(shadow IN (0,1)),
  dedup_key TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_risk_events_entity
  ON risk_events(target_id, entity_type, entity_key, ts);
CREATE INDEX IF NOT EXISTS idx_risk_events_ts
  ON risk_events(ts, shadow);
CREATE INDEX IF NOT EXISTS idx_risk_events_incident
  ON risk_events(incident_id);
-- v3 Phase 6 (additive): saved searches. filter_json holds the
-- validated allowlisted filter list ({kind, filters, query}); it is
-- compiled to parameterized SQL at run time and always ANDed with
-- the viewer's target scope, so a shared search never widens
-- access. Owner-only edit/delete; sharing is within scope only.
CREATE TABLE IF NOT EXISTS saved_searches(
  id INTEGER PRIMARY KEY,
  owner_id INTEGER NOT NULL REFERENCES users(id),
  name TEXT NOT NULL,
  filter_json TEXT NOT NULL,
  shared_within_scope INTEGER NOT NULL DEFAULT 0
    CHECK(shared_within_scope IN (0,1)),
  created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_saved_searches_owner
  ON saved_searches(owner_id, created_at);
CREATE INDEX IF NOT EXISTS idx_saved_searches_shared
  ON saved_searches(shared_within_scope, owner_id);
-- v3 Phase 7 (additive): append-only case notes. Corrections are
-- new notes; UPDATE/DELETE are forbidden by triggers below, like
-- the audit log. author_id is NULL for system notes.
CREATE TABLE IF NOT EXISTS incident_notes(
  id INTEGER PRIMARY KEY,
  incident_id INTEGER NOT NULL REFERENCES incidents(id),
  author_id INTEGER REFERENCES users(id),
  author TEXT NOT NULL, body TEXT NOT NULL,
  created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_incident_notes_incident
  ON incident_notes(incident_id, created_at);
CREATE TRIGGER IF NOT EXISTS incident_notes_no_update
  BEFORE UPDATE ON incident_notes
  BEGIN SELECT RAISE(ABORT, 'incident_notes is append-only'); END;
CREATE TRIGGER IF NOT EXISTS incident_notes_no_delete
  BEFORE DELETE ON incident_notes
  BEGIN SELECT RAISE(ABORT, 'incident_notes is append-only'); END;
-- Manual incident links, stored once per unordered pair
-- (incident_id < linked_incident_id).
CREATE TABLE IF NOT EXISTS incident_links(
  incident_id INTEGER NOT NULL REFERENCES incidents(id),
  linked_incident_id INTEGER NOT NULL REFERENCES incidents(id),
  created_by TEXT NOT NULL, created_at TEXT NOT NULL,
  PRIMARY KEY(incident_id, linked_incident_id),
  CHECK(incident_id < linked_incident_id));
-- Assets: generic services seen per target. Ingest auto-discovers
-- them unconfirmed; an Admin confirms/edits criticality (1-5),
-- data class, expected heartbeat interval and owner. Only
-- confirmed assets affect risk points, severity floors and
-- silence detection.
CREATE TABLE IF NOT EXISTS assets(
  id INTEGER PRIMARY KEY,
  target_id INTEGER NOT NULL REFERENCES targets(id),
  service TEXT NOT NULL,
  criticality INTEGER NOT NULL DEFAULT 3
    CHECK(criticality BETWEEN 1 AND 5),
  data_class TEXT NOT NULL DEFAULT 'internal'
    CHECK(data_class IN ('payment','pii','public','internal')),
  expected_heartbeat_seconds INTEGER NOT NULL DEFAULT 3600,
  owner TEXT NOT NULL DEFAULT '',
  discovered_at TEXT NOT NULL,
  confirmed INTEGER NOT NULL DEFAULT 0 CHECK(confirmed IN (0,1)),
  confirmed_by TEXT, confirmed_at TEXT, last_seen_at TEXT,
  daily_budget_cost REAL,
  UNIQUE(target_id, service));
CREATE INDEX IF NOT EXISTS idx_assets_target
  ON assets(target_id, confirmed);
-- Admin maintenance windows suppress silence detection for one
-- target (service '' = every service on that target).
CREATE TABLE IF NOT EXISTS maintenance_windows(
  id INTEGER PRIMARY KEY,
  target_id INTEGER NOT NULL REFERENCES targets(id),
  service TEXT NOT NULL DEFAULT '',
  starts_at TEXT NOT NULL, ends_at TEXT NOT NULL,
  reason TEXT NOT NULL, created_by TEXT NOT NULL,
  created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_maintenance_target
  ON maintenance_windows(target_id, starts_at, ends_at);
-- v3 Phase 6 entity/search indexes on events/incidents live in
-- _ENTITY_INDEX_DDL below, applied AFTER column migrations: an
-- old database may not have the indexed columns yet when SCHEMA
-- runs, and CREATE INDEX would fail the whole migration.

-- v3 Phase 8 (additive): TOTP MFA. secret_enc / pending_secret_enc
-- are Fernet ciphertext under SIEM_ENCRYPTION_KEY (secretbox.py);
-- the plaintext secret is shown once at enrolment and never stored
-- or logged. last_used_counter is the replay guard: an accepted
-- code's time-step must be strictly newer than it.
CREATE TABLE IF NOT EXISTS user_mfa(
  user_id INTEGER PRIMARY KEY REFERENCES users(id),
  secret_enc TEXT,
  enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
  enrolled_at TEXT,
  last_used_counter INTEGER,
  pending_secret_enc TEXT,
  pending_expires_at TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
-- Single-use recovery codes: salted SHA-256 hashes only, shown
-- once at issue; used_at stamps consumption (never reusable).
CREATE TABLE IF NOT EXISTS mfa_recovery_codes(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  salt TEXT NOT NULL, code_hash TEXT NOT NULL,
  created_at TEXT NOT NULL, used_at TEXT);
CREATE INDEX IF NOT EXISTS idx_mfa_recovery_user
  ON mfa_recovery_codes(user_id, used_at);
-- MFA verification attempts for per-user + per-IP rate limiting
-- (persisted so a restart does not reset the brute-force budget).
-- No code material is ever stored here.
CREATE TABLE IF NOT EXISTS mfa_attempts(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  ip TEXT NOT NULL DEFAULT '',
  success INTEGER NOT NULL DEFAULT 0 CHECK(success IN (0,1)),
  created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_mfa_attempts_user
  ON mfa_attempts(user_id, success, created_at);
CREATE INDEX IF NOT EXISTS idx_mfa_attempts_ip
  ON mfa_attempts(ip, success, created_at);
-- v3 Phase 9 (additive): operational state key/value rows (last
-- scheduled backup, last verified restore, last retention run,
-- alert dedup markers). Values are timestamps/labels only, never
-- secrets. See ops.py / scheduler.py.
CREATE TABLE IF NOT EXISTS ops_state(
  key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL);
-- v3 Phase 10 (additive): tamper-evident audit chain state. One
-- row; audit() updates it first (taking the SQLite write lock) so
-- parallel writers serialize and cannot fork the chain.
CREATE TABLE IF NOT EXISTS audit_chain_state(
  id INTEGER PRIMARY KEY CHECK(id=1),
  last_hash TEXT NOT NULL DEFAULT '', last_audit_id INTEGER,
  updated_at TEXT NOT NULL DEFAULT '');
INSERT OR IGNORE INTO audit_chain_state(id,last_hash,updated_at)
  VALUES(1,'','');
-- Daily audit checkpoints: head hash + HMAC signature when
-- SIEM_AUDIT_CHECKPOINT_KEY is set (signed=1), else an unsigned
-- hash of the head (signed=0, shown honestly as unsigned).
CREATE TABLE IF NOT EXISTS audit_checkpoints(
  id INTEGER PRIMARY KEY, day TEXT UNIQUE NOT NULL,
  last_audit_id INTEGER, head_hash TEXT NOT NULL DEFAULT '',
  signature TEXT NOT NULL DEFAULT '',
  signed INTEGER NOT NULL DEFAULT 0 CHECK(signed IN (0,1)),
  created_at TEXT NOT NULL);
-- Web honeytokens: Admin-managed decoy paths / decoy keys per
-- target. Decoy keys are stored only as SHA-256 hashes.
CREATE TABLE IF NOT EXISTS honeytokens(
  id INTEGER PRIMARY KEY,
  target_id INTEGER NOT NULL REFERENCES targets(id),
  kind TEXT NOT NULL CHECK(kind IN ('path','key')),
  label TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL DEFAULT '',
  key_hash TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
  created_by TEXT NOT NULL, created_at TEXT NOT NULL,
  last_hit_at TEXT, hit_count INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_honeytokens_target
  ON honeytokens(target_id, enabled);
-- Pipeline self-test history (one row per run; synthetic only).
CREATE TABLE IF NOT EXISTS selftest_runs(
  id INTEGER PRIMARY KEY, actor TEXT NOT NULL,
  started_at TEXT NOT NULL, finished_at TEXT,
  status TEXT NOT NULL DEFAULT 'running'
    CHECK(status IN ('running','passed','failed')),
  detail TEXT NOT NULL DEFAULT '',
  incident_id INTEGER, outbox_id INTEGER);
CREATE INDEX IF NOT EXISTS idx_selftest_runs_created
  ON selftest_runs(started_at);
-- Weekly digest history (one row per user per ISO week sent).
CREATE TABLE IF NOT EXISTS digest_runs(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  week TEXT NOT NULL, channels INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, UNIQUE(user_id, week));
CREATE INDEX IF NOT EXISTS idx_digest_runs_user
  ON digest_runs(user_id, created_at);
-- v4 Phase 4 (additive): per-reason ingest data-quality counters.
-- One row per (target, kind, detail); target_id 0 = unattributed
-- (rejected before a target could be authenticated, Admin-only).
-- Counters start at deployment; earlier history is not backfilled.
CREATE TABLE IF NOT EXISTS ingest_quality_counters(
  target_id INTEGER NOT NULL DEFAULT 0,
  kind TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
  count INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  PRIMARY KEY(target_id, kind, detail));
CREATE INDEX IF NOT EXISTS idx_ingest_quality_kind
  ON ingest_quality_counters(kind, target_id);
CREATE INDEX IF NOT EXISTS idx_ingest_quality_target
  ON ingest_quality_counters(target_id, kind);
-- v4 Phase 5 (additive): shared fixed-window rate-limit counters.
-- One row per (bucket, window); bucket keys are hashed where they
-- would otherwise carry a username/IP. Consistent across gunicorn
-- workers and restarts, unlike the old per-process deques. Rows
-- older than an hour are pruned opportunistically (every window in
-- use is <= 15 minutes), so growth is bounded.
CREATE TABLE IF NOT EXISTS rate_limit_counters(
  bucket TEXT NOT NULL, window_start INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(bucket, window_start));
CREATE INDEX IF NOT EXISTS idx_rate_limit_window
  ON rate_limit_counters(window_start);
-- v4 Phase 5 (additive): durable detection queue. The event row and
-- this pending row commit together (durability before ack);
-- detection then runs in its own transaction and marks the row
-- done in that same transaction, so a crash between accept and
-- detection is retried instead of silently losing incidents.
CREATE TABLE IF NOT EXISTS detection_queue(
  event_row_id INTEGER PRIMARY KEY REFERENCES events(id)
    ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('pending','done','failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL, processed_at TEXT);
CREATE INDEX IF NOT EXISTS idx_detection_queue_status
  ON detection_queue(status, event_row_id);
-- Audit log is append-only evidence: block UPDATE/DELETE at the DB layer.
CREATE TRIGGER IF NOT EXISTS audit_log_no_update
  BEFORE UPDATE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
  BEFORE DELETE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""


# v3 Phase 6 (additive): entity/search indexes. Entity pages and
# field filters look events/incidents up by username, source IP,
# service and target, newest first; these keep those lookups off
# full table scans as the tables grow (verified with EXPLAIN
# QUERY PLAN in tests/test_phase6.py; see
# docs/ENTITIES_AND_SEARCH.md). Applied in init_db after the
# column migrations, inside the same pre-migration backup.
_ENTITY_INDEX_DDL = (
    'CREATE INDEX IF NOT EXISTS idx_events_username_received '
    'ON events(username, received_at)',
    'CREATE INDEX IF NOT EXISTS idx_events_source_ip_received '
    'ON events(source_ip, received_at)',
    'CREATE INDEX IF NOT EXISTS idx_events_service_received '
    'ON events(service, received_at)',
    'CREATE INDEX IF NOT EXISTS idx_events_target_received '
    'ON events(target_id, received_at)',
    'CREATE INDEX IF NOT EXISTS idx_incidents_target_first '
    'ON incidents(target_id, first_seen)',
    'CREATE INDEX IF NOT EXISTS idx_incidents_username_first '
    'ON incidents(username, first_seen)',
    'CREATE INDEX IF NOT EXISTS idx_incidents_source_ip_first '
    'ON incidents(source_ip, first_seen)',
    'CREATE INDEX IF NOT EXISTS idx_incidents_service_first '
    'ON incidents(service, first_seen)',
    # v3 Phase 7: assignee workload + silence lookup by asset.
    'CREATE INDEX IF NOT EXISTS idx_incidents_assignee '
    'ON incidents(assignee_id, disposition)',
    'CREATE INDEX IF NOT EXISTS idx_incidents_asset '
    'ON incidents(asset_id, disposition)',
    # v3 Phase 10: no cost index — a (target, service, received)
    # index made the planner abandon idx_events_service_received
    # for entity pages; cost window sums ride the target index.
    # v4 Phase 2: overview SQL aggregation (additive; created
    # inside the same pre-migration backup as every index here).
    'CREATE INDEX IF NOT EXISTS idx_events_received_at '
    'ON events(received_at)',
    'CREATE INDEX IF NOT EXISTS idx_events_type_received '
    'ON events(event_type, received_at)',
    'CREATE INDEX IF NOT EXISTS idx_incidents_first_seen '
    'ON incidents(first_seen)',
    'CREATE INDEX IF NOT EXISTS '
    'idx_incidents_disposition_severity '
    'ON incidents(disposition, severity)',
    # v4 Phase 3 (additive).
    'CREATE INDEX IF NOT EXISTS idx_incidents_status_severity '
    'ON incidents(status, severity)',
    'CREATE INDEX IF NOT EXISTS idx_events_session_received '
    'ON events(session_id_hash, received_at)',
    'CREATE INDEX IF NOT EXISTS idx_events_request_received '
    'ON events(request_id, received_at)',
    # v4 Phase 5: keyset pagination order + targeted detection
    # window lookups (target + type/ip/user/service + time).
    'CREATE INDEX IF NOT EXISTS idx_events_received_id '
    'ON events(received_at, id)',
    'CREATE INDEX IF NOT EXISTS idx_incidents_id_desc '
    'ON incidents(id DESC)',
    'CREATE INDEX IF NOT EXISTS idx_events_target_type_received '
    'ON events(target_id, event_type, received_at, id)',
    'CREATE INDEX IF NOT EXISTS idx_events_target_ip_received '
    'ON events(target_id, source_ip, received_at, id)',
    'CREATE INDEX IF NOT EXISTS idx_events_target_user_received '
    'ON events(target_id, username, received_at, id)',
    'CREATE INDEX IF NOT EXISTS '
    'idx_events_target_service_received '
    'ON events(target_id, service, received_at, id)',
    'CREATE INDEX IF NOT EXISTS idx_audit_log_created '
    'ON audit_log(created_at, id)',
)


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def resolve_paths(config=None):
    """Return (data_dir, db_path) per the precedence in the module
    docstring. Pure resolution: creates nothing."""
    config = config or {}
    cfg_db = config.get('DB_PATH')
    cfg_dir = config.get('DATA_DIR')
    if cfg_db:
        return cfg_dir or os.path.dirname(os.path.abspath(cfg_db)), cfg_db
    if cfg_dir:
        return cfg_dir, os.path.join(cfg_dir, DB_FILENAME)
    env_db = os.environ.get('SIEM_DB_PATH')
    if env_db:
        return os.path.dirname(os.path.abspath(env_db)), env_db
    env_dir = os.environ.get('SIEM_DATA_DIR')
    if env_dir:
        return env_dir, os.path.join(env_dir, DB_FILENAME)
    default_db = os.path.join('data', DB_FILENAME)
    if os.path.exists(DB_FILENAME) and not os.path.exists(default_db):
        # Pre-data-directory local install: keep using its database
        # instead of silently starting over with an empty one.
        return '.', DB_FILENAME
    return 'data', default_db


def ensure_writable_dir(path):
    """Create `path` if needed and prove it is writable.

    Raises RuntimeError loudly instead of letting the app start
    against some other, empty location: a dashboard that silently
    loses its database on every redeploy is worse than one that
    refuses to start and says why."""
    try:
        os.makedirs(path, exist_ok=True)
        probe = os.path.join(path, f'.write-test-{os.getpid()}')
        with open(probe, 'w', encoding='utf-8') as fh:
            fh.write('ok')
        os.remove(probe)
    except OSError as exc:
        raise RuntimeError(
            f'SIEM data directory {path!r} is not writable ({exc}). '
            'Attach a persistent volume there (Docker: /data) or set '
            'SIEM_DATA_DIR to a writable directory; refusing to start '
            'with an empty database elsewhere.') from exc
    return path


def connect(path):
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    # WAL + synchronous=NORMAL is the documented durability point:
    # committed transactions survive an application crash; an OS
    # crash/power loss may lose the last transactions but never
    # corrupts the database. busy_timeout makes parallel workers
    # wait for the single writer instead of failing fast; the
    # page cache is capped (~16 MiB) per connection.
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA synchronous=NORMAL')
    conn.execute('PRAGMA busy_timeout=30000')
    conn.execute('PRAGMA cache_size=-16000')
    conn.execute('PRAGMA temp_store=MEMORY')
    conn.execute('PRAGMA foreign_keys=ON')
    return conn


# ------------------------------------------------- shared rate limits
# Fixed-window counters with a weighted previous window (sliding-
# window approximation): effective = current + previous * (fraction
# of the previous window still inside the lookback). This is
# consistent across processes/restarts and stores at most two rows
# per bucket, unlike exact per-hit rows. Callers that must not race
# (ingest) wrap check+record in BEGIN IMMEDIATE.
import time as _time


def _rate_window(window_seconds, now):
    now = _time.time() if now is None else float(now)
    start = int(now // window_seconds) * window_seconds
    return now, start


def rate_limit_count(conn, bucket, window_seconds, now=None):
    """Weighted hits for ``bucket`` in the last window."""
    now, start = _rate_window(window_seconds, now)
    rows = {r[0]: r[1] for r in conn.execute(
        'SELECT window_start, count FROM rate_limit_counters '
        'WHERE bucket=? AND window_start IN (?,?)',
        (bucket, start, start - window_seconds))}
    fraction = 1.0 - (now - start) / window_seconds
    return rows.get(start, 0) + rows.get(
        start - window_seconds, 0) * fraction


def rate_limit_record(conn, bucket, window_seconds, now=None):
    """Record one hit; prune rows no window can still need.
    Caller commits."""
    now, start = _rate_window(window_seconds, now)
    conn.execute(
        'INSERT INTO rate_limit_counters(bucket,window_start,count) '
        'VALUES(?,?,1) ON CONFLICT(bucket,window_start) '
        'DO UPDATE SET count=count+1', (bucket, start))
    # Every window in use is <= 15 minutes; rows older than an
    # hour can never count again. Indexed delete keeps the table
    # bounded even under username/IP spraying.
    conn.execute(
        'DELETE FROM rate_limit_counters WHERE window_start<?',
        (int(now) - 3600,))


def rate_limit_clear(conn, bucket):
    conn.execute('DELETE FROM rate_limit_counters WHERE bucket=?',
                 (bucket,))


def rate_limit_hit(conn, bucket, limit, window_seconds, now=None):
    """True (and recorded) when under ``limit``; False when the
    limit is already reached (not recorded, so a flood cannot
    extend its own lockout indefinitely). Caller commits; wrap in
    BEGIN IMMEDIATE to serialize across workers."""
    if limit <= 0:
        return True
    if rate_limit_count(conn, bucket, window_seconds, now) >= limit:
        return False
    rate_limit_record(conn, bucket, window_seconds, now)
    return True


# Columns added after the first release; applied to existing databases
# in place (backward compatible, no data loss, safe to re-run).
_MIGRATIONS = {
    'users': {
        'disabled': 'INTEGER NOT NULL DEFAULT 0',
        'session_version': 'INTEGER NOT NULL DEFAULT 1',
    },
    'targets': {
        'is_selftest': 'INTEGER NOT NULL DEFAULT 0',
    },
    'audit_log': {
        'prev_hash': 'TEXT', 'row_hash': 'TEXT',
    },
    'notification_channels': {
        'owner_user_id': 'INTEGER',
        'selftest_enabled': 'INTEGER NOT NULL DEFAULT 0',
        'is_selftest': 'INTEGER NOT NULL DEFAULT 0',
    },
    'assets': {
        'daily_budget_cost': 'REAL',
    },
    # v4 Phase 4 (additive): model origin/contamination/dataset
    # validation recorded per training run.
    'training_runs': {
        'origin': "TEXT NOT NULL DEFAULT 'production'",
        'contamination': 'REAL',
        'validation_json': "TEXT NOT NULL DEFAULT '{}'",
    },
    # v4 Phase 3 (additive): rule Disabled state + audit stamps.
    # mode keeps its enforce/monitor CHECK on old databases, so
    # Disabled is a flag beside it, never a third mode value.
    'rule_modes': {
        'disabled': 'INTEGER NOT NULL DEFAULT 0',
        'state_changed_by': 'TEXT',
        'state_changed_at': 'TEXT',
    },
    'triage_history': {
        'status': "TEXT NOT NULL DEFAULT ''",
        'classification': "TEXT NOT NULL DEFAULT ''",
    },
    'events': {
        # Base columns a very old/minimal database may lack; the
        # Phase 6 entity indexes need them, so migration adds any
        # that are missing before creating those indexes.
        'target_id': 'INTEGER',
        'event_type': "TEXT DEFAULT ''",
        'received_at': "TEXT DEFAULT ''",
        'username': "TEXT DEFAULT ''",
        'source_ip': "TEXT DEFAULT ''",
        'ingest_ip': "TEXT DEFAULT ''",
        'http_method': "TEXT DEFAULT ''", 'path': "TEXT DEFAULT ''",
        'path_template': "TEXT DEFAULT ''",
        'param_names': "TEXT DEFAULT ''", 'ua_family': "TEXT DEFAULT ''",
        'referer_host': "TEXT DEFAULT ''", 'bytes_out': 'INTEGER',
        'request_fingerprint': "TEXT DEFAULT ''",
        'web_category': "TEXT DEFAULT ''",
        'web_pattern': "TEXT DEFAULT ''",
        'web_confidence': "TEXT DEFAULT ''",
        'object_ref_hash': "TEXT DEFAULT ''",
        'service': "TEXT DEFAULT ''",
        'service_operation': "TEXT DEFAULT ''",
        'operation_type': "TEXT DEFAULT ''",
        'resource_name': "TEXT DEFAULT ''",
        'resource_hash': "TEXT DEFAULT ''",
        'metric_name': "TEXT DEFAULT ''", 'metric_value': 'REAL',
        'amount_bucket': "TEXT DEFAULT ''",
        'operation_fingerprint': "TEXT DEFAULT ''",
        # v3 Phase 4 geo/ASN enrichment (additive; empty/NULL when
        # enrichment is unavailable or the IP is non-global).
        'geo_country': "TEXT DEFAULT ''", 'geo_asn': 'INTEGER',
        'geo_asn_org': "TEXT DEFAULT ''",
        'geo_is_hosting': 'INTEGER',
        'geo_lat': 'REAL', 'geo_lon': 'REAL',
        # v3 Phase 10 cost-abuse usage + decoy-key hash.
        'usage_units': 'REAL',
        'usage_unit_kind': "TEXT DEFAULT ''",
        'cost_estimate': 'REAL',
        'honeytoken_key_hash': "TEXT DEFAULT ''",
        # v4 Phase 3 optional correlation ids (additive ingest
        # fields). session_id is stored only as a SHA-256 hash:
        # a raw session id is a credential.
        'session_id_hash': "TEXT DEFAULT ''",
        'request_id': "TEXT DEFAULT ''",
    },
    'incidents': {'target_id': 'INTEGER',
                  'username': "TEXT DEFAULT ''",
                  'source_ip': "TEXT DEFAULT ''",
                  'first_seen': "TEXT DEFAULT ''",
                  # Base columns a minimal old database may lack;
                  # Phase 7 case indexes/backfill need them.
                  'last_seen': "TEXT DEFAULT ''",
                  'severity': "TEXT DEFAULT 'medium'",
                  'disposition': "TEXT DEFAULT 'OPEN'",
                  'category': "TEXT DEFAULT ''",
                  'service': "TEXT DEFAULT ''",
                  # v3 Phase 7 case fields (additive). Priority
                  # starts empty so backfill can derive it from
                  # severity; fresh databases get the CHECK +
                  # default from SCHEMA instead.
                  'assignee_id': 'INTEGER',
                  'priority': "TEXT DEFAULT ''",
                  'first_evidence_at': 'TEXT',
                  'detected_at': 'TEXT', 'acked_at': 'TEXT',
                  'contained_at': 'TEXT', 'resolved_at': 'TEXT',
                  'sla_ack_due': 'TEXT', 'sla_resolve_due': 'TEXT',
                  'reopened_count': 'INTEGER NOT NULL DEFAULT 0',
                  'evidence_snapshot': 'TEXT',
                  'asset_id': 'INTEGER',
                  # v3 Phase 10 rule-quality statistics.
                  'rule_id': "TEXT DEFAULT ''",
                  # v4 Phase 3 lifecycle (additive). status
                  # starts empty so the backfill can map the
                  # legacy disposition; fresh databases get
                  # DEFAULT 'NEW' + CHECK from SCHEMA instead.
                  'status': "TEXT NOT NULL DEFAULT ''",
                  'resolution_classification':
                      "TEXT NOT NULL DEFAULT ''",
                  'resolution_explanation':
                      "TEXT NOT NULL DEFAULT ''",
                  'closed_at': 'TEXT',
                  'grouping_explanation':
                      "TEXT NOT NULL DEFAULT ''",
                  'owasp_state': "TEXT NOT NULL DEFAULT ''"},
}


def _pending_migrations(conn, tables):
    pending = []
    for table, columns in _MIGRATIONS.items():
        if table not in tables:
            continue  # SCHEMA creates it complete; nothing to alter
        existing = {r['name'] for r in
                    conn.execute(f'PRAGMA table_info({table})')}
        for name, decl in columns.items():
            if name not in existing:
                pending.append((table, name, decl))
    return pending


def _rotate_auto_backups(backup_dir, keep=AUTO_BACKUP_KEEP):
    try:
        names = [n for n in os.listdir(backup_dir)
                 if n.startswith(AUTO_BACKUP_PREFIX)
                 and n.endswith('.db')]
    except OSError:
        return
    names.sort(key=lambda n: (os.path.getmtime(
        os.path.join(backup_dir, n)), n), reverse=True)
    for stale in names[keep:]:
        try:
            os.remove(os.path.join(backup_dir, stale))
        except OSError:
            pass


def auto_backup(db_path, data_dir, keep=AUTO_BACKUP_KEEP):
    """Snapshot the database with SQLite's online backup API into
    <data_dir>/backups/, keeping the newest `keep` snapshots.
    Raises on failure: callers about to migrate must not proceed
    without a safety copy."""
    backup_dir = ensure_writable_dir(os.path.join(data_dir, 'backups'))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    dest = os.path.join(
        backup_dir, f'{AUTO_BACKUP_PREFIX}{stamp}-{os.getpid()}.db')
    try:
        src = sqlite3.connect(db_path)
        try:
            dst = sqlite3.connect(dest)
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
    except sqlite3.Error as exc:
        raise RuntimeError(
            f'pre-migration backup of {db_path!r} failed ({exc}); '
            'refusing to migrate without a safety copy.') from exc
    _rotate_auto_backups(backup_dir, keep)
    return dest


def init_db(path):
    """Create/migrate the database at `path`.

    The parent (data) directory is created if missing and must be
    writable, otherwise this raises instead of starting empty
    elsewhere. When an existing database needs schema migrations
    (or is missing tables a newer release added), a rotated safety
    backup is taken first; if that backup fails, startup aborts
    before anything is changed."""
    data_dir = os.path.dirname(os.path.abspath(path))
    ensure_writable_dir(data_dir)
    existed = os.path.exists(path) and os.path.getsize(path) > 0
    conn = connect(path)
    try:
        tables = {r['name'] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        pending = _pending_migrations(conn, tables)
        missing_tables = (EXPECTED_TABLES - tables) if tables else set()
        indexes = {r['name'] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        missing_indexes = (EXPECTED_INDEXES - indexes) \
            if tables else set()
        user_version = conn.execute(
            'PRAGMA user_version').fetchone()[0]
        if user_version > SCHEMA_VERSION:
            # Downgrade guard (pre-push audit): this build does
            # not understand a newer schema. Refuse loudly instead
            # of running against (and possibly corrupting) it;
            # deploy the newer build or restore a backup taken
            # before the upgrade.
            raise RuntimeError(
                f'database schema version {user_version} is newer '
                f'than this build supports ({SCHEMA_VERSION}); '
                'refusing to start. Deploy the newer build or '
                'restore a backup from before the upgrade.')
        version_pending = bool(
            tables and user_version < SCHEMA_VERSION)
        if existed and tables and (pending or missing_tables
                                   or missing_indexes
                                   or version_pending):
            auto_backup(path, data_dir)
        conn.executescript(SCHEMA)
        if pending:
            # Serialize against a second worker migrating at the
            # same time, then re-check what is still missing.
            conn.execute('BEGIN IMMEDIATE')
            try:
                tables = {r['name'] for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
                for table, name, decl in _pending_migrations(
                        conn, tables):
                    conn.execute(
                        f'ALTER TABLE {table} ADD COLUMN {name} {decl}')
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        for statement in _ENTITY_INDEX_DDL:
            conn.execute(statement)
        if user_version < SCHEMA_VERSION:
            # Additive stamp only (Phase 9); a newer database
            # (higher version) keeps its version untouched.
            conn.execute(
                f'PRAGMA user_version = {int(SCHEMA_VERSION)}')
        # v3 Phase 7 backfill (idempotent, fills only empty case
        # fields; discovers assets from stored events). Runs
        # after the pre-migration backup above, inside the same
        # upgrade. Lazy import: cases imports this module.
        try:
            from . import cases as _cases
            _cases.backfill_incidents(conn)
        except Exception as exc:
            # A backfill problem must not brick startup against a
            # database whose schema is already migrated and backed
            # up; case fields stay empty, the failure is audited,
            # and the next start retries the idempotent backfill.
            conn.rollback()
            try:
                audit(conn, 'system', 'case_backfill_failed',
                      type(exc).__name__)
            except Exception:
                pass
        # v3 Phase 10 backfill (idempotent): incident rule_id from
        # risk ledger/title slug, channel owner from creator name.
        # Same never-brick-startup discipline as the case backfill.
        try:
            from . import phase10 as _phase10
            _phase10.backfill(conn)
        except Exception as exc:
            conn.rollback()
            try:
                audit(conn, 'system', 'phase10_backfill_failed',
                      type(exc).__name__)
            except Exception:
                pass
        conn.commit()
    finally:
        conn.close()


# v3 Phase 10 tamper-evident audit chain. The first chained row's
# prev_hash is this documented genesis value; pre-Phase-10 rows keep
# NULL prev_hash/row_hash and are not retro-chained (rewriting
# history to chain it would defeat the purpose).
AUDIT_GENESIS = 'genesis:' + hashlib.sha256(
    b'siem-audit-genesis-v1').hexdigest()


def audit_row_hash(prev_hash, actor, action, detail, created_at):
    """SHA-256 over the chained fields (unit-separator joined)."""
    material = '\x1f'.join(
        [prev_hash or '', str(actor), str(action), str(detail),
         str(created_at)])
    return hashlib.sha256(material.encode('utf-8')).hexdigest()


def _audit_chain_enabled() -> bool:
    return os.environ.get(
        'SIEM_AUDIT_CHAIN_ENABLED', '1').lower() not in (
            '0', 'false', 'no')


def audit(conn, actor, action, detail=''):
    """Append one audit row, hash-chained to the previous row.

    Concurrency: the first statement updates the single
    audit_chain_state row, which takes SQLite's write (RESERVED)
    lock for this transaction. A parallel writer blocks on that
    update (connect timeout 30s) until this transaction commits or
    rolls back, and only then reads the new head — so two writers
    can never compute hashes from the same prev_hash and fork the
    chain. The state update rolls back with the caller's
    transaction, so a rolled-back audit leaves no gap.

    If the chain tables/columns do not exist yet (unmigrated DB
    called directly) or SIEM_AUDIT_CHAIN_ENABLED=0, falls back to
    a plain append; `cli audit-verify` reports unchained rows
    after the chain has started as a broken link.
    """
    detail = str(detail or '')[:500]
    created_at = now_iso()
    if _audit_chain_enabled():
        try:
            conn.execute(
                "INSERT OR IGNORE INTO audit_chain_state"
                "(id,last_hash,updated_at) VALUES(1,'',?)",
                (created_at,))
            # Write lock first, THEN read the head (see docstring).
            conn.execute(
                'UPDATE audit_chain_state SET updated_at=? '
                'WHERE id=1', (created_at,))
            row = conn.execute(
                'SELECT last_hash FROM audit_chain_state '
                'WHERE id=1').fetchone()
            prev_hash = (row[0] if row and row[0]
                         else AUDIT_GENESIS)
            row_hash = audit_row_hash(
                prev_hash, actor, action, detail, created_at)
            cur = conn.execute(
                'INSERT INTO audit_log(actor,action,detail,'
                'created_at,prev_hash,row_hash) VALUES(?,?,?,?,?,?)',
                (actor, action, detail, created_at, prev_hash,
                 row_hash))
            conn.execute(
                'UPDATE audit_chain_state SET last_hash=?, '
                'last_audit_id=? WHERE id=1',
                (row_hash, cur.lastrowid))
            return cur.lastrowid
        except sqlite3.OperationalError:
            # Unmigrated database (no chain columns/table yet):
            # plain append so audit never breaks the caller. The
            # failed statements above may have opened a transaction
            # on this connection; the insert below joins it and the
            # caller's commit/rollback still decides.
            pass
    cur = conn.execute(
        'INSERT INTO audit_log(actor,action,detail,created_at) '
        'VALUES(?,?,?,?)', (actor, action, detail, created_at))
    return cur.lastrowid


def bump(conn, name, by=1):
    conn.execute('UPDATE counters SET value=value+? WHERE name=?', (by, name))


def counters(conn):
    return {r['name']: r['value'] for r in conn.execute('SELECT * FROM counters')}
