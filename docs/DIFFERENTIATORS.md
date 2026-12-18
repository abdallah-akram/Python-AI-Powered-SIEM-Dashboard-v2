# Differentiators: cost-abuse, self-test, rule quality, audit chain, honeytokens, digest

Cost-abuse detection, pipeline self-test, rule-quality statistics,
tamper-evident audit log, web honeytokens and a scoped weekly
digest. Each item is independently toggleable by environment
variable. Nothing here blocks or contains anything automatically,
and no item contacts an external service by itself.

## 10a Cost-abuse detection (Denial of Wallet)

Service events may carry three optional, additive fields (see
`docs/API_ACCESS.md`): `usage_units`, `usage_unit_kind`
(`chars|audio_seconds|gpu_seconds|requests`) and
`cost_estimate`. Numbers and kind only — never the text, audio or
prompt that was billed. Invalid or negative values are dropped to
NULL, never a rejection, so existing connectors keep working.

Five rules, all registered in **monitor mode** (shadow hits first;
an Admin promotes after the monitor period). Incidents,
notifications and entity-risk points flow through the normal
detection choke point once promoted:

| Rule | Fires when |
|---|---|
| `cost_actor_baseline` | One user/IP's estimated cost today is at/over `SIEM_COST_ACTOR_DAILY_MIN` (default 25) and at least `SIEM_COST_BASELINE_MULTIPLIER`× (default 3) their own 14-day daily average (or they had no usage in 14 days). Reasons include today's event count and last-hour rate. |
| `cost_daily_budget` | Today's estimated cost for a service reaches the asset's Admin-set daily budget (Assets page, `daily_budget_cost`; blank = no budget). |
| `cost_spike` | Last hour's estimated cost is at/over `SIEM_COST_SPIKE_MIN_HOURLY` (default 10) and at least `SIEM_COST_SPIKE_MULTIPLIER`× (default 5) the 14-day hourly average. |
| `cost_actor_share` | One actor is at least `SIEM_COST_ACTOR_SHARE` (default 80%) of today's spend and the total is at least `SIEM_COST_ACTOR_SHARE_MIN_TOTAL` (default 25). |
| `cost_hosting_asn` | Paid usage (cost at/over `SIEM_COST_HOSTING_MIN`, default 1) arrives from a hosting/cloud network (Phase 4 geo flag; approximate heuristic). |

The Assets page shows a scoped **Usage vs budget (today)** panel.
Toggle: `SIEM_COST_ABUSE_ENABLED=0` disables evaluation.
`cost_estimate` is the sender's own estimate in its billing unit;
the dashboard never prices usage itself, so budgets and estimates
must use the same unit.

## 10b Pipeline self-test

Admin page `/selftest`, CLI `selftest`, optional daily schedule
(`SIEM_SELFTEST_SCHEDULE_ENABLED=1`, `SIEM_SELFTEST_HOUR`,
default off). A run:

1. Creates/refreshes the internal target **“Pipeline self-test
   (synthetic)”** and **rotates its API key**: a fresh secret is
   generated in memory, only the salted hash is stored (exactly
   like every other target key), the plaintext is never stored,
   logged or shown, and the key is revoked again at the end.
   Creation/rotation are audited.
2. Sends a signed synthetic `honeytoken_access` event through the
   **real ingest route** using Flask's in-process test client —
   no HTTP loopback socket, no external contact, but key auth,
   anti-replay, HMAC, redaction, detection, incident creation,
   notification enqueue and risk points all really run.
3. Asserts ingest `202`, a stored self-test incident, and a
   notification **outbox row** on the internal self-test channel
   (the delivery worker never sends to that channel).
4. Enqueues one real test message **only** to channels an Admin
   marked selftest-enabled (Notifications page toggle).
5. Stores history in `selftest_runs`; on failure it enqueues a
   high-severity ops notification and the CLI exits non-zero.

Self-test data is labelled synthetic and **excluded from KPIs,
exports, case metrics, risk leaderboards, rule-quality stats and
user scopes** (the target cannot be assigned; a pre-existing
assignment grants nothing). Cleanup deletes self-test
events/incidents/outbox/history older than
`SIEM_SELFTEST_RETENTION_DAYS` (default 30); audit rows are never
deleted. Toggle: `SIEM_SELFTEST_ENABLED=0`.

## 10c Rule-quality statistics

The Admin Rules page gains a **Rule quality** section: per rule
fires (deduped incidents + shadow hits; raw shadow hits shown
separately), incidents, shadow hits, last fired, confirmed /
false-positive / benign-true-positive verdicts from the resolution
classification, FP rate over decided incidents (shown only with at
least 5 decided true/false-positive incidents), undecided count,
Enabled/Monitor/Disabled state and a plain suggestion. Suggestions
are advice only — nothing auto-tunes or changes rule state.
Statistics are global (Admin-only page; self-test excluded).
Incidents carry the creating `rule_id` (additive column,
backfilled from the risk ledger / title slug on upgrade).
Toggle: `SIEM_RULE_STATS_ENABLED=0` hides the section.

## 10d Tamper-evident audit log

New audit rows are hash-chained: `row_hash = SHA-256(prev_hash,
actor, action, detail, created_at)`. The first chained row's
`prev_hash` is the documented genesis
`genesis:SHA-256("siem-audit-genesis-v1")`; pre-Phase-10 rows keep
NULL hashes and are reported as pre-chain, never rewritten.
Append-only triggers are unchanged.

Concurrency: `db.audit()` first updates the single
`audit_chain_state` row, taking SQLite's write lock for the
transaction; a parallel writer blocks until commit/rollback and
only then reads the new head, so writers cannot fork the chain
(verified by a 6-thread test).

Daily checkpoints (`audit_checkpoints`, created by the ops
scheduler and `cli audit-checkpoint`) store the day's head hash.
With `SIEM_AUDIT_CHECKPOINT_KEY` set the checkpoint is
HMAC-SHA256-signed; without it the signature field holds a plain
hash and `signed=0` — shown honestly as **unsigned** in the UI,
CLI and verification output. `SIEM_AUDIT_CHECKPOINT_NOTIFY=1`
also enqueues an ops notification per checkpoint.

`python -m siem_dashboard.cli audit-verify` verifies the whole
chain plus checkpoints and reports the **first broken link**
(row id + reason: content modified, prev-hash mismatch, unchained
row after the chain started, checkpoint mismatch), exiting
non-zero on failure. The Audit log page shows the same status.
Toggle: `SIEM_AUDIT_CHAIN_ENABLED=0` stops chaining (verification
then reports the gap as a broken link — that is the point).

Limit: an attacker who can rewrite the whole database **and**
recompute the chain from genesis can forge a consistent chain;
signed checkpoints kept off-box (copy the checkpoint row/hash
somewhere the attacker cannot reach) are what make that
detectable. Set the checkpoint key and export checkpoints.

## 10e Web honeytokens

Admin page `/honeytokens`: per-target decoy **paths** and decoy
**keys** (keys stored only as SHA-256 hashes, never shown again;
create/toggle/delete audited, step-up gated when MFA is enrolled).
A match — `http_request` path equal to a decoy path, or a
presented `honeytoken_key` / `honeytoken_access` event matching a
decoy — raises an immediate **critical (P1)** incident +
notification + risk points. The rule enforces by design instead
of starting in monitor mode: a decoy has no legitimate use, so a
match is zero-false-positive by construction and a shadow period
would only delay a P1 (an Admin can still demote it). The
connector must send the request `path` on `http_request` events
for path decoys to work. Toggle: `SIEM_HONEYTOKENS_ENABLED=0`.
Nothing is blocked automatically.

## 10f Scoped weekly digest

Page `/digest` (preview), `/digest.pdf` (download, audited),
`POST /digest/send`, CLI `digest-run [--user NAME] [--force]`,
optional schedule (`SIEM_DIGEST_SCHEDULE_ENABLED=1`,
`SIEM_DIGEST_WEEKDAY` 0=Monday, `SIEM_DIGEST_HOUR`; **off by
default**). Per user, **only their targets**: incidents by
severity (7 days), MTTA/MTTR, SLA breaches, top risky entities,
silent sources, backup/model health — in English.
Notification text never carries usernames/IPs/entity keys (the
authenticated PDF includes entity keys). Delivery goes to the
user's **own** enabled channels (owner recorded at channel
creation, backfilled from creator), deduped per user + ISO week
so scheduler + manual runs cannot double-send. The PDF replaces
non-ASCII text with `?` (stdlib ASCII font); the notification text
is English. Toggle: `SIEM_DIGEST_ENABLED=0`.

## 10g Chat ack button — skipped by design

Not implemented; see DECISIONS #47. An ack is a state-changing
triage action; doing it from a chat callback would move it
outside the dashboard session, MFA/step-up and CSRF model, tie
identity to a chat account (group chats included), and add a new
unauthenticated inbound webhook surface that cannot be verified
locally. Ack-SLA escalation already re-notifies with a deep link
to the incident, where acknowledgement happens with full auth.
