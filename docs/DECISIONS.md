# Decisions log (v3 + v4)

Ambiguities resolved with the safest option; data-loss risks stop work and
are reported instead. Format: decision — why — alternative rejected.

1. **Backward-compatible ingest is absolute.** New event fields are optional;
   unknown `service` values keep falling back to inference; migrations are
   additive only. Why: a live connector already sends signed login events
   with an existing target/API key; re-linking must never be required.
   Alternative rejected: versioning the contract to v3 with breaking changes.
2. **Generic service types only.** All new work uses
   `frontend/graphql/database/storage/payment/tts/stt`; no vendor, product,
   company, platform or person names in code, docs, UI or commit messages.
   Why: explicit operator instruction. Alternative rejected: naming the
   concrete providers a deployment happens to use.
3. **Owner defaults adopted** (hosting, channels, scoping model, volume,
   allowed dependencies `pyotp`/`maxminddb`/`cryptography` pinned, `boto3`
   optional-import only, opt-in external lookups, bilingual UI/docs). Why:
   specified in the v3 brief. Alternative rejected: blocking on questions.
4. **Exactly one dashboard instance per database** is the supported topology;
   background workers are lease-guarded so a second gunicorn worker cannot
   double-run them. Why: SQLite single-writer discipline. Alternative
   rejected: external queue/database migration in this round.
5. **New rules start in monitor mode** for `SIEM_RULE_MONITOR_DAYS` (default
   7) and promote only on explicit Admin confirmation, never silently.
   Existing rules stay enforce. Why: false-positive control without losing
   current coverage. Alternative rejected: auto-promotion by timer.
6. **External lookups default off** (reputation) and enrichment is fail-open
   with short timeouts. Why: privacy + ingest must never block. Alternative
   rejected: per-event third-party lookups.
7. **Model inference runs on ingest in production (Phase 1).** Recon found
   rule detection already ran with LAB_MODE off, but Isolation Forest and
   statistical inference only ran via lab evaluate actions, so a
   production-trained model would never have scored live events. Ingest
   now scores each event with any trained artifact (cached by
   path/mtime/size, retraining picked up without restart). A tampered
   artifact is refused, audited once per artifact version, and never
   breaks ingest. Why: training without inference is theatre.
   Alternative rejected: a periodic batch evaluate job (later, if volume
   demands it).
8. **Rule identity = explicit rule_id, else slug of the incident title
   (Phase 1).** `_upsert_incident` is the single choke point for monitor
   mode: in monitor it records a deduped `rule_hits` row and returns
   None (no incident, hence no notification in later phases). Titles are
   stable literals; renaming one makes it a new rule, which starts in
   monitor — the safe failure mode. All pre-Phase-1 rules are registered
   enforce in `detection.RULE_REGISTRY`; later phases call
   `register_rule(...)` (default monitor), and an unregistered rule_id
   also defaults to monitor. If `rule_modes` does not exist yet
   (unmigrated DB), mode is enforce so coverage is never suppressed by a
   pending migration. Alternative rejected: threading explicit IDs
   through every call site now (churn; the slug is the ID).
9. **Statistical detector is a new monitor-mode rule; AI stays enforce
   (Phase 1).** The AI detector already created incidents before Phase 1
   (lab evaluate), so `ai_anomaly` keeps enforcing. The statistical
   detector never created incidents, so `statistical_baseline` starts in
   monitor and needs Admin promotion like any new rule. Statistical
   production training was trivially parallel to AI training, so both
   ship (page + `train-ai`/`train-statistical` CLI, same guardrails).
10. **Production training excludes synthetic events too (Phase 1).** Beyond
    the specified OPEN/CONTAINED-incident exclusion, synthetic fixture
    events never enter a production baseline. Why: lab data must not
    become "normal" for live detection. Consequence: a fresh deployment
    with only synthetic data honestly refuses to train until enough live
    events exist. Training refusals are audited as well as successes.
11. **Promotion is refused before the monitor period elapses (Phase 1).**
    `SIEM_RULE_MONITOR_DAYS` is a minimum shadow period, not just a
    default: an Admin cannot promote early (set it to 0 to allow
    immediate promotion). Demoting an enforce rule back to monitor is
    allowed and restarts the clock. Why: the period exists to collect
    shadow evidence; an early-promote button would defeat it.
    Alternative rejected: Admin override with a reason field (revisit if
    operations demand it).
12. **Target scoping model (Phase 2).** Admins see all targets
    implicitly (no `user_targets` rows needed), so the existing
    single-Admin deployment works exactly as before. Analyst/Viewer
    users see only explicitly assigned targets; creating a user
    grants nothing, and no assignment means an explicit empty state
    everywhere (never an error, never a fallback to all). One helper
    (`siem_dashboard/scope.py`: `visible_target_ids` + `clause`) is
    used by every data query; `None` scope = Admin/all, empty set =
    `1=0` so counts/facets/pagination are honestly zero. Rows with a
    NULL `target_id` (legacy incidents/shadow hits) are Admin-only.
    Out-of-scope incident detail/triage returns 404, not 403, so
    existence is not confirmed; Admin-only management routes
    (users/audit/training/rules/target keys) keep returning 403
    uniformly, which reveals nothing about any specific target.
    Alternative rejected: auto-assigning all current targets to
    existing non-Admin users on migration (silent widening of access
    is the unsafe default; an Admin assigns explicitly instead).
13. **Global ingest counters are Admin-only (Phase 2).**
    `dropped_events` / `parse_errors` / `ingested_events` are single
    global counters that cannot be split per target, so scoped users
    get `None` plus an explanatory note (dashboard KPI, ingest-health
    panel, `/api/stats`, `/api/health/detail`) instead of a global
    number that would leak other targets' volume or a fake zero.
    Alternative rejected: per-target counters now (ingest-contract
    churn; revisit if operators need scoped ingest health).
14. **Non-Admin targets page (Phase 2).** `GET /targets` is no
    longer Admin-only: Analyst/Viewer see only their assigned
    targets (name/URL/revoked/last-used; key columns are not even
    selected), while create/rotate/revoke stay Admin-only. This
    changes two pre-Phase-2 test expectations (403 → scoped 200
    with explicit empty state); assertions were updated to the new
    specified behaviour, not weakened. A route-policy registry
    (`scope.ROUTE_POLICIES`) declares roles + scope + CSRF for every
    endpoint, and a test enumerates `app.url_map` against it so a
    future route cannot ship without a conscious scope decision.
15. **Notification secrets + test-only private override (Phase 3).**
    Channel secrets (bot token, webhook URL, SMTP password, plus the
    channel name) live only as Fernet ciphertext under
    `SIEM_ENCRYPTION_KEY` (new pinned dep `cryptography>=44,<52`;
    51.0.1 installed/verified). Saving a channel without a valid key
    is refused; secrets are masked in the UI and scrubbed from
    errors/logs/audit. Routing never decrypts: the secondary
    (escalation-only) flag is encoded in `user_scope`
    (`global`/`target`, optional `:secondary` suffix), so a broken
    secret fails only at delivery, never at enqueue/ingest.
    `SIEM_NOTIFY_ALLOW_PRIVATE=1` permits an http loopback webhook
    endpoint for local fake-server tests and is honoured ONLY when
    the resolved config has TESTING true, only for the exact
    configured endpoint (redirect targets always face the full
    public guard), and never via CLI/production worker. Alternative
    rejected: a general "allow private webhooks" setting (SSRF hole
    waiting for a config typo).
16. **Notification routing/visibility (Phase 3).** Global channels
    (NULL target) are Admin-managed and visible only to Admins;
    target channels are visible to users assigned that target, but
    test/toggle/delete require creator-or-Admin; Viewers read-only.
    Low severity always aggregates into the hourly digest (never
    sent singly); quiet hours defer below-critical sends to the
    window end instead of dropping them; critical bypasses quiet
    hours. Secondary channels receive only ack-SLA escalations.
    Synthetic incidents still notify, labelled `(synthetic)`:
    skipping them would let a payload flag suppress alerting.
    Alternative rejected: dropping quiet-hours messages (silent
    alert loss) and suppressing synthetic notifications.
17. **Severity never downgrades on dedup update (Phase 3).**
    `_upsert_incident` now keeps the maximum severity (risk already
    did), which makes `severity_escalated` a clean transition and
    stops a later low-severity repeat from quietly downgrading a
    critical story. Notifications enqueue inside the incident's
    transaction on create/escalate only; enqueue errors are audited
    (error class only) and swallowed so ingest stays 202.
    Alternative rejected: notifying on every repeat (alert spam) or
    after commit (crash window loses the notification).
18. **Worker lease + at-least-once delivery (Phase 3).** A generic
    `worker_leases` table (name/owner/expiry/heartbeat) guards the
    single delivery thread; the app starts it unless TESTING or
    `SIEM_NOTIFY_WORKER=0`. `process_outbox_once()` (tests/CLI/
    test-send), `run_once()` (escalation check + delivery) and
    `drain()` (graceful-drain hook; SIGTERM wiring is Phase 9) all
    take the same lease. Delivery is at-least-once: a crash between
    send and bookkeeping can repeat one message after lease expiry.
    SMTP relays on private addresses are allowed (operator's own
    mail infrastructure); the SSRF public-address guard applies to
    webhook URLs and the fixed Bot API host.
19. **Enrichment is local-first and fail-open (Phase 4).** Geo/ASN
    data comes from local MMDB files under `<data dir>/geoip/`
    (either common record shape), cached per public IP; absent or
    corrupt files degrade to an honest "enrichment unavailable"
    and ingest/detection are unchanged. Private/reserved IPs are
    never looked up, cached or sent anywhere. Country precision is
    the default and stores no coordinates anywhere (events or
    cache); `SIEM_GEO_PRECISION=city` stores rounded lat/lon and
    enables distance/speed impossible travel, otherwise the
    country-change-within-N-minutes variant runs. The hosting flag
    is a documented approximate heuristic (ASN list + org keywords
    in `enrich.py`). `maxminddb==3.3.0` pinned; files are opened
    with MODE_MMAP and MODE_FILE/MODE_MEMORY fallbacks because
    MODE_AUTO's extended mmap fails on some filesystems/small
    files (observed with the generated test fixture). Alternative
    rejected: a per-event external geo API (privacy + ingest
    latency + a hard dependency for a hint).
20. **Geo rules + allowlist (Phase 4).** The five geo login rules
    register via `register_rule` in monitor mode, run on
    successful logins only, per target+user, with Arabic+English
    reasons and MITRE T1078. New-country/new-ASN need a baseline
    (default ≥10 prior logins whose earliest is ≥14 days before
    the current login; env-tunable). The Admin allowlist is
    per user/IP, optionally per rule and per target, always with
    reason + expiry, audited, and expiry is compared with the
    event's received time so replayed history is consistent.
    Alternative rejected: suppressing by username alone with no
    expiry (a permanent blind spot).
21. **Reputation triggers and budget (Phase 4).** Local
    blocklist/Tor-exit lists (env-configured https URLs, SSRF-safe
    fetch reusing the Phase 3 guard, range-indexed in SQLite, only
    a URL hash stored) are checked first. The external provider is
    opt-in (`SIEM_REPUTATION_EXTERNAL`, default off), consulted
    only after an incident-creating ingest commits or on an
    analyst's on-demand refresh — never per event, never for
    monitor-mode hits, never for non-global IPs, only the IP
    itself sent, timeout hard-capped at 3s, hard daily budget
    counter (default 900, spent even when the request then fails).
    Putting the lookup after commit keeps a slow provider out of
    the ingest transaction; deduped incident updates may re-check,
    but the verdict cache (positive 3d / negative 12h) makes that
    a local read. Alternative rejected: lookup inside
    `_upsert_incident` (holds the SQLite writer lock during HTTP).
22. **Provider names stay functional-only (Phase 4).** The only
    provider identifiers in code are the env var names, the
    `maxminddb` library, the MMDB format, the licence attribution
    string (shown only while such a database is in use), and the
    download/check endpoint + edition identifiers inside
    `enrich.py` that the CLI cannot work without. Docs name the
    provider only in the licence/terms-review notes. UI copy says
    "local geo database" / "external provider" throughout.
23. **Risk points formula + no double-counting (Phase 5).**
    `points = round(risk_score × rule_weight × severity_multiplier
    × entity_factor × criticality)` with weights in the versioned
    `rules/risk_weights.json` (default weight 0.4, severity
    0.5/0.75/1.0/1.25, entity factors user/ip 1.0, service 0.25;
    honeytoken 0.8 (nearly crosses alone; a single incident still never crosses by itself), login story 1.25, AI 0.75, statistical 0.5).
    One high incident ≈ 32 user/IP points, so no single incident
    crosses the default threshold (100) alone. Awarded at the
    `_upsert_incident` choke point: full points on creation, only
    the delta on severity escalation (minimum 1), nothing on a
    plain dedup repeat; monitor hits award full shadow points
    first, then a quarter of base per repeat capped at 2× base per
    story. Shadow points never alert. A missing/invalid weights
    file logs and falls back to these defaults; ingest never
    crashes on tuning config. The criticality multiplier is a
    defensive Phase 7 hook (1.0 until an assets table exists).
    Alternative rejected: awarding on every dedup repeat (one noisy
    story would manufacture a threshold crossing by itself).
24. **Risk thresholds + incident identity (Phase 5).** Decayed
    score (half-life `SIEM_RISK_HALF_LIFE_HOURS` default 12,
    window `SIEM_RISK_WINDOW_DAYS` default 7) ≥
    `SIEM_RISK_THRESHOLD` (default 100), OR ≥
    `SIEM_RISK_TECHNIQUES_24H` (default 3, 0 disables) distinct
    MITRE techniques in 24h. Only each detection's **primary**
    technique counts (one multi-technique story cannot
    self-trigger), and technique diversity applies to user/IP
    actor entities only — a service aggregates many actors, where
    varied techniques are expected, so services alert on score
    only. One open `risk_threshold` incident per entity + target,
    updated in place (severity never downgrades, `risk_score`
    keeps the peak clamped to 100, reasons show the current
    decayed score + top contributors, Arabic + English); closed =
    CONTAINED/FALSE_POSITIVE, after which a crossing opens a fresh
    incident. Risk incidents never award points and are not
    demotable to monitor (they aggregate already-enforced
    detections; tune via threshold/weights). Creation/escalation
    notify via the Phase 3 outbox in the same transaction; award
    failures are audited and swallowed so ingest stays 202.
25. **Risk UI replaces the summed-risk card (Phase 5).** The
    Overview "Entity risk" card (summed incident risk over the
    selected window) is replaced by the **Top risky entities**
    decayed-points leaderboard (per target + entity, shadow score
    labelled separately) so the page never shows two conflicting
    risk numbers for the same entity; the old aggregate remains in
    `_soc_stats` for compatibility but is no longer rendered. No
    new routes: leaderboard rides the existing scoped Overview +
    `/api/stats`, contributors ride the existing scoped incident
    detail, so `scope.ROUTE_POLICIES` needs no new entries.
    `risk.entity_risk(conn, scope, type, key)` is the Phase 6 API.
26. **Entity pages never confirm out-of-scope existence (Phase 6).**
    `/entities/user|ip|service/<key>` returns HTTP 200 with the
    same honest empty state when the entity has no data in the
    viewer's scope, whether it was never seen or only seen on
    unassigned targets — including unknown service names and
    malformed IPs. Geo/reputation render only when scoped data
    exists and are read from stored fields/caches (no network, no
    writes on a page view). Why: a 404-vs-200 split, or a geo
    lookup for an unseen IP, would be an existence oracle across
    scopes. Alternative rejected: 404 for out-of-scope entities
    (correct for incident detail, where the id itself is the
    secret; wrong here, where the analyst typed the key).
27. **Mini query syntax is allowlisted and fail-closed (Phase 6).**
    Any `word:` token switches the search box to query syntax and
    then every term must be a valid `field:value`; unknown
    fields/operators/values are a clear bilingual error and
    nothing runs (no partial execution). Fields map to trusted
    column literals per view (`type:` = event type on Events,
    detection method on Incidents; `category:` = web pattern on
    Events, attack-type code on Incidents; `severity:`/
    `disposition:` incidents-only because events carry neither).
    Values are always bound parameters; LIKE wildcards in text
    search are escaped. Plain text without `field:` tokens keeps
    the pre-Phase-6 free-text behaviour. Exact `user:` pivots do
    not substring-match (the legacy username box remains a
    substring search, saved as `user:~value`).
28. **Saved-search sharing intersects scopes, running never widens
    (Phase 6).** A shared search is visible only when the
    viewer's assigned-target scope intersects the search's
    effective targets (its `target:` filter if present, else
    every target its owner can currently see; all targets for an
    Admin owner). Running goes through the normal search box, so
    the viewer's scope clause always applies. Owner-only
    edit/delete (visible-but-not-owner = 403, invisible = 404),
    Viewers run shared searches but cannot save, and saving a
    search naming an out-of-scope target is refused. Relative
    times stay relative in the stored filter JSON.
29. **Timeline keyset order + index migration backup (Phase 6).**
    The unified timeline orders by (timestamp, kind rank
    incident>risk>event, id) descending — events by received_at,
    incidents by first_seen, risk points by ts — with an opaque
    cursor; newer inserts land before the cursor so paging never
    duplicates/skips. Phase 7 notes join as a fourth kind.
    `db.EXPECTED_INDEXES` makes a database missing Phase 6
    indexes count as needing migration, so index creation happens
    inside the existing pre-migration rotated backup like table
    and column changes. The index DDL runs after column
    migrations (an old database may lack indexed columns when the
    schema script runs), and migration now also adds any missing
    base entity columns (username/source_ip/received_at/
    target_id/first_seen) additively first.

30. **Case fields frozen at creation; backfill is honest about
    unknowns (Phase 7).** Priority derives from severity at
    creation and is editable after; SLA ack/resolve dues are
    computed once from the creation severity and never move on
    escalation (reopening restarts only the resolve clock).
    Acknowledgement = first disposition leaving OPEN, the same
    definition Phase 3 escalation uses. Upgrade backfill derives
    detected/first-evidence/acked/contained/resolved/reopened
    from `first_seen`, linked events and `triage_history`, and
    leaves NULL where history cannot prove a time (a pre-Phase-7
    closure with no triage row has no `resolved_at`; MTTR
    excludes it rather than estimating). The evidence snapshot
    is captured at creation and never rewritten; older incidents
    show current evidence labelled as such. Notes are
    append-only by DB trigger like the audit log, and retention
    purge retains noted incidents. Alternative rejected:
    recomputing SLA dues on escalation (moving goalposts make
    breach metrics meaningless).
31. **SLA breach is a one-shot record beside Phase 3 escalation
    (Phase 7).** `check_sla_breaches` notifies once per breached
    clock (deduped by due time, primary + secondary) for every
    severity, while Phase 3 ack escalation keeps re-notifying
    critical/high every interval. Both run in the worker tick
    and `cases-check` CLI. Breach = late or currently overdue
    ack/resolve; the badge stays after a late resolution so the
    record is visible. Low-severity breach mail follows the
    hourly digest like other low notifications.
32. **Only confirmed assets have effects; criticality/3
    (Phase 7).** Ingest (and migration, from stored events)
    auto-discovers (target, generic service) assets unconfirmed
    with a visible warning; discovery alone changes nothing.
    After Admin confirmation, criticality scales risk points by
    criticality/3 (default 3 neutral) for every entity of a
    detection on that service — wiring the Phase 5 hook to the
    real table — and very critical assets (5, or >=4 with
    payment/pii data) floor specified rules at high
    (`cases.SEVERITY_FLOOR_RULES`, `SIEM_ASSET_SEVERITY_FLOOR`
    toggles, never downgrades, shadow hits included). Assignees
    must be Admin/Analyst users who can see the target.
33. **Silence starts in monitor mode (Phase 7).** `source_silent`
    follows the Phase 1 rule for new alerting rules instead of
    enforcing immediately: silence false-alarms during deploys,
    outages and connector restarts, and the shadow hits on the
    Rules page let an Admin verify heartbeat expectations before
    promotion. Confirmed assets only; threshold = expected
    heartbeat x `SIEM_SILENCE_MULTIPLIER` (default 3); one open
    incident per asset; maintenance windows suppress opening;
    resumed activity auto-resolves with a system note (checked
    on ingest and periodically); a manually closed silence
    incident stays closed until activity resumes and stops
    again. A target-wide heartbeat without a service tag does
    not count as service activity.

34. **MFA enforcement is opt-in and pending sessions grant nothing
    (Phase 8).** `SIEM_REQUIRE_MFA=off|admin|admin_analyst|all`
    defaults to `off`, so an upgrade can never lock out the only
    Admin; an unrecognised value also falls back to `off` with a
    startup warning (a typo must not lock everyone out).
    Enforcement happens after password success: a required user
    without MFA, and any user with MFA, gets a pending session
    (`mfa_pending_*`, no `user_id`, `g.user` stays None) that can
    reach only the enrolment/challenge pages and logout — every
    authenticated route redirects there and APIs return 401.
    A full session that predates enrolment or the requirement
    being switched on is converted to pending on its next
    request. The first-Admin setup flow goes through the same
    gate. Alternative rejected: letting a required user browse
    with a banner until they enrol (the requirement would be
    advisory), and defaulting to `admin` (lockout on upgrade).
35. **MFA secret storage, recovery codes, no QR (Phase 8).** The
    TOTP secret is shown once at enrolment and stored only as
    Fernet ciphertext under the existing `SIEM_ENCRYPTION_KEY`;
    the Fernet handling was extracted from `notify.py` into
    shared `secretbox.py` so channel secrets and MFA secrets use
    one code path (notify keeps its names/messages). Enrolment
    activates only after a valid code; pending secrets expire in
    15 minutes. Recovery codes (10, ~59 bits each) are stored as
    salted SHA-256 hashes — a slow KDF would only add a DoS lever
    on the login path for high-entropy codes — shown once,
    single-use, regeneration invalidates all old codes. No QR
    code is rendered (would need a new dependency or a hand-rolled
    encoder); the manual secret + `otpauth://` URI work with
    every authenticator app. `pyotp==2.9.0` pinned. If the
    encryption key is lost/rotated, TOTP verification says so
    honestly, recovery codes still work, and disable (password +
    recovery code) + re-enrol is the path back.
36. **Step-up scope and disable/regenerate gate (Phase 8).**
    Fresh proof (`SIEM_STEPUP_MINUTES`, default 10; login and
    enrolment count as fresh) gates: target key create/rotate/
    revoke, all user-management POST actions (incl. MFA reset),
    notification-channel create/test/delete (secret-setting/
    using actions; the enable toggle is not gated), rule promote
    AND demote, asset confirm/edit, maintenance create/delete.
    Only users with MFA enrolled are gated; required-but-not-
    enrolled users are forced to enrol first, not-required users
    keep prior behaviour. The original POST is never replayed:
    after confirming, the user returns to the referring page
    (same-site validated, no open redirect) and repeats the
    action. Disabling MFA and regenerating recovery codes always
    require password re-entry AND a fresh TOTP/recovery code,
    not merely a fresh step-up timestamp — a stolen session
    inside the step-up window still cannot remove MFA without
    the password and a code. Disabling while one's role requires
    MFA immediately forces re-enrolment.
37. **MFA attempt limiting + replay + reset (Phase 8).** Failed
    codes are persisted in `mfa_attempts` and capped per user
    AND per source IP (default 5 per 15 minutes; correct codes
    are refused with 429 while capped; success clears the user's
    failures, not the IP's). Replay protection is a stored
    `last_used_counter`: an accepted code's time-step must be
    strictly newer, checked with a conditional UPDATE so a
    concurrent replay loses. Admin reset (Users page, step-up
    gated, audited, self-reset refused there) and the local-shell
    `mfa-reset --confirm` CLI break-glass both delete enrolment +
    recovery codes and bump `session_version`, signing out every
    session of that user. Login `next` handling was hardened to
    same-site paths only (the old `startswith('/')` allowed
    protocol-relative open redirects).
38. **Scheduled backups default on; rotation never touches manual
    or safety copies (Phase 9).** One backup daily at
    `SIEM_BACKUP_HOUR` (server local time, catch-up on start),
    7 daily + 4 weekly rotation over `siem-auto-*` files only;
    pre-migration (keep-5), pre-restore and manual backups are
    never rotated and the last scheduled backup is never
    deleted. Why default on: the backups directory already exists
    for migration snapshots and a missed backup is the data-loss
    path; rotation bounds disk use. Alternative rejected:
    opt-in backups (the deployments that most need them never
    opt in) and age-based deletion (a long outage would delete
    the only copies). Retention likewise became automatic daily
    when `SIEM_RETENTION_DAYS` is set (backup first, then
    batched per-class deletes, audit/notes never) — documented
    prominently because it changes manual-purge behaviour.
39. **Backup encryption key is separate; off-box client is
    optional (Phase 9).** `SIEM_BACKUP_ENCRYPTION_KEY` is
    distinct from `SIEM_ENCRYPTION_KEY` so a backup file + the
    channel/MFA key never combine into a full database, and the
    key must live off-server. The S3-compatible upload client
    (`boto3`) is imported only at upload time and is not in
    requirements; a separate least-privilege write-only identity
    + bucket versioning are the documented deployment shape.
    Local backup success is never undone by an upload failure.
    Alternative rejected: reusing the encryption key (one leak
    opens everything) and a hard dependency for an opt-in
    feature.
40. **Schema version stamp + ops_state (Phase 9).**
    `PRAGMA user_version` is stamped to 9 by migrations (existing
    databases carry 0; stamping happens inside the pre-migration
    backup; a higher version is never downgraded) and shown on
    the Admin status page/API. Operational timestamps live in
    the additive `ops_state` table, not counters (which are
    integers) and not files (which would not survive restore
    semantics). `/health` stays minimal ok/degraded; detailed
    status is Admin-only and audited per view.
41. **SIGTERM handler re-raises (Phase 9).** Installed only in
    the serving path (never TESTING, main thread only): stop
    accepting (503 except `/health`), drain the outbox briefly,
    release the scheduler lease, checkpoint WAL, audit, then
    restore the default handler and re-raise so gunicorn/
    waitress exit semantics are unchanged. Alternative rejected:
    swallowing the signal and exiting from the handler (fights
    the server's own graceful shutdown) and an atexit hook (does
    not run on SIGTERM by default).
42. **No `.env.example` in the repo** (operator correction, Phase 9): the
    file was deleted by the operator and must never be re-added. The server
    `.env` is created manually with a random `SIEM_SECRET_KEY`
    (`SIEM_DOMAIN` when ready, `SIEM_COOKIE_SECURE=1` only with HTTPS).
    Docs that told the reader to copy an example file were rewritten.
43. **Cost-abuse starts in monitor mode; budget is per asset
    (Phase 10a).** The five Denial-of-Wallet rules register via
    `register_rule` in monitor mode like every new alerting rule;
    usage baselines need shadow evidence before they page anyone.
    `cost_estimate` is the sender's own estimate in its billing
    unit — the dashboard never prices usage — and the daily budget
    lives on the asset (`assets.daily_budget_cost`, blank = none)
    so the usage-vs-budget panel and the budget rule read the same
    number. Alternative rejected: pricing usage server-side from a
    rate table (invents vendor pricing and drifts from the bill).
44. **Self-test key rotation + in-process test client (Phase
    10b).** The internal self-test target's key is rotated every
    run: fresh secret in memory, salted hash stored exactly like
    other target keys, revoked at the end, plaintext never stored
    or shown. Events go through the real ingest route via Flask's
    in-process test client (no loopback socket, no external
    contact). The internal notification channel exists only so the
    outbox assertion is real; the delivery worker never sends to
    it, and a real test message goes only to Admin-marked
    selftest-enabled channels. Self-test data is excluded from
    KPIs, exports, case metrics, risk leaderboards, rule-quality
    stats and user scopes. Alternative rejected: storing an
    encrypted self-test secret for reuse (a standing credential
    for a synthetic target) and HTTP loopback (port/proxy failure
    modes that say nothing about the pipeline).
45. **Audit chain serialization + honest unsigned checkpoints
    (Phase 10d).** `db.audit()` updates the single
    `audit_chain_state` row first, taking SQLite's write lock, so
    parallel writers serialize and cannot fork the chain; the
    state rolls back with the caller's transaction. Genesis is
    documented (`genesis:SHA-256("siem-audit-genesis-v1")`);
    pre-chain rows are never rewritten. Daily checkpoints are
    HMAC-signed only when `SIEM_AUDIT_CHECKPOINT_KEY` is set;
    otherwise they are stored unsigned-but-hashed with `signed=0`
    and labelled unsigned everywhere — never presented as signed.
    Alternative rejected: retro-chaining old rows at migration
    (rewriting history to prove history) and refusing checkpoints
    without a key (an unsigned head hash still catches casual
    edits; honesty about its strength is the safeguard).
46. **Web honeytoken enforces immediately (Phase 10e).** This is
    the one deliberate exception to new-rules-start-in-monitor: a
    decoy path/key has no legitimate use, so a match is
    zero-false-positive by construction and a shadow period would
    only delay a P1. The rule is still demotable by an Admin, and
    `SIEM_HONEYTOKENS_ENABLED=0` disables matching. Decoy keys are
    stored only as SHA-256 hashes. Alternative rejected: monitor
    mode first (collects shadow hits of certain attacks while
    nobody is notified).
47. **Chat ack button skipped (Phase 10g).** Not implemented.
    Webhook mode is technically possible without polling, but it
    compromises the security model: acknowledgement is a
    state-changing triage action, and a chat callback would move
    it outside the dashboard session, MFA/step-up and CSRF model,
    tie identity to a chat account (group-chat buttons are
    pressable by every member; linking codes mitigate but do not
    restore dashboard auth), and add a new unauthenticated inbound
    webhook surface whose secret-token handling cannot be verified
    locally against the real service/proxy. Ack-SLA escalation
    already re-notifies with a deep link; acknowledgement happens
    in the dashboard with full authentication. Alternative
    rejected: signed-callback webhook ack (signature proves the
    button was ours, not that the presser is the analyst with a
    fresh second factor).
48. **English-only application, grouped SOC navigation, visibility
    as its own signal (v4 Phase 2, supersedes the bilingual parts
    of earlier decisions).** UI, navigation, notifications,
    incident summaries, detection explanations, newly stored
    reasons, errors, system messages and user-facing docs are
    English only; `docs/*_AR.md` are deleted (git history
    preserves them) and README links fixed. Historical bilingual
    stored records are never rewritten: presentation strips the
    legacy `AR:` segment / `EN:` prefix (and the Arabic-script
    range is built from code points in `detection.present_text`,
    so no Arabic literal exists in source), while analyst-written
    notes are shown exactly as written. Navigation is grouped
    Monitor / Investigate / Detect / Manage / System, mapping
    existing routes to those labels with URLs unchanged, plus
    scoped landing pages `/entities`, `/cases`,
    `/threat-intelligence`, `/mitre`, `/data-sources`. Incident
    risk, security visibility and detection health are separate
    Overview indicators; missing/stale telemetry renders an
    explicit "Insufficient Security Visibility" state instead of
    a reassuring risk 0. Overview and case metrics aggregate in
    SQL over the selected window (schema v11 adds additive
    indexes only, through the existing pre-migration backup);
    the ingest contract is unchanged.
49. **Detection & investigation honesty (v4 Phase 3, schema v12).**
    - **Rule catalog as data** (`siem_dashboard/catalog.py`): all 73
      registered rules (including the previously unregistered
      `risk_threshold`, now registered and locked because it
      aggregates already-enabled detections) have exactly one catalog
      entry — description with famous name + simple explanation,
      severity, OWASP category, MITRE, required telemetry types and
      fields, conditions, thresholds/env vars, window, correlation
      grouping, cooldown, false-positive considerations. A test
      enforces registry/catalog set equality and that table-driven
      DB/web entries mirror the code tables. Rules, OWASP and MITRE
      views consume the catalog; it is descriptive metadata, never a
      second implementation.
    - **Three rule states**: Enabled / Monitor / Disabled. Disabled
      is a flag beside the existing `mode` column because additive
      migration cannot widen the old CHECK constraint; disabled rules
      do not fire at all (no incident, shadow hit, risk points or
      notification). State changes are Admin-only, CSRF + step-up,
      and audited with the previous state. Monitor→Enabled keeps the
      monitor-period guard; disabling preserves the underlying mode
      and monitor start, so disable→enable cannot skip the guard.
    - **Insufficient Telemetry**: a rule whose required event types,
      service tag or fields have never been received in scope
      (self-test excluded; Admin view is global) is labelled
      Insufficient Telemetry on Rules, OWASP and MITRE views and in
      detection health. It means "blind", never "safe". Recency and
      staleness remain Security Visibility's job.
    - **Correlation**: dedup bucket by `received_at` (UTC calendar
      day, or fixed buckets via `SIEM_DEDUP_WINDOW_HOURS`); web burst
      window via `SIEM_WEB_PATTERN_WINDOW_MINUTES` (default 10).
      Optional additive ingest fields `session_id` (stored only as a
      SHA-256 hash; splits grouping by session) and `request_id`
      (bounded, redacted; recorded in the grouping explanation,
      does not split grouping). Absent fields preserve prior
      behaviour exactly. Every incident stores a grouping explanation
      shown on its detail page. Repeat handling: active incident
      updates; RESOLVED incident reopens (new evidence after a
      verdict); CLOSED incident opens a fresh generation so the
      closed verdict and history stand. Silence is the exception: a
      manually resolved/closed silence incident suppresses re-opening
      for the same silence period.
    - **Lifecycle**: New → Acknowledged → Investigating → Resolved →
      Closed, guarded transitions, acknowledgement timestamp separate
      from status (first touch, kept across reopens). Resolve/close
      require a classification (False Positive / Benign True Positive
      / Confirmed Security Incident) and a written explanation;
      reopening requires a reason and restarts the resolve SLA clock.
      `status` is authoritative; legacy `disposition` is a synced
      mirror for old filters/exports, and the legacy triage form maps
      onto the lifecycle (CONTAINED → Resolved/confirmed,
      FALSE_POSITIVE → Resolved/false-positive, OPEN from resolved
      → reopen to Investigating, never back to unacknowledged New).
      Migration mapping: OPEN without ack → New; OPEN with ack →
      Acknowledged; INVESTIGATING → Investigating; CONTAINED →
      Closed + confirmed; FALSE_POSITIVE → Closed + false positive;
      legacy `closed_at` = known `resolved_at`; no explanation is
      fabricated. Assignment notifies through the existing notify
      outbox (target/global channels; no per-user channel exists).
      Incident detail has one merged timeline plus a per-incident
      audit history (exact incident-id matching).
    - **OWASP evidence states**: suspicious / attempt / confirmed,
      stored per incident and never downgraded on repeat. Confirmed
      is reserved for rules where the logged event is itself the
      harmful action or success is directly evidenced; a
      high-confidence web pattern is an attempt whatever the HTTP
      status (200/403/500 prove nothing about exploit success);
      low-confidence stays suspicious. The overview panel is
      telemetry-aware (watched / partial telemetry / Insufficient
      Telemetry / not visible in logs) and A08 now honestly covers
      sender-reported integrity verdicts (webhook signature
      failures, duplicate deliveries) instead of claiming "not from
      logs" while payment rules existed.
    - **MITRE**: observed (non-synthetic, synthetic separated),
      rule coverage with required telemetry, gaps, last observed,
      and tested coverage only from actual pipeline self-test
      evidence — otherwise labelled "no self-test evidence", never
      fabricated. Tactic map fixed for T1496 (Impact) and T1562.001
      (Defense Evasion).
    - **Rule quality**: fires = deduped stories on both sides
      (incidents + shadow-hit stories); raw shadow repeats shown
      separately. TP = confirmed, FP = false positive, benign true
      positive counted separately (neither TP nor FP, excluded from
      the FP-rate denominator). FP rate needs at least 5 decided
      TP/FP incidents before it is shown.
    Schema v12 is additive only (new columns/indexes) through the
    existing pre-migration backup; Admin, target, API key and
    incidents survive (migration test on a disposable copy). The
    ingest contract is unchanged apart from the two optional fields
    above. Nothing blocks automatically in any state.
50. **AI, risk & analytics honesty (v4 Phase 4, schema v13).**
    - **Lab/production isolation**: lab training/evaluation use
      isolated lab artifacts only (`origin: lab`, separate paths);
      lab training can never overwrite the production artifact
      (regression test hashes production before/after). Promotion
      to production is explicit, validated (zero synthetic, zero
      incident-tied, floored gates proven from recorded validation,
      matching features, contamination in bounds), Admin + step-up
      + confirmation, audited including refusals, and never changes
      rule state. This supersedes the old lab-writes-production
      behaviour.
    - **AI rule Monitor by default** on fresh deployments (shadow
      hits until promoted), superseding the earlier enforce default
      for new deployments; existing production models/runs/incidents
      are grandfathered to Enforce once at first Phase 4 startup
      (audited, marker in `ops_state`), and an Admin-set Monitor is
      never overridden.
    - **Training gates floored**: defaults 2,000 events / 7 days;
      environment/config/caller can never go below 100 events /
      1 day; below-default gates warn loudly in UI, startup log and
      audit. Contamination is configurable
      (`SIEM_AI_CONTAMINATION`, default 0.02, bounded 0.001-0.25)
      and shown separately from the 98th-percentile flagging
      threshold basis. Unique version per training run, artifact
      hash and validation metadata recorded and shown; legacy
      artifacts still load. The unkeyed hash + pickle limit is
      documented: data-directory write access is code execution.
    - **Drift/staleness/explanations**: model age, training period,
      staleness warning (default 30 days) and an event-mix shift
      indicator (total variation distance, unavailable rather than
      invented) are shown. Explanations carry entity, deviation,
      baseline and contributing features and are labelled heuristic;
      rule / statistical / ML / risk kinds are distinguished in UI.
    - **Single-story cap 99** (corrects decision #23's claim, which
      was false for the login story: 92 x 1.25 x 1.25 is about 144):
      one detection's points per entity, creation + escalation
      delta included, cap at 99, so one story alone never crosses
      the default 100 threshold. Weights behind awards are rendered
      on incident/entity pages and Analytics.
    - **Four documented scores** (docs/RISK_SCORING.md): Incident
      Risk, Security Visibility, Detection Health, Overall Posture,
      with formulas/factors in UI. Insufficient visibility withholds
      the posture score under the Insufficient Security Visibility
      label. No score is a probability.
    - **Analytics page** (Admin global, Analyst assigned-scope,
      Viewer excluded): detection quality by `rule_id` with
      confirmed / false-positive / benign-true-positive verdicts,
      latency, duplicates and 14-day trend; precision/recall/F1
      marked unavailable without ground truth. Data quality from
      additive `ingest_quality_counters` (schema v13, pre-migration
      backup, contract unchanged, savepoint-guarded): missing
      fields, parse errors by reason, invalid timestamps,
      duplicates, late/future, dropped 429/413/auth, unknown types,
      per-source health; unattributed counters are Admin-only and
      historical absence is labelled (counters start at deployment).
    - **Chart baselines**: previous-period overlay for bounded
      event-rate windows; adaptive flood panel threshold
      `max(fixed floor, ceil(3 x 24h baseline))` with the detection
      rule keeping fixed env-configurable thresholds, distinguished
      in UI; detector hits grouped by `rule_id` with verdict counts.
51. **Engineering & security hardening (v4 Phase 5, schema v14).**
    - **SMTP SSRF guard** (supersedes the private-relay allowance
      in #18): email hosts must be public names/addresses, every
      resolved IPv4/IPv6 address must be global at connect time,
      the validated address is dialled directly (pinned IP, TLS
      SNI/cert verification against the host name, STARTTLS
      required with no plaintext fallback). Stored channels are
      re-validated at send time. The only exception is an exact
      host in `SIEM_SMTP_ALLOWED_HOSTS` (default empty), which
      may resolve privately and use plaintext — an explicit
      operator SSRF exception for a deliberate internal relay.
    - **Shared rate limiting**: ingest per-key, login
      per-(IP, username) plus a per-IP spraying cap, and setup
      limits are DB-backed fixed-window counters (weighted
      previous window, hashed buckets, pruned), consistent
      across workers/restarts. Login always runs one scrypt
      verify (dummy hash for missing/disabled users). Password
      hashing pins `method='scrypt'`; old hashes still verify.
      Ingest credential failures share one error message.
    - **Durable detection queue**: ingest commits event + queue
      row first (durability before ack, short write transaction),
      model scoring runs outside the writer lock, rule detection
      runs in its own transaction and marks the queue done in
      that transaction. Failure/crash leaves a pending row
      retried on next ingest/startup (bounded, 5 attempts then
      failed + audited). Full async was rejected: the response
      contract (202 + incident ids) and ordering are preserved,
      and SQLite's single writer makes a separate worker queue
      no faster for this scale. Detection window queries are
      SQL-filtered and capped (`SIEM_RECENT_LIMIT`, default
      1000); flood counts are exact SQL aggregates.
    - **Security defaults** (supersedes #34's default): cookie
      Secure auto-on with `SIEM_DOMAIN`/https public URL
      (`SIEM_COOKIE_SECURE=0` dev override), HSTS in that shape,
      Permissions-Policy always, `no-store` on authenticated and
      auth-flow pages. `SIEM_REQUIRE_MFA` defaults to `admin`,
      enforced only when `SIEM_ENCRYPTION_KEY` is configured —
      without it enrolment is impossible, so the requirement is
      not enforced and startup warns; with it, existing Admins
      are forced through enrolment, never locked out.
    - **Key rotation**: MultiFernet — current key encrypts,
      `SIEM_ENCRYPTION_KEY_PREVIOUS` retired keys decrypt only
      (channel + MFA secrets; backup key stays separate).
      Route-policy registry is machine-checked against decorator
      attributes, with documented manual exceptions (public,
      pending-MFA, inline-CSRF handlers). Dependencies are
      pinned; `boto3` is pinned and shipped (supersedes #39's
      optional-library part) so off-box backup cannot fail in
      the image for a missing library. Exports are capped
      (`SIEM_EXPORT_MAX_ROWS`, honest 413) and CSV is streamed.
      Incidents/events use keyset pagination (old `?page=N`
      URLs still work). SSE streams are lifetime-capped
      (`SIEM_SSE_MAX_SECONDS`) with cursor-only polling.
      SQLite pragmas: WAL, `synchronous=NORMAL` (survives app
      crash; OS crash may lose last transactions, never
      corrupts), `busy_timeout=30000`, capped page cache.
    - **Retention stays default-off** deliberately: enabling
      deletion by default on upgrade would silently destroy
      forensic history. Operators set `SIEM_RETENTION_DAYS`
      explicitly; audit rows are never deleted.
    Schema v14 is additive only (rate-limit + detection-queue
    tables, indexes) through the pre-migration backup; Admin,
    target, API key and incidents survive. Ingest contract and
    connector compatibility are unchanged.

52. **Exact v3 design in v4 colours, organised text (2026-12-18).**
    Owner decision after reviewing the v4 restyle and the rejected
    solid-design experiment (`docs/HUMAN_DESIGN_NOTES.md`, historical):
    the design, icons and cards are exactly the old v3 design; only
    the colours differ — v4 charcoal/near-black field with cyan/teal
    accents and red/amber/green semantics (`DESIGN.md` tokens).
    Commits `3e6d4cf` (v3 card design, v4 colours), `e1489c9` (stat
    cards take the old KPI card shape in v4 colours) and `9d9b2b0`
    (exact v3 design and icons in v4 colours, organised text).
    Grouped navigation (Monitor/Investigate/Detect/Manage/System),
    English-only text and all v4 pages/functionality are kept; new
    pages use the same v3 icon family and card shapes. This
    supersedes the "quieter glass" shape notes in the v4 Phase 2
    design section and the solid v5 experiment; the v4 colour and
    shell decisions still stand.
53. **Pre-push audit outcome and merge to main (2026-12-18).**
    Pre-push audit verdict **PASS WITH WARNINGS**; the two Highs —
    incident-lifecycle optimistic locking and HMAC-SHA256 signing of
    AI model artifacts (unsigned legacy artifacts refused when a
    signing key is configured) — were fixed in `37cb82b` with
    regression tests. Remaining warnings are accepted documented
    limitations (no precision/recall without ground truth, one API
    key per target, global `event_id` uniqueness, pickle payload
    under HMAC, unsigned audit checkpoints unless
    `SIEM_AUDIT_CHECKPOINT_KEY` is set, per-process SSE/cache
    bounds). The v4 programme (428 tests, schema v14) was merged to
    GitHub `main` via **PR #1, merge commit `6f7717e`**. Redeploy
    prerequisites stand: `/data` persistent volume first,
    `SIEM_SECRET_KEY` unchanged, `SIEM_ENCRYPTION_KEY` only when
    ready for forced Admin MFA enrolment, internal SMTP relays in
    `SIEM_SMTP_ALLOWED_HOSTS`; `.env.example` remains deleted and no
    secrets are committed.
