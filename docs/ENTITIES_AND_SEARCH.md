# Entity pages, pivoting, saved searches and mini query syntax

Phase 6 of the v3 plan. Everything here is scoped to the targets
assigned to the signed-in user (Admins see all targets), read-only
with respect to monitored systems, and never blocks anything
automatically: pages inform, the analyst decides.


## Entity pages (pivoting)

One page per entity — "pivoting" means jumping from any value you
see (a username, an IP, a service) to everything known about it,
then onward into pre-filtered lists:

- `/entities/user/<username>`
- `/entities/ip/<address>` (IPv4 or IPv6)
- `/entities/service/<generic-service>` — one of
  `frontend/graphql/database/storage/payment/tts/stt`

Header: first/last seen inside your scope, event and incident
counts, open incidents (disposition `OPEN` or `INVESTIGATING`,
top 10 listed), and the current decayed risk score with its
contributors (Phase 5; shadow/monitor-mode points labelled
separately, never counted toward alerting). IP pages also show
geo/ASN and stored reputation verdicts when available, with an
honest "enrichment unavailable" state otherwise (private/reserved
addresses are never looked up). Geo/reputation are read from
stored event fields and caches only — a page view makes no
network call and writes nothing.

Body: peers (top IPs/services for a user, top users/services for
an IP, top users/IPs for a service, counted from your scoped
events) and one unified timeline, newest first: events (by
received time), incidents (by first seen) and risk points,
merged. Ties break by kind then id, so the order is total.
Paging is **keyset** (a cursor naming the last row shown), not
offset: new arrivals land before the cursor, so paging older
entries never duplicates or skips rows. Phase 7 notes will join
the same timeline as a fourth kind.

Every field value links onward: usernames/IPs/services to their
entity pages; event types, severities, attack types (famous name
first, e.g. "Injection", with the internal code only in the
filter), dispositions and targets into pre-filtered
Events/Incidents views using the query syntax below. The same
links exist on the Events/Incidents lists, the incident detail
page and the Overview risk leaderboard.

### No existence oracle

An entity with no data in your scope returns the same honest
empty state (HTTP 200) whether it was never seen or was only
seen on targets you cannot access. The page never confirms
another target's data — including geo/reputation, which are only
shown when scoped data exists. Unknown service names and
malformed IPs get the same empty state.

## Mini query syntax

The Events and Incidents search boxes (and the top-bar incident
search) accept plain text exactly as before, or field filters:

```
user:alice ip:41.32.0.10 type:login_failed after:-24h
severity:>=high category:A03 disposition:OPEN
user:"alice smith" service:frontend target:AlphaSite
```

| Field | Events | Incidents | Notes |
|---|---|---|---|
| `user:` / `username:` | username | username | exact; `user:~ali` = substring |
| `ip:` / `source_ip:` | source IP | source IP | validated, canonicalised |
| `type:` / `event_type:` | event type | detection method (e.g. `type:rule-based`) | |
| `severity:` | — (events have none) | severity | `severity:high`, `>=`, `>`, `<=`, `<`, `!=` |
| `service:` | generic service | generic service | allowlisted names only |
| `target:` / `target_id:` | target | target | numeric id or exact target name |
| `category:` | web attack pattern (`category:sqli`) | attack type code (`category:A03` = Injection) | famous-name labels in the UI |
| `disposition:` | — | `OPEN`/`INVESTIGATING`/`CONTAINED`/`FALSE_POSITIVE` | legacy disposition values, kept for compatibility |
| `status:` | — | `NEW`/`ACKNOWLEDGED`/`INVESTIGATING`/`RESOLVED`/`CLOSED` | v4 incident lifecycle |
| `after:` / `since:` | received at/after | first seen at/after | `-30m`, `-24h`, `-7d`, `-2w`, or ISO date/datetime |
| `before:` / `until:` | received at/before | first seen at/before | same values |
| `text:` | free text | free text | same as plain-text search |

Rules:

- Any `word:` token switches the whole box to query syntax; then
  every term must be a valid `field:value`. Unknown fields,
  operators or values show a clear English error and **nothing
  runs** (no partial execution, zero rows).
- Values with spaces use quotes: `user:"alice smith"`.
- `!=` works on exact-match fields; `~` (contains) only on
  `user:`/`text:`; comparisons only on `severity:`.
- Filters combine with AND, and with the existing dropdown
  filters on the page. The viewer's target-scope clause is
  always ANDed on top.
- User input is only ever a bound SQL parameter. Column names
  come from an allowlist map; LIKE wildcards (`%`, `_`) in text
  search are escaped so they stay literal. Injection attempts
  (`user:"x' OR 1=1 --"`) are exact-match literals that simply
  find nothing.

## Saved searches

Saved searches live in a section on the Events and Incidents
pages (per view kind). A saved search stores the validated
filter list as JSON (`saved_searches(id, owner_id, name,
filter_json, shared_within_scope, created_at)`); relative times
stay relative (`after:-24h` still means the last day when run
next week).

- Create/edit/delete: Admin/Analyst, **owner only**, CSRF +
  audit (`saved_search_create/update/delete`). Viewers can run
  shared searches but cannot save.
- Private searches are invisible to everyone else (404, same as
  missing). Editing/deleting a visible shared search you do not
  own is 403.
- **Sharing, precisely:** a shared search is visible to another
  user only when the viewer's assigned-target scope intersects
  the search's effective targets — its `target:` filter when it
  has one, otherwise every target its owner can currently see
  (all targets for an Admin owner). Admins can see every shared
  search. If the owner later loses the assignment, a no-target
  shared search stops being visible to non-intersecting users.
- **Running never widens scope:** a search runs through the
  normal search box, so the viewer's own scope clause is always
  applied. The same shared search returns different (correctly
  scoped) rows for different viewers.
- Saving a search that names a target outside your own scope is
  refused (it could only run empty for you, and sharing it could
  leak that target's existence).
- Per-user cap: `SIEM_SAVED_SEARCH_MAX_PER_USER` (default 50).

## Indexes and query plans

Additive migration (inside the pre-migration rotated backup;
missing indexes alone also trigger that backup; index DDL runs
after column migrations, adding any missing base entity columns
first, so very old databases migrate cleanly):

- `events(username, received_at)`, `events(source_ip,
  received_at)`, `events(service, received_at)`,
  `events(target_id, received_at)`
- `incidents(target_id, first_seen)`, plus the entity-page
  equivalents `incidents(username, first_seen)`,
  `incidents(source_ip, first_seen)`,
  `incidents(service, first_seen)`
- `saved_searches(owner_id, created_at)`,
  `saved_searches(shared_within_scope, owner_id)`

Verified with `EXPLAIN QUERY PLAN` in `tests/test_phase6.py`
(300 events + 300 incidents, `ANALYZE`): username/IP lookups
plan as `SEARCH ... USING INDEX idx_events_username_received`
(resp. `..._source_ip_received`, `idx_incidents_username_first`,
etc.). Service/target lookups in that fixture match most rows
(one service, one target), so the planner honestly reports
`SCAN ... USING INDEX idx_events_service_received` — the index
is used for ordering; selectivity, not the index, is the limit.
On real data with several targets/services these become
searches.

## Configuration

| Variable | Meaning |
|---|---|
| `SIEM_ENTITY_TIMELINE_PAGE_SIZE` | Entity timeline rows per page. Default `25` (1–100). |
| `SIEM_ENTITY_PEER_LIMIT` | Peer rows per peer list. Default `10` (1–50). |
| `SIEM_SAVED_SEARCH_MAX_PER_USER` | Saved searches per user. Default `50`. |

Invalid values fall back to the defaults.

## Limitations

- Entity identity is the stored username / source IP / generic
  service string: shared IPs aggregate many people, and a
  connector that sends only login outcomes gives login-shaped
  entity pages.
- Peers are counted from events only (incidents/risk are in the
  timeline and header, not the peer counts), labelled as such.
- The timeline orders incidents by first seen; a long-running
  incident that updates later keeps its original position (its
  last-seen time is shown on the open-incidents list).
- Saved-search sharing follows current assignments; there is no
  per-user share list.
