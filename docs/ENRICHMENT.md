# Enrichment: geo/ASN + IP reputation

Optional country / network (ASN) enrichment for actor IPs, five new
geo login rules, and IP reputation from local lists plus an opt-in
external provider. Everything is **fail-open**: with no database
files and reputation at its defaults, ingest and detection behave
exactly as before, and pages honestly say "enrichment unavailable".
Nothing is blocked automatically, ever.

Arabic version: [ENRICHMENT_AR.md](ENRICHMENT_AR.md).

## Local geo databases (MMDB)

- Files live under `<data dir>/geoip/` (`/data/geoip/` in Docker):
  `city.mmdb` and `asn.mmdb` by default, overridable with
  `SIEM_GEOIP_CITY_DB` / `SIEM_GEOIP_ASN_DB`. Either common MMDB
  record shape works (nested country/location/traits, or flat
  country_code/asn), so another MMDB provider's files can be dropped
  in under those names.
- Refresh with the CLI (credentials from the environment only,
  never stored or logged):

  ```bash
  SIEM_MAXMIND_ACCOUNT_ID=... SIEM_MAXMIND_LICENSE_KEY=... \
    python -m siem_dashboard.cli geoip-update
  ```

  The download is verified to open before it atomically replaces
  the current file, and older copies beside it are deleted (only
  the current database is kept, per the licence terms below).
  Schedule it weekly, for example from cron.
- The Admin **Enrichment** page shows each file's presence,
  readability and age. A file older than `SIEM_GEOIP_MAX_AGE_DAYS`
  (default 14) is flagged stale there and in the health detail,
  and an ops notification is enqueued (deduped per file version
  and day) at startup and when the page is viewed. Enrichment
  keeps working with stale data meanwhile.
- Lookups are cached per public IP in `ip_enrichment`
  (`SIEM_GEO_CACHE_TTL_HOURS`, default 168; negative results
  `SIEM_GEO_CACHE_NEGATIVE_TTL_HOURS`, default 24). Private,
  reserved, loopback and documentation addresses are never looked
  up, cached or sent anywhere.

### Licence note (only where legally necessary)

The downloadable databases are MaxMind GeoLite2 databases. Their
licence requires attribution — the dashboard footer shows
"This product includes GeoLite2 data created by MaxMind, available
from https://www.maxmind.com." while such a database is in use —
and requires deleting older copies when you update, which
`geoip-update` does. Read the provider's current licence terms
before use, especially for commercial use, and keep your account
id / licence key in the server environment only.

### Precision and privacy

`SIEM_GEO_PRECISION=country` (default) stores only the country
code, ASN, ASN organisation and a hosting flag per event — no
coordinates anywhere, including the cache. Setting
`SIEM_GEO_PRECISION=city` additionally stores latitude/longitude
rounded to 2 decimals (~1 km) on events and in the cache, which
enables the distance/speed form of impossible travel. Coordinates
are approximate network locations, not a person's location.
Retention follows your event retention purge; expired cache and
reputation rows are deleted by the purge command. Switching back
to country precision stops storing new coordinates; already-stored
coordinates remain until retention deletes those events.

The hosting/cloud flag is a **heuristic**: a list of well-known
hosting/cloud ASN numbers plus organisation-name keywords, in
`siem_dashboard/enrich.py` (`HOSTING_ASNS`). It is approximate —
networks change hands and some hosting ASNs also serve homes.
Treat it as a hint for the analyst, never as proof.

## Geo login rules (monitor mode first)

All five are new rules, so they start in **monitor (shadow) mode**
for `SIEM_RULE_MONITOR_DAYS` and need an explicit Admin promotion
on the Rules page. They run on successful logins with enrichment
data, per target + user, and explain themselves in Arabic and
English with a MITRE T1078 (Valid Accounts) tag:

| Rule | Fires when |
|---|---|
| `impossible_travel` | Consecutive successful logins are >500 km apart at >900 km/h (city precision), or the country changes within `SIEM_GEO_COUNTRY_CHANGE_MINUTES` (default 120, country precision). |
| `new_country_for_user` | First login from a country after at least `SIEM_GEO_NEW_MIN_LOGINS` (default 10) prior logins spanning at least `SIEM_GEO_NEW_MIN_DAYS` (default 14). |
| `new_asn_for_user` | Same baseline, first login from a network (ASN). |
| `login_from_hosting_asn` | Successful login from a hosting/cloud network (approximate, see above). |
| `many_countries_one_user` | At least `SIEM_GEO_MANY_COUNTRIES_1H` (default 3) distinct countries within one hour. |

An Admin **allowlist** (Enrichment page) suppresses a rule for one
user or IP, optionally for one rule and/or one target. Every entry
requires a reason and an expiry, is audited, and stops suppressing
when it expires — use it for known travel and VPN exits.

## IP reputation

Local first, external only if you opt in:

1. **Downloaded lists** (blocklists, Tor-exit lists). Configure
   `SIEM_REPUTATION_LIST_URLS` as comma-separated https URLs,
   optionally labelled (`tor=https://...`, `blocklist=https://...`),
   then refresh daily:

   ```bash
   python -m siem_dashboard.cli reputation-update        # daily cadence
   python -m siem_dashboard.cli reputation-update --force
   ```

   Fetches are SSRF-guarded (https only, no URL credentials, public
   addresses only, re-checked per redirect hop against the exact
   address dialled). Entries are stored as IP/CIDR ranges in
   SQLite; only a hash of each list URL is kept. A failed refresh
   keeps the previous entries and records the failure. The same
   refresh is worker-callable as
   `enrich.refresh_reputation_lists(conn, cfg)`.
2. **External provider** (off by default). Set
   `SIEM_REPUTATION_EXTERNAL=1` and `SIEM_ABUSEIPDB_KEY` to enable.
   A lookup then happens **only** when an incident is created (or
   an analyst presses "Refresh reputation" on an incident) — never
   per event, never for monitor-mode shadow hits, never for
   private/reserved IPs. Only the actor IP address itself is sent:
   never usernames, emails, target names or other event data.
   Timeout is capped at 3 seconds and any failure is swallowed, so
   ingest still answers 202. A hard daily budget
   (`SIEM_REPUTATION_DAILY_BUDGET`, default 900) stops further
   lookups once spent. Verdicts are cached in `ip_reputation`:
   positive for `SIEM_REPUTATION_POSITIVE_TTL_DAYS` (default 3),
   negative for `SIEM_REPUTATION_NEGATIVE_TTL_HOURS` (default 12).

   Before enabling the external provider, **review its terms for
   your use** (including commercial-use limits and attribution)
   and disclose in your own privacy notice that actor IP addresses
   of incident sources are sent to a third-party reputation
   service. That disclosure is the operator's responsibility; the
   dashboard sends nothing while the switch is off.

Geo and reputation verdicts are shown on the incident detail page
(scoped to the incident's target). A missing verdict is shown as
unavailable — it is not a clean bill of health. The stored fields
(`events.geo_*`, `ip_enrichment`, `ip_reputation`) and the
`enrich.enrich_ip` / `enrich.reputation_for_ip` /
`enrich.incident_enrichment` API are what later entity pages and
risk scoring build on.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SIEM_GEOIP_CITY_DB` / `SIEM_GEOIP_ASN_DB` | `<data dir>/geoip/city.mmdb` / `asn.mmdb` | Local MMDB file paths. Absent = enrichment unavailable, nothing else changes. |
| `SIEM_GEO_PRECISION` | `country` | `country` stores no coordinates; `city` stores rounded lat/lon. |
| `SIEM_GEOIP_MAX_AGE_DAYS` | `14` | Database age that flags stale + ops notification. |
| `SIEM_GEO_CACHE_TTL_HOURS` / `SIEM_GEO_CACHE_NEGATIVE_TTL_HOURS` | `168` / `24` | Enrichment cache lifetime (found / not found). |
| `SIEM_GEO_NEW_MIN_LOGINS` / `SIEM_GEO_NEW_MIN_DAYS` | `10` / `14` | Baseline before new-country/new-ASN rules can fire. |
| `SIEM_GEO_COUNTRY_CHANGE_MINUTES` | `120` | Country-change window for impossible travel without coordinates. |
| `SIEM_GEO_MANY_COUNTRIES_1H` | `3` | Distinct countries in one hour that fires the many-countries rule. |
| `SIEM_MAXMIND_ACCOUNT_ID` / `SIEM_MAXMIND_LICENSE_KEY` | — | Download credentials for `geoip-update` only; environment only, never stored. |
| `SIEM_REPUTATION_LIST_URLS` | — | Comma-separated https list URLs, optionally `label=url`. |
| `SIEM_REPUTATION_EXTERNAL` | `0` | Opt-in external reputation lookups. |
| `SIEM_ABUSEIPDB_KEY` | — | External provider key; environment only, never stored or logged. |
| `SIEM_REPUTATION_DAILY_BUDGET` | `900` | Hard daily cap on external lookups (`0` disables them). |
| `SIEM_REPUTATION_POSITIVE_TTL_DAYS` / `SIEM_REPUTATION_NEGATIVE_TTL_HOURS` | `3` / `12` | Reputation cache lifetime (positive / negative). |
| `SIEM_REPUTATION_TIMEOUT_SECONDS` | `3` | External lookup timeout, hard-capped at 3. |

## Tests and fixtures

`tests/test_phase4.py` generates tiny real MMDB files in test setup
with a small writer in the test module (the `maxminddb` library is
reader-only) and reads them back through `maxminddb`; no binary
fixture is shipped and no real download or external lookup happens
in tests — every network path uses an injected fake transport.
