"""GeoIP/ASN enrichment + IP reputation (v3 Phase 4), fail-open.

Everything here is optional and degradable: with no local MMDB
database files and reputation left at its defaults, ingest and
detection behave exactly as before Phase 4. Enrichment never blocks
or fails ingest: local lookups are file reads, the only network
lookup (the opt-in external reputation provider) has a timeout of
at most 3 seconds, runs only when an incident is created or an
analyst asks for it on an incident page, and every failure is
swallowed into an honest "unavailable" result. Private, reserved,
loopback and otherwise non-global addresses are never looked up
locally, never sent anywhere and never cached.

Local databases are MMDB files read with the ``maxminddb`` library.
Two record shapes are understood (the nested country/location/traits
shape and the flat country_code/asn shape used by other MMDB
providers), so either common provider format works. Files live
under ``<data_dir>/geoip/`` by default and are refreshed by the
``geoip-update`` CLI; absent files simply mean "enrichment
unavailable", shown honestly in the UI.

Privacy: by default only the country code, ASN and ASN organisation
are stored per event. Rounded latitude/longitude are stored only
when ``SIEM_GEO_PRECISION=city`` is set deliberately. The external
reputation provider is off by default
(``SIEM_REPUTATION_EXTERNAL=0``); when enabled, only the actor IP
address itself is sent — never usernames, emails, target names or
any other event data. See docs/ENRICHMENT.md.
"""
import base64
import hashlib
import http.client
import io
import ipaddress
import json
import math
import os
import re
import sqlite3
import tarfile
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional
from urllib.parse import urlencode, urljoin, urlsplit

from . import db as dbmod
from . import notify

# Licence attribution required when the downloaded database is used.
# Shown in the UI footer only while such a database file is present.
ATTRIBUTION = ('This product includes GeoLite2 data created by '
               'MaxMind, available from https://www.maxmind.com.')

# Functional download/check endpoints (operational identifiers only;
# credentials come from the environment and are never stored).
_GEO_DOWNLOAD_URL = ('https://download.maxmind.com/app/geoip_download'
                     '?edition_id={edition}&suffix=tar.gz')
_GEO_EDITIONS = {'city': 'GeoLite2-City', 'asn': 'GeoLite2-ASN'}
_EXTERNAL_CHECK_URL = 'https://api.abuseipdb.com/api/v2/check'

CONFIG_KEYS = (
    'DATA_DIR', 'TESTING',
    'SIEM_GEOIP_CITY_DB', 'SIEM_GEOIP_ASN_DB', 'SIEM_GEO_PRECISION',
    'SIEM_GEOIP_MAX_AGE_DAYS', 'SIEM_GEO_CACHE_TTL_HOURS',
    'SIEM_GEO_CACHE_NEGATIVE_TTL_HOURS',
    'SIEM_REPUTATION_EXTERNAL', 'SIEM_ABUSEIPDB_KEY',
    'SIEM_REPUTATION_DAILY_BUDGET', 'SIEM_REPUTATION_LIST_URLS',
    'SIEM_REPUTATION_POSITIVE_TTL_DAYS',
    'SIEM_REPUTATION_NEGATIVE_TTL_HOURS',
    'SIEM_REPUTATION_TIMEOUT_SECONDS',
)

_runtime_config: dict = {}
_reader_cache: dict = {}
_reader_lock = threading.Lock()


def set_runtime_config(overrides: Optional[dict]) -> None:
    """Remember the app's config for enrichment calls made deep
    inside ingest/detection (which have no app handle)."""
    global _runtime_config
    _runtime_config = dict(overrides or {})


class EnrichError(ValueError):
    """Operator-facing configuration/download error (no secrets)."""


def _truthy(value) -> bool:
    return value is True or str(value).lower() in ('1', 'true', 'yes')


def resolve_config(overrides: Optional[dict] = None) -> dict:
    """Effective config: explicit overrides, then the runtime config
    set by the app, then environment, then safe defaults."""
    merged = dict(_runtime_config)
    if overrides:
        merged.update(overrides)

    def pick(key, env_name=None, default=''):
        if merged.get(key) not in (None, ''):
            return merged[key]
        env = os.environ.get(env_name or key)
        return env if env not in (None, '') else default

    def pick_int(key, default, minimum=0):
        try:
            return max(minimum, int(pick(key, default=default)))
        except (TypeError, ValueError):
            return default

    data_dir = str(pick('DATA_DIR', 'SIEM_DATA_DIR', 'data'))
    geo_dir = os.path.join(data_dir, 'geoip')
    precision = str(pick('SIEM_GEO_PRECISION', default='country'))
    if precision not in ('country', 'city'):
        precision = 'country'
    return {
        'data_dir': data_dir,
        'city_db': str(pick('SIEM_GEOIP_CITY_DB',
                            default=os.path.join(geo_dir, 'city.mmdb'))),
        'asn_db': str(pick('SIEM_GEOIP_ASN_DB',
                           default=os.path.join(geo_dir, 'asn.mmdb'))),
        'precision': precision,
        'max_age_days': pick_int('SIEM_GEOIP_MAX_AGE_DAYS', 14, 1),
        'cache_ttl_hours': pick_int('SIEM_GEO_CACHE_TTL_HOURS', 168, 1),
        'cache_negative_ttl_hours': pick_int(
            'SIEM_GEO_CACHE_NEGATIVE_TTL_HOURS', 24, 1),
        'reputation_external': _truthy(pick(
            'SIEM_REPUTATION_EXTERNAL', default='0')),
        # Read from overrides/env only; never stored or logged.
        'external_key': str(pick('SIEM_ABUSEIPDB_KEY', default='')),
        'daily_budget': pick_int('SIEM_REPUTATION_DAILY_BUDGET', 900, 0),
        'list_urls': str(pick('SIEM_REPUTATION_LIST_URLS', default='')),
        'positive_ttl_days': pick_int(
            'SIEM_REPUTATION_POSITIVE_TTL_DAYS', 3, 1),
        'negative_ttl_hours': pick_int(
            'SIEM_REPUTATION_NEGATIVE_TTL_HOURS', 12, 1),
        # Hard cap: a reputation lookup must never stall ingest.
        'timeout': min(3.0, max(0.1, float(pick_int(
            'SIEM_REPUTATION_TIMEOUT_SECONDS', 3, 1)))),
        'testing': _truthy(merged.get('TESTING', False)),
    }


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')


def _parse_iso(value) -> Optional[datetime]:
    try:
        ts = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def public_ip(value) -> Optional[ipaddress._BaseAddress]:
    """The address when it is a globally routable IP, else None.
    Private/reserved/loopback/documentation addresses are never
    enriched, cached or sent anywhere."""
    try:
        ip = ipaddress.ip_address(str(value or '').strip())
    except ValueError:
        return None
    return ip if ip.is_global else None


# ------------------------------------------------------------- MMDB read
def _reader(path: str):
    """Cached maxminddb reader for ``path`` (reopened when the file
    changes), or None when absent/unreadable. Never raises."""
    try:
        stat = os.stat(path)
    except OSError:
        return None
    key = (path, stat.st_mtime_ns, stat.st_size)
    with _reader_lock:
        cached = _reader_cache.get(path)
        if cached is not None and cached[0] == key:
            return cached[1]
        reader = None
        try:
            reader = _open_mmdb(path)
        except Exception:
            reader = None  # corrupt/partial file: degrade, not crash
        old = _reader_cache.get(path)
        if old is not None and old[1] is not None:
            try:
                old[1].close()
            except Exception:
                pass
        _reader_cache[path] = (key, reader)
        return reader


def _open_mmdb(path: str):
    """Open an MMDB file. MODE_AUTO's extended mmap fails on some
    filesystems/small files, so try plain mmap, then file reads;
    raise only when every mode fails."""
    import maxminddb
    last_error = None
    for mode in (maxminddb.MODE_MMAP, maxminddb.MODE_FILE,
                 maxminddb.MODE_MEMORY):
        try:
            return maxminddb.open_database(path, mode=mode)
        except Exception as exc:
            last_error = exc
    raise last_error


def _database_type(path: str) -> str:
    reader = _reader(path)
    if reader is None:
        return ''
    try:
        return str(reader.metadata().database_type or '')
    except Exception:
        return ''


def attribution(cfg: Optional[dict] = None) -> str:
    """Licence attribution to display, or '' when no database that
    requires it is in use."""
    cfg = cfg or resolve_config()
    for path in (cfg['city_db'], cfg['asn_db']):
        if _database_type(path).startswith(('GeoLite2', 'GeoIP2')):
            return ATTRIBUTION
    return ''


# ASN numbers of well-known hosting/cloud/CDN networks. This is a
# heuristic and deliberately approximate: networks change hands and
# some hosting ASNs also serve residential customers. The ASN-org
# keyword check below catches others. Documented in
# docs/ENRICHMENT.md; an allowlist entry is the remedy for a
# false positive, never an automatic block.
HOSTING_ASNS = frozenset({
    16509, 14618,          # large cloud provider
    15169, 396982,         # large cloud provider
    8075, 8069,            # large cloud provider
    13335,                 # CDN / edge network
    14061,                 # VPS hosting
    16276,                 # dedicated hosting
    24940,                 # dedicated hosting
    63949,                 # VPS hosting
    20473,                 # VPS hosting
    9009,                  # hosting
    51167, 12876, 35540,   # hosting
    60781, 59711, 202018,  # hosting
    53667, 46562, 395954,  # hosting
    8560, 46606, 19871,    # hosting
})
_HOSTING_KEYWORDS = ('hosting', 'cloud', 'datacenter', 'data center',
                     'data-center', 'vps', 'colocation', 'dedicated '
                     'server', 'server hosting', 'virtual server')


def is_hosting_asn(asn, org: str = '') -> bool:
    """Approximate hosting/cloud classification (see HOSTING_ASNS)."""
    try:
        if asn is not None and int(asn) in HOSTING_ASNS:
            return True
    except (TypeError, ValueError):
        pass
    text = str(org or '').lower()
    return any(word in text for word in _HOSTING_KEYWORDS)


def _as_int(value) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    match = re.search(r'\d+', str(value or ''))
    return int(match.group()) if match else None


def _as_float(value) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _extract(record) -> dict:
    """Normalise one MMDB record from either common provider shape
    into country/asn/org/lat/lon/hosting fields."""
    out = {'country_code': '', 'asn': None, 'asn_org': '',
           'latitude': None, 'longitude': None, 'is_hosting': None}
    if not isinstance(record, dict):
        return out
    country = record.get('country')
    if isinstance(country, dict):
        out['country_code'] = str(country.get('iso_code')
                                  or country.get('code') or '')
    elif isinstance(country, str) and len(country) == 2:
        out['country_code'] = country
    if not out['country_code']:
        registered = record.get('registered_country')
        if isinstance(registered, dict):
            out['country_code'] = str(registered.get('iso_code')
                                      or registered.get('code') or '')
    if not out['country_code']:
        out['country_code'] = str(record.get('country_code')
                                  or record.get('country_iso') or '')
    out['country_code'] = out['country_code'].strip().upper()[:2]

    location = record.get('location') if isinstance(
        record.get('location'), dict) else {}
    out['latitude'] = _as_float(location.get('latitude',
                                             location.get('lat')))
    out['longitude'] = _as_float(location.get('longitude',
                                              location.get('lon')))
    if out['latitude'] is None:
        out['latitude'] = _as_float(record.get('latitude',
                                               record.get('lat')))
    if out['longitude'] is None:
        out['longitude'] = _as_float(record.get('longitude',
                                                record.get('lon')))

    traits = record.get('traits') if isinstance(
        record.get('traits'), dict) else {}
    asn_obj = record.get('asn') if isinstance(record.get('asn'),
                                              dict) else {}
    if not asn_obj and isinstance(record.get('as'), dict):
        asn_obj = record['as']
    out['asn'] = _as_int(
        traits.get('autonomous_system_number')
        or record.get('autonomous_system_number')
        or asn_obj.get('asn') or asn_obj.get('number')
        or asn_obj.get('id')
        or (record.get('asn') if not isinstance(record.get('asn'),
                                                dict) else None))
    out['asn_org'] = str(
        traits.get('autonomous_system_organization')
        or record.get('autonomous_system_organization')
        or asn_obj.get('organization') or asn_obj.get('org')
        or asn_obj.get('name')
        or record.get('asn_org') or record.get('as_org')
        or record.get('organization') or '')[:200]
    hosting = traits.get('is_hosting_provider',
                         record.get('is_hosting_provider',
                                    record.get('is_hosting')))
    if isinstance(hosting, bool):
        out['is_hosting'] = hosting
    return out


def _lookup_files(ip_text: str, cfg: dict) -> dict:
    """Merge city + ASN database records for one public IP.
    Missing files/records yield empty fields, never an error."""
    merged = {'country_code': '', 'asn': None, 'asn_org': '',
              'latitude': None, 'longitude': None, 'is_hosting': None}
    for path in (cfg['city_db'], cfg['asn_db']):
        reader = _reader(path)
        if reader is None:
            continue
        try:
            record = reader.get(ip_text)
        except Exception:
            continue
        found = _extract(record)
        for key, value in found.items():
            if merged[key] in ('', None) and value not in ('', None):
                merged[key] = value
    if merged['is_hosting'] is None and (
            merged['asn'] is not None or merged['asn_org']):
        merged['is_hosting'] = is_hosting_asn(merged['asn'],
                                              merged['asn_org'])
    return merged


def _shape(row: dict, cfg: dict) -> dict:
    """Apply the precision policy to a lookup/cache row: coordinates
    exist only in city precision, rounded to ~1 km (2 decimals)."""
    lat = lon = None
    if cfg['precision'] == 'city':
        if row.get('latitude') is not None:
            lat = round(float(row['latitude']), 2)
        if row.get('longitude') is not None:
            lon = round(float(row['longitude']), 2)
    return {
        'country_code': row.get('country_code') or '',
        'asn': row.get('asn'),
        'asn_org': row.get('asn_org') or '',
        'is_hosting': (None if row.get('is_hosting') is None
                       else bool(row['is_hosting'])),
        'latitude': lat, 'longitude': lon,
    }


def enrich_ip(conn, ip_value, cfg: Optional[dict] = None,
              now: Optional[datetime] = None) -> Optional[dict]:
    """Geo/ASN enrichment for one IP, cache-first, fail-open.

    Returns None for non-global addresses and when no database is
    available; otherwise a dict (possibly with empty fields when the
    databases have no record — a cached negative). This is the API
    entity pages (Phase 6) will use. Caller commits."""
    cfg = cfg or resolve_config()
    ip = public_ip(ip_value)
    if ip is None:
        return None
    if _reader(cfg['city_db']) is None and _reader(cfg['asn_db']) is None:
        return None  # enrichment unavailable; nothing else changes
    now = now or datetime.now(timezone.utc)
    ip_text = str(ip)
    try:
        row = conn.execute(
            'SELECT * FROM ip_enrichment WHERE ip=?', (ip_text,)
        ).fetchone()
    except sqlite3.OperationalError:
        row = None  # pre-Phase-4 database
    if row is not None:
        expires = _parse_iso(row['expires_at'])
        # A country-precision cache row cannot serve city precision
        # (coordinates were never stored); a city row can serve
        # country precision by filtering coordinates out.
        precision_ok = (cfg['precision'] == 'country'
                        or row['precision'] == 'city')
        if expires and expires > now and precision_ok:
            return _shape(dict(row), cfg)
    try:
        found = _lookup_files(ip_text, cfg)
    except Exception:
        return None
    shaped = _shape(found, cfg)
    positive = bool(shaped['country_code'] or shaped['asn'])
    ttl = (timedelta(hours=cfg['cache_ttl_hours']) if positive
           else timedelta(hours=cfg['cache_negative_ttl_hours']))
    try:
        conn.execute(
            'INSERT INTO ip_enrichment(ip,country_code,asn,asn_org,'
            'is_hosting,latitude,longitude,precision,fetched_at,'
            'expires_at) VALUES(?,?,?,?,?,?,?,?,?,?) '
            'ON CONFLICT(ip) DO UPDATE SET '
            'country_code=excluded.country_code, asn=excluded.asn, '
            'asn_org=excluded.asn_org, '
            'is_hosting=excluded.is_hosting, '
            'latitude=excluded.latitude, '
            'longitude=excluded.longitude, '
            'precision=excluded.precision, '
            'fetched_at=excluded.fetched_at, '
            'expires_at=excluded.expires_at',
            (ip_text, shaped['country_code'], shaped['asn'],
             shaped['asn_org'],
             None if shaped['is_hosting'] is None
             else int(shaped['is_hosting']),
             shaped['latitude'], shaped['longitude'],
             cfg['precision'], _iso(now), _iso(now + ttl)))
    except sqlite3.OperationalError:
        pass
    return shaped


def enrich_event(conn, event, cfg: Optional[dict] = None) -> dict:
    """Store enrichment on one event row (additive columns).
    Fail-open: any problem leaves the event exactly as it was and
    returns {}. Caller commits."""
    try:
        result = enrich_ip(conn, event['source_ip'], cfg)
        if result is None:
            return {}
        conn.execute(
            'UPDATE events SET geo_country=?, geo_asn=?, '
            'geo_asn_org=?, geo_is_hosting=?, geo_lat=?, geo_lon=? '
            'WHERE id=?',
            (result['country_code'], result['asn'], result['asn_org'],
             None if result['is_hosting'] is None
             else int(result['is_hosting']),
             result['latitude'], result['longitude'], event['id']))
        return result
    except Exception:
        return {}


def haversine_km(lat1, lon1, lat2, lon2) -> float:
    """Great-circle distance in kilometres."""
    radius = 6371.0088
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = (math.sin(dphi / 2) ** 2
         + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2)
    return 2 * radius * math.asin(min(1.0, math.sqrt(a)))


# ------------------------------------------------------------ status/age
def _file_status(path: str, cfg: dict,
                 now: datetime) -> dict:
    try:
        stat = os.stat(path)
    except OSError:
        return {'path': path, 'present': False, 'readable': False,
                'age_days': None, 'stale': False, 'database_type': ''}
    age_days = max(0.0, (now.timestamp() - stat.st_mtime) / 86400)
    return {
        'path': path, 'present': True,
        'readable': _reader(path) is not None,
        'age_days': round(age_days, 1),
        'stale': age_days > cfg['max_age_days'],
        'database_type': _database_type(path),
        'modified_at': _iso(datetime.fromtimestamp(
            stat.st_mtime, tz=timezone.utc)),
    }


def status(conn=None, cfg: Optional[dict] = None,
           now: Optional[datetime] = None) -> dict:
    """Enrichment status for the Admin page / health detail:
    database presence, age and staleness, precision, reputation
    switches and budget use. No secrets, no target data."""
    cfg = cfg or resolve_config()
    now = now or datetime.now(timezone.utc)
    city = _file_status(cfg['city_db'], cfg, now)
    asn = _file_status(cfg['asn_db'], cfg, now)
    out = {
        'available': bool(city['readable'] or asn['readable']),
        'precision': cfg['precision'],
        'max_age_days': cfg['max_age_days'],
        'city_db': city, 'asn_db': asn,
        'stale': bool(city['stale'] or asn['stale']),
        'attribution': attribution(cfg),
        'reputation_external': cfg['reputation_external'],
        'external_configured': bool(cfg['external_key']),
        'daily_budget': cfg['daily_budget'],
        'budget_used_today': None,
        'list_sources': [],
    }
    if conn is not None:
        try:
            out['budget_used_today'] = _budget_used(conn, now)
            out['list_sources'] = [dict(r) for r in conn.execute(
                'SELECT source, entry_count, fetched_at, status '
                'FROM reputation_sources ORDER BY source')]
        except sqlite3.OperationalError:
            pass
    return out


def check_geoip_age(conn, cfg: Optional[dict] = None,
                    now: Optional[datetime] = None) -> list:
    """Alert (ops notification) when a present database is older
    than SIEM_GEOIP_MAX_AGE_DAYS. Deduped per file version + day,
    so repeated checks collapse. Caller commits."""
    cfg = cfg or resolve_config()
    now = now or datetime.now(timezone.utc)
    info = status(conn, cfg, now)
    inserted = []
    for label, file_info in (('city', info['city_db']),
                             ('asn', info['asn_db'])):
        if not file_info['present'] or not file_info['stale']:
            continue
        text = (
            f"EN: The {label} geo database is {file_info['age_days']} "
            f"days old (limit {cfg['max_age_days']}). Run the "
            'geoip-update CLI to refresh it; enrichment keeps '
            'working with the old data meanwhile.\n'
            f"AR: قاعدة بيانات الموقع ({label}) عمرها "
            f"{file_info['age_days']} يوم (الحد "
            f"{cfg['max_age_days']}). شغّل أمر geoip-update "
            'لتحديثها؛ الإثراء يعمل بالبيانات القديمة مؤقتاً.')
        try:
            inserted += notify.enqueue(
                conn, 'geoip_stale', severity='medium',
                title='Geo database is out of date', text=text,
                dedup_base=(f"geoip_stale:{label}:"
                            f"{file_info.get('modified_at', '')}:"
                            f"{now.date().isoformat()}"))
        except Exception:
            pass  # alerting must never break the caller
    return inserted


# ------------------------------------------------------- SSRF-safe fetch
def _https_get(url: str, headers: dict, timeout: float,
               transport: Optional[Callable] = None,
               resolver=None, max_bytes: int = 64 * 1024 * 1024):
    """GET an https URL with the Phase 3 SSRF guard: https only, no
    URL credentials, every resolved address public, the exact
    validated address dialled (TLS verified against the host name),
    redirects re-validated per hop. ``transport(url, headers,
    timeout) -> (status, body_bytes)`` is injectable for tests; URL
    shape checks still apply. Returns (status, body)."""
    current = url
    for hop in range(4):
        notify.validate_webhook_url(current)
        parts = urlsplit(current)
        host = parts.hostname or ''
        port = parts.port or 443
        path = parts.path or '/'
        if parts.query:
            path += '?' + parts.query
        if transport is not None:
            status, data = transport(current, dict(headers), timeout)
            resp_headers = {}
            if isinstance(data, tuple):  # (headers, body) variant
                resp_headers, data = data
        else:
            addresses = notify._guarded_addresses(host, port, resolver)
            last_error = None
            status = data = resp_headers = None
            for ip in addresses:
                conn = notify._PinnedHTTPSConnection(
                    host, ip, port, timeout)
                try:
                    conn.request('GET', path, headers=headers)
                    resp = conn.getresponse()
                    data = resp.read(max_bytes + 1)
                    status = resp.status
                    resp_headers = {k.lower(): v for k, v in
                                    resp.getheaders()}
                    break
                except Exception as exc:
                    last_error = exc
                finally:
                    conn.close()
            if status is None:
                raise EnrichError(
                    'connection failed '
                    f'({type(last_error).__name__})')
        if len(data or b'') > max_bytes:
            raise EnrichError('response too large; refusing')
        if status in (301, 302, 303, 307, 308):
            location = (resp_headers or {}).get('location') or ''
            if not location:
                return status, data
            if hop == 3:
                raise EnrichError('too many redirects')
            current = urljoin(current, location)
            # A redirect must not leak credentials to another host.
            if urlsplit(current).hostname != host:
                headers = {k: v for k, v in headers.items()
                           if k.lower() not in ('authorization',
                                                'key')}
            continue
        return status, data
    raise EnrichError('too many redirects')


# ------------------------------------------------------------ geo update
def _extract_mmdb(archive_bytes: bytes) -> bytes:
    """Pull the single .mmdb member out of a downloaded tar.gz.
    Path traversal members are refused; nothing is written here."""
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes),
                          mode='r:gz') as tar:
            members = [m for m in tar.getmembers()
                       if m.isfile() and m.name.endswith('.mmdb')]
            if len(members) != 1:
                raise EnrichError(
                    'download did not contain exactly one database '
                    'file; keeping the current database')
            member = members[0]
            if member.size > 512 * 1024 * 1024:
                raise EnrichError('database file is implausibly '
                                  'large; refusing')
            handle = tar.extractfile(member)
            if handle is None:
                raise EnrichError('cannot read database from '
                                  'download')
            return handle.read()
    except EnrichError:
        raise
    except Exception as exc:
        raise EnrichError(
            f'download is not a readable archive '
            f'({type(exc).__name__}); keeping the current database'
        ) from exc


def _atomic_replace(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically and delete any older
    copies beside it (licence hygiene: only the current database
    is kept)."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = os.path.join(directory, f'.{os.path.basename(path)}'
                       f'.tmp-{os.getpid()}')
    with open(tmp, 'wb') as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    # Remove stale copies of this database (backups, old downloads)
    # so superseded licensed data is not retained.
    stem = os.path.splitext(os.path.basename(path))[0]
    for name in os.listdir(directory):
        if name == os.path.basename(path):
            continue
        if name.startswith(stem + '.') and (
                name.endswith(('.mmdb', '.tar.gz', '.gz', '.bak',
                               '.old'))):
            try:
                os.remove(os.path.join(directory, name))
            except OSError:
                pass


def geoip_update(cfg: Optional[dict] = None,
                 transport: Optional[Callable] = None,
                 account_id: Optional[str] = None,
                 license_key: Optional[str] = None,
                 timeout: float = 60.0) -> dict:
    """Download fresh city + ASN databases and atomically replace
    the local files. Credentials come from the environment
    (SIEM_MAXMIND_ACCOUNT_ID / SIEM_MAXMIND_LICENSE_KEY), are sent
    only as an Authorization header to the download host, and are
    never stored or logged. ``transport`` is injectable for tests;
    this function is never run against a real service in tests."""
    cfg = cfg or resolve_config()
    account_id = account_id or os.environ.get(
        'SIEM_MAXMIND_ACCOUNT_ID', '')
    license_key = license_key or os.environ.get(
        'SIEM_MAXMIND_LICENSE_KEY', '')
    if not account_id or not license_key:
        raise EnrichError(
            'set SIEM_MAXMIND_ACCOUNT_ID and '
            'SIEM_MAXMIND_LICENSE_KEY in the environment first '
            '(never in the repo); nothing was downloaded')
    basic = base64.b64encode(
        f'{account_id}:{license_key}'.encode()).decode()
    headers = {'Authorization': f'Basic {basic}',
               'User-Agent': 'siem-dashboard geoip-update'}
    result = {}
    for label, path in (('city', cfg['city_db']),
                        ('asn', cfg['asn_db'])):
        url = _GEO_DOWNLOAD_URL.format(edition=_GEO_EDITIONS[label])
        status, body = _https_get(url, headers, timeout,
                                  transport=transport)
        if status != 200:
            raise EnrichError(
                f'{label} database download failed with HTTP '
                f'{status}; keeping the current database')
        data = _extract_mmdb(body)
        # Prove the new file opens before replacing the old one.
        probe = os.path.join(os.path.dirname(os.path.abspath(path)),
                             f'.probe-{label}-{os.getpid()}.mmdb')
        os.makedirs(os.path.dirname(probe), exist_ok=True)
        try:
            with open(probe, 'wb') as fh:
                fh.write(data)
            reader = _open_mmdb(probe)
            try:
                database_type = reader.metadata().database_type
            finally:
                reader.close()
        except EnrichError:
            raise
        except Exception as exc:
            raise EnrichError(
                f'downloaded {label} database does not open '
                f'({type(exc).__name__}); keeping the current one'
            ) from exc
        finally:
            try:
                os.remove(probe)
            except OSError:
                pass
        _atomic_replace(path, data)
        result[label] = {'path': path, 'bytes': len(data),
                         'database_type': database_type}
    return result


# -------------------------------------------------------------- allowlist
GEO_RULE_IDS = ('impossible_travel', 'new_country_for_user',
                'new_asn_for_user', 'login_from_hosting_asn',
                'many_countries_one_user')


def allowlist_suppresses(conn, *, target_id, username: str,
                         source_ip: str, rule_id: str,
                         at: Optional[datetime] = None) -> bool:
    """True when an unexpired Admin allowlist entry covers this
    user/IP + rule (+ target, when the entry is target-scoped)."""
    at = at or datetime.now(timezone.utc)
    try:
        rows = conn.execute(
            'SELECT * FROM geo_allowlist WHERE expires_at>? '
            'AND (rule_id=? OR rule_id=\'\') '
            'AND (target_id IS NULL OR target_id=?)',
            (_iso(at), rule_id, target_id)).fetchall()
    except sqlite3.OperationalError:
        return False
    for row in rows:
        if row['kind'] == 'user' and username \
                and row['value'] == username:
            return True
        if row['kind'] == 'ip' and source_ip \
                and row['value'] == source_ip:
            return True
    return False


def add_allowlist(conn, *, kind: str, value: str, rule_id: str,
                  target_id, reason: str, expires_at: str,
                  actor: str) -> int:
    """Admin-managed allowlist entry with expiry + reason, audited.
    Caller commits."""
    kind = str(kind or '').strip()
    value = str(value or '').strip()
    rule_id = str(rule_id or '').strip()
    reason = str(reason or '').strip()
    if kind not in ('user', 'ip'):
        raise EnrichError('allowlist kind must be user or ip')
    if not value or len(value) > 128:
        raise EnrichError('allowlist value is required (max 128 '
                          'characters)')
    if kind == 'ip':
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError:
            raise EnrichError('allowlist IP value is not a valid '
                              'IP address')
    if rule_id and rule_id not in GEO_RULE_IDS:
        raise EnrichError('unknown geo rule id')
    if not reason:
        raise EnrichError('a reason is required for an allowlist '
                          'entry')
    expiry = _parse_iso(expires_at)
    if expiry is None or expiry <= datetime.now(timezone.utc):
        raise EnrichError('expiry must be a future date/time')
    cur = conn.execute(
        'INSERT INTO geo_allowlist(target_id,kind,value,rule_id,'
        'reason,expires_at,created_by,created_at) '
        'VALUES(?,?,?,?,?,?,?,?)',
        (target_id, kind, value, rule_id, reason[:500],
         _iso(expiry), actor, dbmod.now_iso()))
    dbmod.audit(conn, actor, 'geo_allowlist_add',
                f'kind={kind} value={value} rule={rule_id or "all"} '
                f'target={target_id} expires={_iso(expiry)}')
    return cur.lastrowid


def delete_allowlist(conn, entry_id: int, actor: str) -> bool:
    cur = conn.execute('DELETE FROM geo_allowlist WHERE id=?',
                       (entry_id,))
    if cur.rowcount:
        dbmod.audit(conn, actor, 'geo_allowlist_delete',
                    f'id={entry_id}')
    return bool(cur.rowcount)


def list_allowlist(conn) -> list:
    try:
        return [dict(r) for r in conn.execute(
            'SELECT a.*, t.name AS target_name FROM geo_allowlist a '
            'LEFT JOIN targets t ON t.id=a.target_id '
            'ORDER BY a.expires_at, a.id')]
    except sqlite3.OperationalError:
        return []


# -------------------------------------------------------------- reputation
def _budget_used(conn, now: datetime) -> int:
    row = conn.execute(
        'SELECT used FROM reputation_budget WHERE day=?',
        (now.date().isoformat(),)).fetchone()
    return int(row['used']) if row else 0


def _budget_consume(conn, cfg: dict, now: datetime) -> bool:
    """Hard daily cap for external lookups. Returns False (and
    consumes nothing) once the budget is spent."""
    if cfg['daily_budget'] <= 0:
        return False
    day = now.date().isoformat()
    conn.execute(
        'INSERT OR IGNORE INTO reputation_budget(day,used) '
        'VALUES(?,0)', (day,))
    cur = conn.execute(
        'UPDATE reputation_budget SET used=used+1 '
        'WHERE day=? AND used<?', (day, cfg['daily_budget']))
    return cur.rowcount > 0


def _store_reputation(conn, ip_text: str, source: str, score,
                      categories: list, cfg: dict,
                      now: datetime) -> dict:
    positive = bool(score and int(score) > 0) or bool(categories)
    ttl = (timedelta(days=cfg['positive_ttl_days']) if positive
           else timedelta(hours=cfg['negative_ttl_hours']))
    row = {
        'ip': ip_text, 'source': source,
        'score': None if score is None else int(score),
        'categories': list(categories),
        'fetched_at': _iso(now), 'expires_at': _iso(now + ttl),
    }
    conn.execute(
        'INSERT INTO ip_reputation(ip,source,score,categories,'
        'fetched_at,expires_at) VALUES(?,?,?,?,?,?) '
        'ON CONFLICT(ip,source) DO UPDATE SET '
        'score=excluded.score, categories=excluded.categories, '
        'fetched_at=excluded.fetched_at, '
        'expires_at=excluded.expires_at',
        (ip_text, source, row['score'], json.dumps(row['categories']),
         row['fetched_at'], row['expires_at']))
    return row


def _cached_reputation(conn, ip_text: str, now: datetime) -> list:
    try:
        rows = conn.execute(
            'SELECT * FROM ip_reputation WHERE ip=? AND expires_at>? '
            'ORDER BY source', (ip_text, _iso(now))).fetchall()
    except sqlite3.OperationalError:
        return []
    out = []
    for row in rows:
        item = dict(row)
        try:
            item['categories'] = json.loads(item['categories'] or '[]')
        except ValueError:
            item['categories'] = []
        out.append(item)
    return out


def _local_list_hit(conn, ip) -> list:
    """Sources whose downloaded blocklist/Tor-exit list contains
    this address. Pure SQLite range check; no network."""
    family = ip.version
    blob = ip.packed
    try:
        rows = conn.execute(
            'SELECT DISTINCT source FROM reputation_list_entries '
            'WHERE family=? AND start<=? AND end>=?',
            (family, blob, blob)).fetchall()
    except sqlite3.OperationalError:
        return []
    return [r['source'] for r in rows]


def reputation_for_ip(conn, ip_value, cfg: Optional[dict] = None,
                      transport: Optional[Callable] = None,
                      now: Optional[datetime] = None,
                      force_external: bool = False) -> list:
    """Reputation rows for one IP: local lists first, then the
    opt-in external provider. Fail-open (returns what it has,
    possibly []); non-global IPs return []. Only the IP itself is
    ever sent externally. Caller commits."""
    cfg = cfg or resolve_config()
    ip = public_ip(ip_value)
    if ip is None:
        return []
    now = now or datetime.now(timezone.utc)
    ip_text = str(ip)
    cached = _cached_reputation(conn, ip_text, now)
    by_source = {r['source']: r for r in cached}

    # Local first: a list hit is a positive local verdict.
    try:
        hits = _local_list_hit(conn, ip)
    except Exception:
        hits = []
    for source in hits:
        label = f'local-list:{source}'
        if label not in by_source:
            categories = ['tor-exit'] if 'tor' in source else ['blocklist']
            by_source[label] = _store_reputation(
                conn, ip_text, label, 100, categories, cfg, now)
    if hits and not cfg['reputation_external']:
        return sorted(by_source.values(), key=lambda r: r['source'])

    # External provider: opt-in, key required, budget-capped,
    # cache-first unless an analyst explicitly forces a refresh.
    if not cfg['reputation_external'] or not cfg['external_key']:
        return sorted(by_source.values(), key=lambda r: r['source'])
    if 'external' in by_source and not force_external:
        return sorted(by_source.values(), key=lambda r: r['source'])
    try:
        if not _budget_consume(conn, cfg, now):
            return sorted(by_source.values(),
                          key=lambda r: r['source'])
    except sqlite3.OperationalError:
        return sorted(by_source.values(), key=lambda r: r['source'])
    url = _EXTERNAL_CHECK_URL + '?' + urlencode(
        {'ipAddress': ip_text, 'maxAgeInDays': 90})
    headers = {'Key': cfg['external_key'],
               'Accept': 'application/json',
               'User-Agent': 'siem-dashboard reputation'}
    try:
        status, body = _https_get(url, headers, cfg['timeout'],
                                  transport=transport)
        if status != 200:
            raise EnrichError(f'HTTP {status}')
        payload = json.loads(body.decode('utf-8'))
        data = payload.get('data') if isinstance(payload, dict) else None
        if not isinstance(data, dict):
            raise EnrichError('unexpected response shape')
        score = _as_int(data.get('abuseConfidenceScore'))
        categories = []
        if score:
            categories.append('reported-abuse')
        if data.get('isTor'):
            categories.append('tor-exit')
        usage = str(data.get('usageType') or '').lower()
        if 'hosting' in usage or 'data center' in usage:
            categories.append('hosting')
        by_source['external'] = _store_reputation(
            conn, ip_text, 'external', score, categories, cfg, now)
    except Exception:
        # Timeout / provider error / bad payload: keep whatever we
        # already had. The budget unit stays spent (the request was
        # made); ingest is unaffected either way.
        pass
    return sorted(by_source.values(), key=lambda r: r['source'])


def check_incident_reputation(conn, incident_id: int,
                              cfg: Optional[dict] = None,
                              transport: Optional[Callable] = None,
                              force_external: bool = False) -> list:
    """Reputation lookup triggered by incident creation (or an
    analyst's on-demand refresh). Fail-open; caller commits."""
    try:
        row = conn.execute(
            'SELECT source_ip FROM incidents WHERE id=?',
            (incident_id,)).fetchone()
        if row is None:
            return []
        return reputation_for_ip(
            conn, row['source_ip'], cfg, transport=transport,
            force_external=force_external)
    except Exception:
        return []


def incident_enrichment(conn, incident, timeline,
                        cfg: Optional[dict] = None) -> dict:
    """Read-only geo + reputation view for the incident page (and
    the Phase 6 entity pages later). No network, no writes."""
    cfg = cfg or resolve_config()
    geo = None
    for event in reversed(list(timeline or [])):
        try:
            country = event['geo_country']
        except (IndexError, KeyError):
            country = ''
        if country or event['geo_asn']:
            geo = {
                'country_code': country or '',
                'asn': event['geo_asn'],
                'asn_org': event['geo_asn_org'] or '',
                'is_hosting': (None if event['geo_is_hosting']
                               is None
                               else bool(event['geo_is_hosting'])),
                'latitude': event['geo_lat'],
                'longitude': event['geo_lon'],
                'source_ip': event['source_ip'],
            }
            break
    ip = public_ip(incident['source_ip'])
    reputation = []
    if ip is not None:
        reputation = _cached_reputation(
            conn, str(ip), datetime.now(timezone.utc))
    return {
        'geo': geo,
        'reputation': reputation,
        'available': status(conn, cfg)['available'],
        'external_enabled': cfg['reputation_external'],
        'is_public_ip': ip is not None,
    }


# --------------------------------------------------- reputation list sync
def parse_list_urls(value: str) -> list:
    """Parse SIEM_REPUTATION_LIST_URLS: comma-separated https URLs,
    each optionally ``label=https://...`` (label e.g. ``tor`` or
    ``blocklist``). Unlabelled lists get ``list-1``, ``list-2``..."""
    out = []
    for index, part in enumerate(str(value or '').split(','), 1):
        part = part.strip()
        if not part:
            continue
        label, url = '', part
        match = re.match(r'^([A-Za-z0-9_-]{1,32})=(https://.+)$', part)
        if match:
            label, url = match.group(1).lower(), match.group(2)
        out.append((label or f'list-{index}', url))
    return out


def _parse_list_body(body: bytes) -> list:
    """IP/CIDR lines from a downloaded list (comments and blanks
    skipped, junk lines ignored, private ranges dropped)."""
    networks = []
    for line in body.decode('utf-8', 'replace').splitlines():
        token = line.strip().split()[0] if line.strip() else ''
        if not token or token.startswith(('#', ';')):
            continue
        token = token.rstrip(',')
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if not network.network_address.is_global \
                and not network.broadcast_address.is_global:
            continue
        networks.append(network)
    return networks


def refresh_reputation_lists(conn, cfg: Optional[dict] = None,
                             transport: Optional[Callable] = None,
                             now: Optional[datetime] = None,
                             force: bool = False,
                             timeout: float = 30.0) -> dict:
    """Download configured blocklist/Tor-exit lists into SQLite.
    Worker-callable: with ``force=False`` a source refreshed in the
    last 24h is skipped (daily cadence). SSRF-safe fetch; a failed
    source keeps its previous entries and is reported, never
    raised. Caller commits."""
    cfg = cfg or resolve_config()
    now = now or datetime.now(timezone.utc)
    result = {}
    for label, url in parse_list_urls(cfg['list_urls']):
        try:
            row = conn.execute(
                'SELECT fetched_at FROM reputation_sources '
                'WHERE source=?', (label,)).fetchone()
        except sqlite3.OperationalError:
            row = None
        fetched = _parse_iso(row['fetched_at']) if row else None
        if not force and fetched and now - fetched < timedelta(days=1):
            result[label] = 'fresh'
            continue
        try:
            notify.validate_webhook_url(url)
            status, body = _https_get(url, {'User-Agent':
                                            'siem-dashboard '
                                            'reputation-update'},
                                      timeout, transport=transport)
            if status != 200:
                raise EnrichError(f'HTTP {status}')
            networks = _parse_list_body(body)
            conn.execute(
                'DELETE FROM reputation_list_entries WHERE source=?',
                (label,))
            conn.executemany(
                'INSERT OR IGNORE INTO reputation_list_entries'
                '(source,network,family,start,end,fetched_at) '
                'VALUES(?,?,?,?,?,?)',
                [(label, str(net), net.version,
                  net.network_address.packed,
                  net.broadcast_address.packed, _iso(now))
                 for net in networks])
            conn.execute(
                'INSERT INTO reputation_sources(source,url_hash,'
                'entry_count,fetched_at,status) VALUES(?,?,?,?,?) '
                'ON CONFLICT(source) DO UPDATE SET '
                'url_hash=excluded.url_hash, '
                'entry_count=excluded.entry_count, '
                'fetched_at=excluded.fetched_at, '
                'status=excluded.status',
                (label, hashlib.sha256(url.encode()).hexdigest(),
                 len(networks), _iso(now), 'ok'))
            result[label] = f'updated:{len(networks)}'
        except Exception as exc:
            # Keep previous entries; record the failure honestly.
            try:
                conn.execute(
                    'INSERT INTO reputation_sources(source,url_hash,'
                    'entry_count,fetched_at,status) VALUES(?,?,?,?,?) '
                    'ON CONFLICT(source) DO UPDATE SET '
                    'status=excluded.status',
                    (label, hashlib.sha256(url.encode()).hexdigest(),
                     0, _iso(now),
                     f'failed:{type(exc).__name__}'[:100]))
            except sqlite3.OperationalError:
                pass
            result[label] = f'failed:{type(exc).__name__}'
    return result
